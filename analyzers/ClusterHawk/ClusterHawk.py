#!/usr/bin/env python3
# encoding: utf-8

import ipaddress
import time

import requests
from cortexutils.analyzer import Analyzer

# A job in one of these is still on its way; every other status is final.
ACTIVE_STATUSES = ("pending", "enriching", "ready_for_gpu", "running")
ATTEMPTS = 5

# Cluster ids that name no trained cluster.
FITS_NO_CLUSTER, HONEYPOT, NEVER_ANALYZED = -1, -2, -3
SENTINEL_NAMES = {
    FITS_NO_CLUSTER: "Fits no cluster",
    HONEYPOT: "Honeypot",
    NEVER_ANALYZED: "Never analyzed",
}

def is_public(ip):
    """Whether ClusterHawk takes the address: publicly routable, as its API checks it."""
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return address.is_global and not (address.is_multicast or address.is_reserved)


def same_ip(a, b):
    try:
        return ipaddress.ip_address(str(a).strip()) == ipaddress.ip_address(b)
    except ValueError:
        return False


def retry_seconds(value):
    try:
        return max(1, int(value))
    except (TypeError, ValueError):
        return 5


def error_text(response):
    """The API's error envelope as one line, with the request id support asks for."""
    try:
        body = response.json()
    except ValueError:
        body = None
    body = body if isinstance(body, dict) else {}
    error = body.get("error") or {}
    message = error.get("message") or body.get("message") or response.reason
    text = "ClusterHawk answered HTTP {}: {}".format(response.status_code, message)
    fields = [
        "{}: {}".format(e.get("field"), e.get("message"))
        for e in body.get("errors") or []
        if isinstance(e, dict)
    ]
    if fields:
        text += " ({})".format("; ".join(fields))
    request_id = (error.get("details") or {}).get("request_id") or (body.get("meta") or {}).get(
        "request_id"
    )
    if request_id:
        text += ". Request id: {}".format(request_id)
    return text


def cluster_text(cluster, names):
    if cluster is None:
        return "No cluster"
    if cluster in SENTINEL_NAMES:
        return SENTINEL_NAMES[cluster]
    name = names.get(str(cluster))
    return "{} (cluster {})".format(name, cluster) if name else "Cluster {}".format(cluster)


def confidence_text(cluster, confidence):
    if cluster == HONEYPOT:
        return "Kept out"
    if cluster == NEVER_ANALYZED or confidence is None:
        return "-"
    return "{:.1f}%".format(confidence * 100)


def kind_case(row):
    """The row's kind, with an out_of_distribution row narrowed to its cause when one is told."""
    kind = row.get("kind")
    if kind != "out_of_distribution":
        return kind
    cluster = row.get("predicted_cluster")
    if cluster is None:
        return "not_placed"
    caveats = (row.get("explanation") or {}).get("caveats") or []
    for cause in ("like_noise_hosts", "spread_scores"):
        if cause in caveats:
            return cause
    return "like_noise_hosts" if cluster == FITS_NO_CLUSTER else kind


def reasons_to_note(row):
    """The row's degraded reasons, without those that only describe how a placed host was read
    when the row names no cluster."""
    reasons = row.get("degraded_reasons") or []
    cluster = row.get("predicted_cluster")
    if row.get("kind") == "no_input_features":
        return []
    if isinstance(cluster, int) and cluster not in SENTINEL_NAMES:
        return reasons
    return [r for r in reasons if r not in ("oov", "missing_excess")]


class ClusterHawkAnalyzer(Analyzer):
    def __init__(self):
        Analyzer.__init__(self)
        api_key = self.get_param("config.api_key", None, "Missing ClusterHawk API key")
        self.model_name = self.get_param(
            "config.model_name", None, "Missing ClusterHawk model name"
        )
        base_url = self.get_param("config.base_url", "https://clusterhawk.chawkr.com")
        self.api_url = base_url.rstrip("/") + "/api/v1/public"
        self.job_name = self.get_param("config.job_name", "Cortex Analysis")
        self.timeout = self.get_param("config.timeout", 30)
        self.poll_interval = self.get_param("config.poll_interval", 10)
        self.session = requests.Session()
        self.session.headers["X-API-Key"] = api_key

    def request(self, method, path, **kwargs):
        """Send a request, and send it again after a 429 or a 503, or after a network error on a
        read. A submit that fails on the network is not sent again, since the job may already
        exist. Any other error ends the analysis with the API's message."""
        response = None
        for attempt in range(ATTEMPTS):
            try:
                response = self.session.request(
                    method, self.api_url + path, timeout=60, **kwargs
                )
            except (requests.ConnectionError, requests.Timeout):
                response = None
                if method != "GET":
                    break
                time.sleep(2**attempt)
                continue
            retry_after = response.headers.get("Retry-After")
            if response.status_code in (429, 503):
                time.sleep(retry_seconds(retry_after))
                continue
            if response.status_code >= 400:
                self.error(error_text(response))
            return response.json()
        if response is None:
            self.error("Could not reach ClusterHawk at {}".format(self.api_url))
        self.error(error_text(response))

    def wait_for(self, job_id):
        deadline = time.time() + self.timeout * 60
        while True:
            status = self.request("GET", "/jobs/{}/status".format(job_id))
            state = status.get("status")
            if state == "completed":
                return status
            if state not in ACTIVE_STATUSES:
                reason = status.get("error_message") or status.get("status_message")
                self.error(
                    "ClusterHawk job {} ended with status {}{}".format(
                        job_id, state, ": {}".format(reason) if reason else ""
                    )
                )
            if time.time() >= deadline:
                self.error(
                    "ClusterHawk job {} is still {} after {} minutes. It keeps running, and its "
                    "results will be in ClusterHawk when it completes.".format(
                        job_id, state, self.timeout
                    )
                )
            time.sleep(self.poll_interval)

    def build_report(self, ip, job_id, status, results):
        block = (results.get("results") or {}).get("prediction") or {}
        row = next(
            (r for r in block.get("predictions") or [] if same_ip(r.get("ip"), ip)), None
        )
        if row is None:
            self.error("ClusterHawk job {} completed without a row for {}".format(job_id, ip))

        names = block.get("cluster_current_names") or {}
        cluster = row.get("predicted_cluster")
        case = kind_case(row)
        descriptions = block.get("cluster_descriptions") or {}
        described = (descriptions.get("clusters") or {}).get(str(cluster))
        explanation = row.get("explanation") or {}
        return {
            "job_id": job_id,
            "model_name": status.get("model_name"),
            "pipeline_type": results.get("pipeline_type"),
            "completed_at": results.get("completed_at"),
            "kind_case": case,
            "cluster_text": cluster_text(cluster, names),
            "cluster_tag": (
                None
                if cluster is None
                else names.get(str(cluster)) or SENTINEL_NAMES.get(cluster) or str(cluster)
            ),
            "confidence_text": confidence_text(cluster, row.get("confidence")),
            "candidates": [
                {
                    "cluster_text": cluster_text(c.get("cluster_id"), names),
                    "confidence_text": confidence_text(c.get("cluster_id"), c.get("confidence")),
                }
                for c in row.get("candidates") or []
            ],
            "cluster_description": (
                dict(described, training_date=descriptions.get("training_date"))
                if described
                else None
            ),
            "notes": reasons_to_note(row),
            "model_marks": block.get("model_marks") or {},
            "signals": [
                {
                    "cluster_text": cluster_text(c.get("cluster_id"), names),
                    "toward": c.get("toward") or [],
                    "away": c.get("away") or [],
                }
                for c in explanation.get("candidates") or []
            ],
            "prediction": row,
        }

    def summary(self, raw):
        if raw["cluster_tag"] is None:
            return {"taxonomies": []}
        tag = self.build_taxonomy("info", "ClusterHawk", "Cluster", raw["cluster_tag"])
        return {"taxonomies": [tag]}

    def artifacts(self, raw):
        # The report holds the cluster's values beside the host's; extracting them would
        # attach other hosts' data to this observable.
        return []

    def run(self):
        if self.data_type != "ip":
            self.notSupported()
        ip = self.get_data().strip()
        if not is_public(ip):
            self.error(
                "{} is not a public IP address; ClusterHawk places public addresses".format(ip)
            )
        try:
            job = self.request(
                "POST",
                "/predict",
                json={
                    "model_name": self.model_name,
                    "ip_addresses": [ip],
                    "job_name": "{} - {}".format(self.job_name, int(time.time())),
                },
            )
            job_id = job["job_id"]
            status = self.wait_for(job_id)
            results = self.request("GET", "/jobs/{}/results".format(job_id))
            report = self.build_report(ip, job_id, status, results)
        except (KeyError, TypeError, ValueError) as e:
            self.error("Unexpected answer from ClusterHawk: {!r}".format(e))
        self.report(report)


if __name__ == "__main__":
    ClusterHawkAnalyzer().run()

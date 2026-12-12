#!/usr/bin/env python3
# encoding: utf-8

from urllib.parse import urlsplit

import requests
from cortexutils.analyzer import Analyzer

USER_AGENT = "cortex-analyzer-siberkapan/1.0"
SOURCE_LABELS = {"siberkapan": "SiberKapan detection", "usom": "USOM (Turkish national CERT)"}


def url_hostname(url):
    """Extract the hostname of a URL locally. Only the hostname is sent to SiberKapan."""
    value = url.strip()
    if "://" not in value:
        value = "//" + value
    try:
        hostname = urlsplit(value).hostname
    except ValueError:
        return None
    return hostname.rstrip(".").lower() if hostname else None


class SiberKapan(Analyzer):
    def __init__(self):
        Analyzer.__init__(self)
        self.base_url = str(self.get_param("config.base_url", "https://siberkapan.org") or "").rstrip("/")
        self.timeout = int(self.get_param("config.timeout", 15) or 15)
        self.malicious_score = int(self.get_param("config.malicious_score", 75) or 75)

    def _get(self, path, params=None):
        try:
            return requests.get(
                f"{self.base_url}{path}",
                params=params,
                timeout=self.timeout,
                headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
            )
        except requests.RequestException as e:
            self.error(f"SiberKapan API unreachable: {e}")

    def _lookup_ip(self, ip):
        response = self._get(f"/api/v1/ip/{ip}")
        if response.status_code == 404:
            return {"type": "ip", "query": ip, "listed": False}
        if response.status_code == 429:
            self.error("SiberKapan API rate limit reached, try again later")
        if response.status_code != 200:
            self.error(f"SiberKapan API returned HTTP {response.status_code}")
        data = response.json()
        data.update({"type": "ip", "query": ip, "listed": True})
        return data

    def _lookup_domain(self, value):
        response = self._get("/api/v1/domain", params={"q": value})
        if response.status_code == 400:
            self.error(f"SiberKapan could not parse {value} as a domain, FQDN or URL")
        if response.status_code == 429:
            self.error("SiberKapan API rate limit reached, try again later")
        if response.status_code != 200:
            self.error(f"SiberKapan API returned HTTP {response.status_code}")
        data = response.json()
        for match in data.get("matches") or []:
            match["source_label"] = SOURCE_LABELS.get(match.get("source"), match.get("source"))
        data.update({"type": "domain", "listed": bool(data.get("listed") and data.get("matches"))})
        return data

    def run(self):
        value = (self.get_data() or "").strip()
        if not value:
            self.error("No observable value provided")
        if self.data_type == "ip":
            self.report(self._lookup_ip(value))
        elif self.data_type == "url":
            # Never send the full URL: it can hold credentials or tokens.
            hostname = url_hostname(value)
            if not hostname:
                self.error(f"Could not extract a hostname from {value}")
            self.report(self._lookup_domain(hostname))
        elif self.data_type in ("domain", "fqdn"):
            self.report(self._lookup_domain(value))
        else:
            self.notSupported()

    def summary(self, raw):
        taxonomies = []
        namespace = "SiberKapan"
        if not raw.get("listed"):
            taxonomies.append(self.build_taxonomy("info", namespace, "Listed", "no"))
            return {"taxonomies": taxonomies}

        if raw.get("type") == "ip":
            score = raw.get("score")
            try:
                level = "malicious" if int(score) >= self.malicious_score else "suspicious"
            except (TypeError, ValueError):
                level = "suspicious"
            taxonomies.append(self.build_taxonomy(level, namespace, "Score", f"{score}/100"))
            noise = raw.get("noise") or {}
            if noise.get("noise_class"):
                taxonomies.append(self.build_taxonomy("info", namespace, "Noise", noise["noise_class"]))
            return {"taxonomies": taxonomies}

        matches = raw.get("matches") or []
        exact = [m for m in matches if m.get("match") == "exact"]
        best = (exact or matches)[0]
        level = "malicious" if exact else "suspicious"
        category = best.get("category_desc") or best.get("category") or "listed"
        taxonomies.append(self.build_taxonomy(level, namespace, "Category", category))
        taxonomies.append(self.build_taxonomy("info", namespace, "Match", "exact" if exact else "parent"))
        return {"taxonomies": taxonomies}


if __name__ == "__main__":
    SiberKapan().run()

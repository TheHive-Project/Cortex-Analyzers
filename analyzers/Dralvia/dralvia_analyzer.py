#!/usr/bin/env python3
import math

import requests
from cortexutils.analyzer import Analyzer

VERDICTS = ("Safe", "Caution", "Avoid")
LEVELS = {"Safe": "safe", "Caution": "suspicious", "Avoid": "malicious"}


class Dralvia(Analyzer):
    """Phishing assessment of a single URL with the Dralvia API.

    This is an active check: the URL is sent to Dralvia and may be visited
    by its scanner. A workspace API key is required. Anything that stops
    the scan from producing a verdict (timeout, exhausted quota, rejected
    key, an unfinished scan) fails the job with that reason instead of
    reporting a clean-looking result.
    """

    API_URL = "https://dralvia.tech/api/tenant/v1/scan"
    # A scan opens the site and can take a while; the official SDK's CLI
    # uses the same 120s budget for scan_url.
    TIMEOUT = 120

    def __init__(self):
        Analyzer.__init__(self)
        self.key = self.get_param("config.key", None)

    def summary(self, raw):
        taxonomies = [
            self.build_taxonomy(
                LEVELS[raw["risk_level"]], "Dralvia", "Verdict", raw["risk_level"]
            ),
            self.build_taxonomy(
                "info", "Dralvia", "Score", "{:g}".format(raw["score"])
            ),
        ]
        flags = raw.get("flags") or []
        taxonomies.append(
            self.build_taxonomy(
                "suspicious" if flags else "info",
                "Dralvia",
                "Flags",
                str(len(flags)),
            )
        )
        return {"taxonomies": taxonomies}

    def artifacts(self, raw):
        artifacts = []
        for field in ("final_url", "redirect_url", "redirected_url"):
            value = raw.get(field)
            if isinstance(value, str) and value and value != self.get_data():
                artifacts.append({"dataType": "url", "data": value})
                break
        return artifacts

    def _fail_http(self, response):
        try:
            payload = response.json()
        except ValueError:
            payload = {}
        if not isinstance(payload, dict):
            payload = {}
        code = payload.get("error")
        detail = payload.get("detail")
        if response.status_code == 401:
            self.error("Dralvia did not accept the API key.")
        elif response.status_code == 403 and payload.get("required_scope"):
            self.error(
                "The Dralvia API key is missing the `{}` permission.".format(
                    payload["required_scope"]
                )
            )
        elif response.status_code == 429 and code == "usage_limit":
            self.error(
                "Dralvia workspace quota exhausted: {}".format(
                    detail or "usage limit reached"
                )
            )
        elif response.status_code == 429:
            wait = payload.get("retry_after_seconds")
            self.error(
                "Dralvia rate limited the request{}".format(
                    " (retry after {}s)".format(wait) if wait else ""
                )
            )
        else:
            self.error(
                "Dralvia API error {}{}.".format(
                    response.status_code, ": {}".format(code or detail) if (code or detail) else ""
                )
            )

    def run(self):
        Analyzer.run(self)
        if self.data_type != "url":
            self.notSupported()
            return
        if not self.key:
            self.error("A Dralvia workspace API key is required (config.key).")
            return

        url = str(self.get_data() or "").strip()
        if not url:
            self.error("No URL provided.")
            return

        try:
            response = requests.post(
                self.API_URL,
                json={"url": url},
                headers={
                    "Authorization": "Api-Key {}".format(self.key),
                    "Accept": "application/json",
                },
                timeout=self.TIMEOUT,
            )
        except requests.exceptions.Timeout:
            self.error(
                "Dralvia scan timed out after {}s; no verdict was produced.".format(
                    self.TIMEOUT
                )
            )
            return
        except requests.exceptions.RequestException as exc:
            self.error("Could not reach Dralvia: {}".format(type(exc).__name__))
            return

        if response.status_code >= 400:
            self._fail_http(response)
            return

        try:
            raw = response.json()
        except ValueError:
            self.error("Dralvia returned a non-JSON response; no verdict.")
            return
        if not isinstance(raw, dict):
            self.error("Dralvia returned an unexpected response; no verdict.")
            return

        if raw.get("score_unavailable") or raw.get("risk_level") == "unknown":
            reason = raw.get("score_unavailable_reason") or "a check did not finish"
            self.error(
                "Dralvia scan did not finish ({}); this is not a clean result.".format(
                    reason
                )
            )
            return

        score = raw.get("score")
        valid_score = (
            isinstance(score, (int, float))
            and not isinstance(score, bool)
            and math.isfinite(score)
            and 0 <= score <= 100
        )
        flags = raw.get("flags")
        if (
            raw.get("risk_level") not in VERDICTS
            or not valid_score
            or not (isinstance(flags, list) and all(isinstance(f, str) for f in flags))
        ):
            self.error("Dralvia returned no usable verdict; not reporting a result.")
            return

        self.report(raw)


if __name__ == "__main__":
    Dralvia().run()

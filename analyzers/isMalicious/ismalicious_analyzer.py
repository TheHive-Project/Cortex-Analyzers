#!/usr/bin/env python3
"""
isMalicious Cortex Analyzer

Checks if an IP address or domain is malicious using isMalicious.com threat intelligence.
"""

import base64
import binascii

import requests
from cortexutils.analyzer import Analyzer

# Sent as the User-Agent so the API can tell this analyzer's calls apart. Deliberately not the
# `version` of the flavor JSON, which names the analyzer in Cortex and its report templates.
ANALYZER_VERSION = "1.0.2"
USER_AGENT = f"ismalicious-cortex/{ANALYZER_VERSION} (+https://ismalicious.com)"

# riskScore.level from the API (>=80 critical, >=60 high, >=40 medium, >=20 low, else safe;
# "inconclusive" when there is too little evidence for a verdict) mapped to taxonomy levels.
RISK_LEVEL_TO_TAXONOMY = {
    "critical": "malicious",
    "high": "malicious",
    "medium": "suspicious",
    "low": "safe",
    "safe": "safe",
    "inconclusive": "info",
}

# evidence.recommendedAction from the API (its own decision for the observable) mapped to the
# Status taxonomy. The `malicious` flag alone is not the verdict: for an IP it is true only when
# scanners flag it, so an IP with a high risk score and many threat listings can carry
# malicious=false.
ACTION_TO_STATUS = {
    "block": ("malicious", "Malicious"),
    "escalate": ("malicious", "High risk"),
    "review": ("suspicious", "Suspicious"),
    "monitor": ("info", "Low risk"),
    "allow": ("safe", "Not listed"),
}


KEY_WITHOUT_SECRET = (
    "api_key looks like an API key without its secret: paste the X-API-KEY value from your "
    "isMalicious account page, or fill api_secret"
)


def decoded_pair(value):
    """The (key, secret) a standard Base64 value encodes, or None."""
    try:
        decoded = base64.b64decode(value, validate=True).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return None
    key, sep, secret = decoded.partition(":")
    if sep and key.strip() and secret.strip():
        return key, secret
    return None


def build_credential(api_key, api_secret=None):
    """The X-API-KEY value, Base64 of apiKey:apiSecret, from the analyzer configuration.

    api_key is either that value as shown on the isMalicious account page, or the API key alone
    with its secret in api_secret. A key:secret pair typed in clear in api_key is encoded too.
    Raises ValueError for an API key without its secret: the API refuses it on every call.
    """
    api_key = (api_key or "").strip()
    api_secret = (api_secret or "").strip()
    if decoded_pair(api_key):
        return api_key
    if api_secret:
        if ":" in api_key:
            raise ValueError("api_key must be the API key alone when api_secret is set")
        pair = f"{api_key}:{api_secret}"
    else:
        key, sep, secret = api_key.partition(":")
        if not (sep and key.strip() and secret.strip()):
            raise ValueError(KEY_WITHOUT_SECRET)
        pair = api_key
    return base64.b64encode(pair.encode("utf-8")).decode("ascii")


def refusal_message(response, default):
    """The API's own explanation of a refusal (its JSON "message"), else the default."""
    try:
        body = response.json()
    except ValueError:
        return default
    message = body.get("message") if isinstance(body, dict) else None
    return message if isinstance(message, str) and message.strip() else default


def as_dict(value):
    """Response blocks may be null or, for raw upstream payloads (geo, whois), not objects."""
    return value if isinstance(value, dict) else {}


def is_threat_source(source):
    """A listing counts as a detection only when its threatClass is "threat" or absent.

    "infrastructure" (cloud and CDN ranges, Tor exits, DoH resolvers), "policy" (ads, tracking)
    and "allowlist" listings describe what the observable is, not that it did anything malicious.
    """
    if not isinstance(source, dict):
        return True
    return source.get("threatClass") in (None, "", "threat")


def score_to_taxonomy_level(risk_score, risk_level):
    level = RISK_LEVEL_TO_TAXONOMY.get(risk_level)
    if level is not None:
        return level
    # Reports stored before riskLevel was added: same thresholds as the API.
    if risk_score is None:
        return "info"
    if risk_score >= 60:
        return "malicious"
    if risk_score >= 40:
        return "suspicious"
    return "safe"


def status_from_report(raw):
    """(taxonomy level, label) for the Status taxonomy.

    Reads the recommended action first. A report without it (stored by an earlier version of this
    analyzer) falls back on the `malicious` flag, then on the risk level and score. A high risk is
    never shown as safe, and a missing verdict reads "Unknown", not "Clean".
    """
    action = raw.get("recommendedAction")
    if action in ACTION_TO_STATUS:
        return ACTION_TO_STATUS[action]
    if raw.get("malicious") is True:
        return "malicious", "Malicious"
    risk_score = raw.get("riskScore")
    if not isinstance(risk_score, (int, float)) or isinstance(risk_score, bool):
        risk_score = None
    risk_level = raw.get("riskLevel")
    if risk_score is None and risk_level not in RISK_LEVEL_TO_TAXONOMY:
        return "info", "Unknown"
    level = score_to_taxonomy_level(risk_score, risk_level)
    if level == "malicious":
        return "malicious", "High risk"
    if level == "suspicious":
        return "suspicious", "Suspicious"
    return "info", "Unknown"


class IsMaliciousAnalyzer(Analyzer):
    """Cortex analyzer for isMalicious threat intelligence."""

    def __init__(self):
        Analyzer.__init__(self)
        # The X-API-KEY value from the isMalicious account page (Base64 of apiKey:apiSecret), or
        # the API key alone with its secret in api_secret.
        self.api_key = self.get_param("config.api_key", None, "Missing isMalicious API key")
        self.api_secret = self.get_param("config.api_secret", None)
        self.api_url = (self.get_param("config.api_url", None) or "https://api.ismalicious.com").rstrip("/")

    def check_endpoint(self):
        """The API host serves /check; the web host (the former default api_url) serves /api/check."""
        if "//ismalicious.com" in self.api_url:
            return f"{self.api_url}/api/check"
        return f"{self.api_url}/check"

    def run(self):
        try:
            data = self.get_data()

            if self.data_type not in ["ip", "domain", "fqdn"]:
                self.notSupported()
                return

            try:
                credential = build_credential(self.api_key, self.api_secret)
            except ValueError as e:
                self.error(str(e))
                return

            # Redirects are not followed, so the credential is only ever sent to api_url.
            response = requests.get(
                self.check_endpoint(),
                params={"query": data, "enrichment": "standard"},
                headers={
                    "Authorization": f"Bearer {credential}",
                    "Accept": "application/json",
                    "User-Agent": USER_AGENT,
                },
                timeout=30,
                allow_redirects=False,
            )

            if 300 <= response.status_code < 400:
                self.error(
                    f"isMalicious API answered with a redirect (HTTP {response.status_code}); "
                    "set api_url to https://api.ismalicious.com"
                )
                return

            if response.status_code == 401:
                # The API says what is wrong with the credential, never echoing it.
                self.error(refusal_message(response, "Invalid API key"))
                return

            if response.status_code == 429:
                self.error("Rate limit or quota exceeded")
                return

            response.raise_for_status()
            result = as_dict(response.json())

            # The check response has no top-level categories for IPs and domains: each listing
            # carries its own. Only threat listings count as detections.
            sources = result.get("sources") or []
            threat_sources = [source for source in sources if is_threat_source(source)]
            categories = []
            for source in threat_sources:
                if not isinstance(source, dict):
                    continue
                for value in [source.get("category")] + (source.get("categories") or []):
                    if value and value not in categories:
                        categories.append(value)

            risk = as_dict(result.get("riskScore"))
            action = as_dict(result.get("evidence")).get("recommendedAction")
            report = {
                "recommendedAction": action if action in ACTION_TO_STATUS else None,
                "malicious": bool(result.get("malicious", False)),
                "riskScore": risk.get("score"),
                "riskLevel": risk.get("level"),
                "confidence": as_dict(result.get("confidence")).get("score"),
                "classification": as_dict(result.get("classification")),
                "categories": categories,
                "sources": threat_sources,
                "infrastructure": as_dict(result.get("infrastructure")),
                "reputation": as_dict(result.get("reputation")),
                "geo": as_dict(result.get("geo")),
                "whois": as_dict(result.get("whois")),
            }
            level, label = status_from_report(report)
            report["status"] = {"level": level, "label": label}
            self.report(report)

        except requests.exceptions.Timeout:
            self.error("Request timed out")
        except requests.exceptions.RequestException as e:
            self.error(f"API request failed: {str(e)}")
        except ValueError:
            self.error("isMalicious API returned an invalid JSON response")
        except Exception as e:
            self.unexpectedError(e)

    def summary(self, raw):
        taxonomies = []

        # Status: the API's recommended action. Reports stored by an earlier version have no
        # `status`, so it is recomputed from what they carry.
        status = as_dict(raw.get("status"))
        if status.get("level") and status.get("label"):
            level, label = status["level"], status["label"]
        else:
            level, label = status_from_report(raw)
        is_malicious = level == "malicious"
        taxonomies.append(self.build_taxonomy(level, "isMalicious", "Status", label))

        # Risk score, with the level computed by the API
        risk_score = raw.get("riskScore")
        risk_level = raw.get("riskLevel")
        if risk_score is not None or risk_level:
            value = risk_score if risk_score is not None else risk_level
            if risk_score is not None and risk_level:
                value = f"{risk_score} ({risk_level})"
            taxonomies.append(
                self.build_taxonomy(
                    score_to_taxonomy_level(risk_score, risk_level), "isMalicious", "Risk Score", value
                )
            )

        # Threat classification
        primary = as_dict(raw.get("classification")).get("primary")
        if primary:
            taxonomies.append(
                self.build_taxonomy("info", "isMalicious", "Category", primary)
            )

        # Detection sources count: threat listings only (reports stored before this version kept
        # every listing under `sources`, so filter again)
        sources = [source for source in raw.get("sources") or [] if is_threat_source(source)]
        if sources:
            taxonomies.append(
                self.build_taxonomy(
                    "malicious" if is_malicious else "info",
                    "isMalicious",
                    "Sources",
                    len(sources)
                )
            )

        # What the observable is known as (cloud, cdn, tor-exit...), not a verdict
        attributes = as_dict(raw.get("infrastructure")).get("attributes")
        if attributes:
            taxonomies.append(
                self.build_taxonomy("info", "isMalicious", "Infrastructure", ", ".join(str(a) for a in attributes))
            )

        return {"taxonomies": taxonomies}

    def artifacts(self, raw):
        artifacts = []

        # Extract country as artifact
        geo = as_dict(raw.get("geo"))
        country = geo.get("country") or geo.get("countryCode")
        if country:
            artifacts.append(self.build_artifact("other", country, tags=["country", "isMalicious"]))

        # Extract ASN if available
        asn = as_dict(as_dict(raw.get("whois")).get("asn"))
        if asn.get("asn"):
            artifacts.append(self.build_artifact("other", f"AS{asn['asn']}", tags=["asn", "isMalicious"]))

        return artifacts


if __name__ == "__main__":
    IsMaliciousAnalyzer().run()

#!/usr/bin/env python3
from datetime import datetime, timezone
from urllib.parse import quote

import requests
from cortexutils.analyzer import Analyzer

API_URL = "https://oti-labs.com/lookup/"
TIMEOUT = 60
USER_AGENT = "cortex-analyzers-otilabs/1.0"
# A domain registered less than this many days ago is reported as suspicious.
NEW_DOMAIN_DAYS = 30


class OTILabsAnalyzer(Analyzer):
    def __init__(self):
        Analyzer.__init__(self)
        self.key = self.get_param("config.key", None, "The OTI Labs API key is missing.").strip()

    def lookup(self, domain):
        headers = {"X-OTI-Key": self.key, "User-Agent": USER_AGENT, "Accept": "application/json"}
        try:
            response = requests.get(API_URL + quote(domain, safe=""), headers=headers, timeout=TIMEOUT)
        except requests.RequestException as e:
            self.error(f"Could not reach the OTI Labs API: {e}")
        try:
            data = response.json()
        except ValueError:
            data = None
        if response.status_code != 200:
            message = data.get("detail") if isinstance(data, dict) else None
            self.error(f"OTI Labs API error {response.status_code}: {message or response.reason}")
        if not isinstance(data, dict):
            self.error("The OTI Labs API returned a response that is not a JSON object.")
        return data

    @staticmethod
    def age_in_days(data):
        """Days since registration, or None when the registry gives no usable date."""
        created = (data.get("whois") or {}).get("created")
        try:
            date = datetime.strptime(str(created)[:10], "%Y-%m-%d").replace(tzinfo=timezone.utc)
        except ValueError:
            return None
        return (datetime.now(timezone.utc) - date).days

    def summary(self, raw):
        taxonomies = []

        def add(level, predicate, value):
            taxonomies.append(self.build_taxonomy(level, "OTILabs", predicate, value))

        if raw.get("registered") is False:
            add("info", "Registered", "No")
            return {"taxonomies": taxonomies}

        age = raw.get("age_days")
        if age is not None:
            level = "suspicious" if age < NEW_DOMAIN_DAYS else "info"
            add(level, "Registered", f"{raw['whois']['created'][:10]} ({age} days)")

        days = (raw.get("ssl") or {}).get("days_until_expiry")
        if days is not None:
            add("info", "Certificate", "Expired" if days < 0 else f"{days} days left")

        dmarc = (raw.get("email_security") or {}).get("dmarc") or {}
        if raw.get("email_security"):
            add("info", "DMARC", dmarc.get("policy") or "None")

        count = (raw.get("subdomains") or {}).get("count")
        if count is not None:
            add("info", "Subdomains", count)
        return {"taxonomies": taxonomies}

    def artifacts(self, raw):
        # The report can hold up to 2,000 subdomains, so only the addresses the
        # observable resolves to become observables, not everything in the report.
        if not self.auto_extract:
            return []
        dns = raw.get("dns") or {}
        return [self.build_artifact("ip", ip) for ip in (dns.get("A") or []) + (dns.get("AAAA") or [])]

    def run(self):
        Analyzer.run(self)
        if self.data_type not in ("domain", "fqdn"):
            self.notSupported()
        domain = self.get_data().strip().rstrip(".").lower()
        data = self.lookup(domain)
        data["age_days"] = self.age_in_days(data)
        self.report(data)


if __name__ == "__main__":
    OTILabsAnalyzer().run()

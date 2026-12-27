#!/usr/bin/env python3
import ipaddress
import re

import requests
from cortexutils.analyzer import Analyzer

API_URL = "https://api.internetdata.io/"
TIMEOUT = 10
USER_AGENT = "internetdata-cortex/1.0"

# Detections in the order the report shows them. A free key answers relay and Tor; the rest need a paid key.
DETECTIONS = (
    ("vpn", "VPN", "suspicious"),
    ("relay", "Relay", "info"),
    ("tor", "Tor", "suspicious"),
    ("resproxy", "ResidentialProxy", "suspicious"),
    ("dcproxy", "DatacenterProxy", "suspicious"),
    ("mobproxy", "MobileProxy", "suspicious"),
    ("ispproxy", "ISPProxy", "suspicious"),
    ("pubproxy", "PublicProxy", "suspicious"),
    ("hosting", "Hosting", "info"),
    ("cdn", "CDN", "info"),
    ("bot", "Bot", "info"),
)
# Flags an answer may leave out, which must not read as a clean address.
UNCHECKED_FLAGS = ("vpn", "resproxy", "dcproxy", "mobproxy", "ispproxy", "pubproxy", "hosting", "cdn", "bot")
AS_NUMBER = re.compile(r"^(?:AS)?(\d{1,10})$", re.IGNORECASE)


class InternetDataAnalyzer(Analyzer):
    def __init__(self):
        Analyzer.__init__(self)
        self.key = (self.get_param("config.key", None) or "").strip()

    def lookup(self, path):
        headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
        if self.key:
            headers["X-Api-Key"] = self.key  # never in the URL, where it would end up in logs
        try:
            response = requests.get(API_URL + path, headers=headers, timeout=TIMEOUT)
        except requests.RequestException as e:
            self.error(f"Could not reach the InternetData API: {e}")
        try:
            data = response.json()
        except ValueError:
            data = None
        if response.status_code != 200:
            message = data.get("error") if isinstance(data, dict) else None
            self.error(f"InternetData API error {response.status_code}: {message or response.reason}")
        if not isinstance(data, dict):
            self.error("The InternetData API returned a response that is not a JSON object.")
        if data.get("cap_reached") is True:
            self.error("InternetData answered with the basics only: the organization's quota is used.")
        return data

    def summary(self, raw):
        if self.data_type == "autonomous-system":
            return {"taxonomies": as_taxonomies(self, raw)}
        if self.data_type == "domain":
            registered = "True" if raw.get("is_registered") else "False"
            return {"taxonomies": [self.build_taxonomy("info", "InternetData", "Registered", registered)]}
        taxonomies = []
        country = (raw.get("location") or {}).get("country")
        if country:
            taxonomies.append(self.build_taxonomy("info", "InternetData", "Country", country))
        asn = (raw.get("asn") or {}).get("asn")
        if asn:
            taxonomies.append(self.build_taxonomy("info", "InternetData", "ASN", f"AS{asn}"))
        detected = False
        for flag, predicate, level in DETECTIONS:
            if raw.get(f"is_{flag}") is not True:
                continue
            detected = True
            detail = raw.get(flag) if isinstance(raw.get(flag), dict) else {}
            value = detail.get("provider_name") or detail.get("provider") or "True"
            taxonomies.append(self.build_taxonomy(level, "InternetData", predicate, value))
        if not detected:
            value = "None (partial)" if raw.get("partial") else "None"
            taxonomies.append(self.build_taxonomy("info", "InternetData", "Detection", value))
        elif raw.get("partial"):
            taxonomies.append(self.build_taxonomy("info", "InternetData", "Detection", "Partial"))
        return {"taxonomies": taxonomies}

    def run(self):
        Analyzer.run(self)
        value = self.get_data().strip()
        if self.data_type == "ip":
            self.report(self.lookup_ip(value))
        elif self.data_type == "domain":
            self.report(self.lookup(f"domain/{value.lower().rstrip('.')}"))
        elif self.data_type == "autonomous-system":
            match = AS_NUMBER.match(value.replace(" ", ""))
            if not match:
                self.error(f"{value} is not an AS number.")
            self.report(self.lookup(f"asn/{match.group(1)}"))
        else:
            self.notSupported()

    def lookup_ip(self, value):
        try:
            ip = ipaddress.ip_address(value)
        except ValueError:
            self.error(f"{value} is not a valid IP address.")
        if not ip.is_global:
            self.error(f"{ip} is a private or reserved address and cannot be looked up.")
        data = self.lookup(str(ip))
        if data.get("is_bogon"):
            self.error(f"InternetData reports {ip} as a bogon: a private or reserved address.")
        data["partial"] = any(data.get(f"is_{flag}") is None for flag in UNCHECKED_FLAGS)
        return data


def as_taxonomies(analyzer, raw):
    taxonomies = []
    if raw.get("name"):
        taxonomies.append(analyzer.build_taxonomy("info", "InternetData", "AS", raw["name"]))
    if raw.get("country"):
        taxonomies.append(analyzer.build_taxonomy("info", "InternetData", "Country", raw["country"]))
    if not taxonomies:
        taxonomies.append(analyzer.build_taxonomy("info", "InternetData", "AS", "Unknown"))
    return taxonomies


if __name__ == "__main__":
    InternetDataAnalyzer().run()

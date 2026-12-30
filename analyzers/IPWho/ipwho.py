#!/usr/bin/env python3
import ipaddress

import requests
from cortexutils.analyzer import Analyzer

API_URL = "https://api.ipwho.org/ip/"
TIMEOUT = (5, 15)
USER_AGENT = "cortex-analyzers-ipwho/1.0"
HTTP_HINTS = {
    401: "the API key was refused",
    403: "the API key was refused",
    404: "invalid IP address or not found",
    429: "rate limit reached",
}


def text(section, key):
    """The stripped string for key if the section holds a usable one, else None."""
    value = section.get(key) if isinstance(section, dict) else None
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


def number(section, key, low, high):
    """The number for key if it is a real number within [low, high], else None."""
    value = section.get(key) if isinstance(section, dict) else None
    if type(value) in (int, float) and low <= value <= high:
        return float(value)
    return None


def asn_number(connection):
    value = connection.get("asn_number") if isinstance(connection, dict) else None
    if type(value) is float and value.is_integer():  # the API types it as a number
        value = int(value)
    if type(value) is int and 0 < value < 2**32:
        return value
    return None


def extract(data, ip):
    """Reduce the API's answer to the location and network fields.

    Everything else in the answer, the security fields and the connection type included, is
    deliberately not read, so none of it can end up in a report."""
    location = data.get("geoLocation") if isinstance(data.get("geoLocation"), dict) else {}
    connection = data.get("connection") if isinstance(data.get("connection"), dict) else {}
    lat = number(location, "latitude", -90, 90)
    lon = number(location, "longitude", -180, 180)
    if lat is None or lon is None:
        lat = lon = None
    return {
        "ip": str(ip),
        "location": {
            "country": text(location, "country"),
            "country_code": text(location, "countryCode"),
            "region": text(location, "region"),
            "city": text(location, "city"),
            "postal_code": text(location, "postal_Code"),
            "latitude": lat,
            "longitude": lon,
            # km; half the Earth's circumference is the longest distance there is
            "accuracy_radius": number(location, "accuracy_radius", 0, 20038),
        },
        "network": {
            "asn": asn_number(connection),
            "as_name": text(connection, "asn_org"),
            "isp": text(connection, "isp"),
            "organization": text(connection, "org"),
        },
    }


class IPWhoAnalyzer(Analyzer):
    def __init__(self):
        Analyzer.__init__(self)
        self.key = (self.get_param("config.key", None) or "").strip()

    def lookup(self, ip):
        headers = {
            "X-API-Key": self.key,  # never in the URL, where it would end up in logs
            "Accept": "application/json",
            "User-Agent": USER_AGENT,
        }
        try:
            response = requests.get(API_URL + str(ip), headers=headers, timeout=TIMEOUT, allow_redirects=False)
        except requests.RequestException:
            # The exception text can hold the request URL and headers, so it is not passed on.
            self.error("Could not reach the IPWho.org API.")
        if response.status_code != 200:
            # Fixed text only: the API's own message is not passed on.
            hint = HTTP_HINTS.get(response.status_code)
            self.error(f"IPWho.org API error: HTTP {response.status_code}" + (f" ({hint})." if hint else "."))
        try:
            body = response.json()
        except ValueError:
            body = None
        if not isinstance(body, dict) or body.get("success") is not True:
            self.error("IPWho.org did not return a successful lookup.")
        data = body.get("data")
        try:
            same = isinstance(data, dict) and ipaddress.ip_address(data.get("ip")) == ip
        except ValueError:
            same = False
        if not same:
            self.error("IPWho.org did not return the requested IP address.")
        return data

    def artifacts(self, raw):
        # The report holds names (an ISP or organization can look like a domain or an IP), not observables.
        return []

    def summary(self, raw):
        taxonomies = []
        location = raw.get("location") or {}
        network = raw.get("network") or {}
        country = location.get("country") or location.get("country_code")
        if country:
            taxonomies.append(self.build_taxonomy("info", "IPWho", "Country", country))
        if location.get("city"):
            taxonomies.append(self.build_taxonomy("info", "IPWho", "City", location["city"]))
        if network.get("asn"):
            taxonomies.append(self.build_taxonomy("info", "IPWho", "ASN", f"AS{network['asn']}"))
        organization = network.get("organization") or network.get("isp")
        if organization:
            taxonomies.append(self.build_taxonomy("info", "IPWho", "Organization", organization))
        if not taxonomies:
            taxonomies.append(self.build_taxonomy("info", "IPWho", "Location", "None"))
        return {"taxonomies": taxonomies}

    def run(self):
        Analyzer.run(self)
        if self.data_type != "ip":
            self.notSupported()
        if not self.key or not self.key.isascii() or not self.key.isprintable():
            self.error("Configure the IPWho.org API key.")
        value = self.get_data().strip()
        try:
            ip = ipaddress.ip_address(value)
        except ValueError:
            self.error(f"{value} is not a valid IP address.")
        ip = getattr(ip, "ipv4_mapped", None) or ip
        if not ip.is_global or ip.is_multicast or getattr(ip, "is_site_local", False) or "%" in value:
            self.error(f"{value} is not a public unicast address and cannot be looked up.")
        self.report(extract(self.lookup(ip), ip))


if __name__ == "__main__":
    IPWhoAnalyzer().run()

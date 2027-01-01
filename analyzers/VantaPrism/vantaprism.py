#!/usr/bin/env python3
# encoding: utf-8

from ipaddress import ip_address

import requests
from cortexutils.analyzer import Analyzer
from tld import get_tld

API_URL = "https://api.vantaprism.io/v1/osint"
USER_AGENT = "cortex-analyzer-vantaprism/1.0"
TIMEOUT = 60
NAMESPACE = "VantaPrism"
PREDICATE = "Infostealer"

# dataType -> API lookup
MACHINE_LOOKUPS = {"mail": "email", "other": "username", "ip": "ip"}


class VantaPrismAnalyzer(Analyzer):
    def __init__(self):
        Analyzer.__init__(self)
        self.api_key = self.get_param("config.key", None)

    def _get(self, lookup, value):
        headers = {"Accept": "application/json", "User-Agent": USER_AGENT}
        if self.api_key:
            headers["api-key"] = self.api_key
        try:
            response = requests.get(
                "{}/{}".format(API_URL, lookup),
                params={"value": value},
                headers=headers,
                timeout=TIMEOUT,
                allow_redirects=False,
            )
        except requests.exceptions.RequestException as e:
            self.error(
                "Unable to reach VantaPrism: {}. Check the network and the proxy "
                "configured in Cortex.".format(type(e).__name__)
            )

        try:
            body = response.json()
        except ValueError:
            body = None

        if response.status_code != 200:
            # Errors look like {"error": {"code": "...", "message": "..."}}.
            error = body.get("error") if isinstance(body, dict) else None
            reason = error.get("message") if isinstance(error, dict) else None
            self.error("VantaPrism answered HTTP {}: {}".format(response.status_code, reason or "no reason given"))
        if not isinstance(body, dict) or "data" not in body:
            self.error("VantaPrism returned an unexpected answer.")
        return body

    @staticmethod
    def _registered_domain(name):
        try:
            ext = get_tld(name, fix_protocol=True, as_object=True)
            return ext.fld
        except Exception:
            return None

    @staticmethod
    def _is_public_ip(value):
        try:
            address = ip_address(value)
        except ValueError:
            return False
        return address.is_global and not (address.is_multicast or address.is_reserved)

    def _machines(self, observable):
        if self.data_type == "ip" and not self._is_public_ip(observable):
            self.error("'{}' is not a public IP address. Nothing was sent to VantaPrism.".format(observable[:80]))
        lookup = MACHINE_LOOKUPS[self.data_type]
        body = self._get(lookup, observable)
        machines = (body["data"] or {}).get("machines") or []
        return {
            "observable": observable,
            "type": lookup,
            "view": "machines",
            "found": len(machines) > 0,
            "machines": machines,
            # The API answers in pages. Only the first one is read.
            "more": bool(body.get("nextCursor")),
            "data_as_of": body.get("data_as_of"),
        }

    def _domain(self, observable):
        domain = self._registered_domain(observable)
        if not domain:
            # The name of an internal host must not leave Cortex.
            self.error(
                "No registered domain could be derived from '{}': it looks like an internal name. "
                "Nothing was sent to VantaPrism.".format(observable[:80])
            )
        body = self._get("domain", domain)
        # A domain without records answers with data: null.
        data = body["data"] or {}
        totals = data.get("totals") or {}
        return {
            "observable": observable,
            "type": "domain",
            "view": "domain",
            "queried_domain": domain,
            "found": (totals.get("machines") or 0) > 0,
            "totals": totals,
            "last_employee_compromised": data.get("last_employee_compromised"),
            "last_user_compromised": data.get("last_user_compromised"),
            "stealer_families": data.get("stealer_families") or [],
            "employee_urls": data.get("employee_urls") or [],
            "user_urls": data.get("user_urls") or [],
            "third_party_domains": data.get("third_party_domains") or [],
            "subdomains": data.get("subdomains") or [],
            "data_as_of": body.get("data_as_of"),
        }

    def run(self):
        observable = str(self.get_data()).strip()
        if not observable:
            self.error("The observable is empty.")

        if self.data_type in MACHINE_LOOKUPS:
            self.report(self._machines(observable))
        elif self.data_type in ("domain", "fqdn"):
            self.report(self._domain(observable.lower().rstrip(".")))
        else:
            self.notSupported()

    def summary(self, raw):
        # A hit means an exposed account or machine, not a malicious observable. Most large
        # domains have records, so a domain stays informational.
        level = "info"
        value = "not found"
        if raw.get("found") and raw["view"] == "domain":
            value = "{} machine(s)".format(raw["totals"]["machines"])
        elif raw.get("found"):
            level = "suspicious"
            value = "{}{} machine(s)".format(len(raw["machines"]), "+" if raw["more"] else "")
        return {"taxonomies": [self.build_taxonomy(level, NAMESPACE, PREDICATE, value)]}


if __name__ == "__main__":
    VantaPrismAnalyzer().run()

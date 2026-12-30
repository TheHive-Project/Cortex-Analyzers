#!/usr/bin/env python3
# encoding: utf-8

from ipaddress import ip_address
from urllib.parse import quote

import requests
from cortexutils.analyzer import Analyzer
from tld import get_tld

# Free Cavalier endpoints: no API key, masked and aggregated answers.
API_URL = "https://cavalier.hudsonrock.com/api/json/v2/osint-tools"
SEARCH_UI_URL = "https://www.hudsonrock.com/search"
USER_AGENT = "cortex-analyzer-hudsonrock/1.0"
TIMEOUT = 60
NAMESPACE = "HudsonRock"
PREDICATE = "Infostealer"

# dataType -> (endpoint, parameter, type in the report)
IDENTITY_LOOKUPS = {
    "mail": ("search-by-email", "email", "email"),
    "other": ("search-by-username", "username", "username"),
    "ip": ("search-by-ip", "ip", "ip"),
}


class HudsonRockCavalierAnalyzer(Analyzer):
    def _get(self, endpoint, params):
        try:
            response = requests.get(
                "{}/{}".format(API_URL, endpoint),
                params=params,
                timeout=TIMEOUT,
                headers={"User-Agent": USER_AGENT},
            )
        except requests.exceptions.RequestException as e:
            self.error(
                "Unable to reach Hudson Rock Cavalier: {}. Check the network and the proxy "
                "configured in Cortex.".format(type(e).__name__)
            )

        status = response.status_code
        if status == 429:
            self.error("Hudson Rock Cavalier is rate limiting requests. Run the analyzer again later.")
        if status in (400, 403):
            # Refusals come with a reason, e.g. a reserved domain or a malformed email.
            reason = response.text.strip()
            try:
                body = response.json()
                if isinstance(body, dict):
                    reason = str(body.get("message") or body.get("error") or reason)
            except ValueError:
                pass
            if not reason or "<" in reason:
                reason = "no reason given"
            self.error("Hudson Rock Cavalier refused the search (HTTP {}): {}".format(status, reason[:200]))
        if not response.ok:
            self.error("Hudson Rock Cavalier answered HTTP {}".format(status))

        try:
            data = response.json()
        except ValueError:
            self.error("Hudson Rock Cavalier returned an answer that could not be read.")
        if not isinstance(data, dict):
            self.error("Hudson Rock Cavalier returned an unexpected answer.")
        return data

    @staticmethod
    def _registered_domain(name):
        try:
            ext = get_tld(name, fix_protocol=True, as_object=True)
            return "{}.{}".format(ext.domain, ext.tld)
        except Exception:
            return None

    @staticmethod
    def _is_public_ip(value):
        try:
            address = ip_address(value)
        except ValueError:
            return False
        return address.is_global and not (address.is_multicast or address.is_reserved)

    @staticmethod
    def _top_occurrences(entries, value_key, limit=15):
        items = [e for e in entries or [] if isinstance(e, dict) and e.get(value_key)]
        items.sort(key=lambda e: e.get("occurrence") or 0, reverse=True)
        return [{"value": e[value_key], "occurrence": e.get("occurrence") or 0} for e in items[:limit]]

    @staticmethod
    def _family_counts(families):
        """Stealer families, most frequent first, without the total."""
        if not isinstance(families, dict):
            return []
        counts = [
            {"name": name, "count": count}
            for name, count in families.items()
            if name != "total" and isinstance(count, int)
        ]
        return sorted(counts, key=lambda f: f["count"], reverse=True)

    def _identity(self, observable):
        if self.data_type == "ip" and not self._is_public_ip(observable):
            self.error("'{}' is not a public IP address. Nothing was sent to Hudson Rock.".format(observable[:80]))
        endpoint, parameter, obs_type = IDENTITY_LOOKUPS[self.data_type]
        data = self._get(endpoint, {parameter: observable})
        stealers = [s for s in data.get("stealers") or [] if isinstance(s, dict)]
        for stealer in stealers:
            # Drop empty entries, which would show as blank labels.
            for field in ("top_logins", "top_passwords", "antiviruses"):
                values = stealer.get(field)
                if isinstance(values, list):
                    stealer[field] = [v for v in values if isinstance(v, str) and v.strip()]
            # "Not Found" is the API's placeholder for a missing value.
            for field in ("computer_name", "operating_system", "malware_path"):
                if stealer.get(field) == "Not Found":
                    stealer[field] = None
        link = None
        if obs_type == "email":
            link = "{}/email/{}".format(SEARCH_UI_URL, quote(observable, safe=""))
        return {
            "observable": observable,
            "type": obs_type,
            "view": "machines",
            "compromised": len(stealers) > 0,
            "machines": len(stealers),
            "message": data.get("message"),
            "stealers": stealers,
            "total_corporate_services": data.get("total_corporate_services") or 0,
            "total_user_services": data.get("total_user_services") or 0,
            "link": link,
        }

    def _domain(self, observable):
        registered_domain = self._registered_domain(observable)
        if not registered_domain:
            # Nothing is sent: the name of an internal host must not leave Cortex.
            self.error(
                "No registered domain could be derived from '{}': it looks like an internal name. "
                "Nothing was sent to Hudson Rock.".format(observable[:80])
            )
        # Records are filed under the registered domain: a host name returns nothing.
        domain = registered_domain if self.data_type == "fqdn" else observable

        data = self._get("search-by-domain", {"domain": domain})
        inner = data.get("data") if isinstance(data.get("data"), dict) else {}
        total = data.get("total") or 0
        return {
            "observable": observable,
            "type": "domain",
            "view": "domain_stats",
            "queried_domain": domain,
            "parent_lookup": domain != observable,
            "link": "{}/domain/{}".format(SEARCH_UI_URL, quote(domain, safe="")),
            "compromised": total > 0,
            "total": total,
            "total_urls": data.get("totalUrls") or 0,
            "is_shopify": bool(data.get("is_shopify")),
            "employees": data.get("employees") or 0,
            "users": data.get("users") or 0,
            "third_parties": data.get("third_parties") or 0,
            "last_employee_compromised": data.get("last_employee_compromised"),
            "last_user_compromised": data.get("last_user_compromised"),
            "stealer_families": data.get("stealerFamilies") or {},
            "stealer_family_counts": self._family_counts(data.get("stealerFamilies")),
            "employee_passwords": data.get("employeePasswords"),
            "user_passwords": data.get("userPasswords"),
            "employee_urls": self._top_occurrences(inner.get("employees_urls"), "url"),
            "client_urls": self._top_occurrences(inner.get("clients_urls"), "url"),
            "third_party_domains": self._top_occurrences(data.get("thirdPartyDomains"), "domain"),
            "applications": [
                a.get("keyword")
                for a in data.get("applications") or []
                if isinstance(a, dict) and a.get("keyword")
            ],
            "antiviruses": data.get("antiviruses"),
        }

    def run(self):
        observable = str(self.get_data()).strip()
        if not observable:
            self.error("The observable is empty.")

        if self.data_type in IDENTITY_LOOKUPS:
            self.report(self._identity(observable))
        elif self.data_type in ("domain", "fqdn"):
            self.report(self._domain(observable.lower().rstrip(".")))
        else:
            self.notSupported()

    def summary(self, raw):
        # A hit means an exposed account or machine, not a malicious observable. Domain records
        # exist for most large domains, so they stay informational.
        level = "info"
        if raw.get("view") == "domain_stats":
            total = raw.get("total") or 0
            value = "{} record(s)".format(total) if total > 0 else "not found"
        elif raw.get("compromised"):
            value = "{} machine(s)".format(len(raw.get("stealers") or []))
            level = "suspicious"
        else:
            value = "not found"
        return {"taxonomies": [self.build_taxonomy(level, NAMESPACE, PREDICATE, value)]}

    def artifacts(self, raw):
        artifacts = []
        seen = {raw.get("observable")}

        def add(data_type, value, tags):
            if value not in seen:
                seen.add(value)
                artifacts.append(self.build_artifact(data_type, value, tags=tags))

        if raw.get("type") == "domain":
            # Login pages of the domain. A URL seen for employees and clients gets both tags.
            url_tags = {}
            for field, tag in (("employee_urls", "employee-login-url"), ("client_urls", "client-login-url")):
                for entry in raw.get(field) or []:
                    url = entry.get("value")
                    # The API masks some URLs with "*": not usable as observables.
                    if not isinstance(url, str) or "*" in url:
                        continue
                    if url.lower().startswith(("http://", "https://")):
                        url_tags.setdefault(url, ["HudsonRock"]).append(tag)
            for url, tags in url_tags.items():
                add("url", url, tags)
            return artifacts

        for stealer in raw.get("stealers") or []:
            ip = stealer.get("ip")
            # Most addresses are masked (45.243.***.***): skip those.
            if not isinstance(ip, str) or ip == "Not Found" or "*" in ip:
                continue
            add("ip", ip, ["HudsonRock"])
        return artifacts


if __name__ == "__main__":
    HudsonRockCavalierAnalyzer().run()

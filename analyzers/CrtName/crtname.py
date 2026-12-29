#!/usr/bin/env python3
# encoding: utf-8

import time
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse

import requests
from cortexutils.analyzer import Analyzer
from tld import get_tld

# Free search endpoint: no API key, 100 requests per IP per day.
SEARCH_URL = "https://crt.name/v1/search"
USER_AGENT = "cortex-analyzer-crtname/1.0"
TIMEOUT = 60
RETRY_DELAY = 3
# A popular domain has thousands of names: the report keeps the most recent ones.
DEFAULT_MAX_SUBDOMAINS = 500
# Names offered as observables to import, most recently seen first.
DEFAULT_MAX_EXTRACTED = 100
# A name first seen within this many days is flagged as new.
RECENT_DAYS = 30


class CrtNameAnalyzer(Analyzer):
    def __init__(self):
        Analyzer.__init__(self)
        try:
            self.max_subdomains = int(self.get_param("config.max_subdomains", DEFAULT_MAX_SUBDOMAINS))
        except (TypeError, ValueError):
            self.max_subdomains = DEFAULT_MAX_SUBDOMAINS
        self.max_subdomains = max(1, self.max_subdomains)
        try:
            self.max_extracted = int(self.get_param("config.max_extracted", DEFAULT_MAX_EXTRACTED))
        except (TypeError, ValueError):
            self.max_extracted = DEFAULT_MAX_EXTRACTED
        self.max_extracted = max(0, self.max_extracted)

    @staticmethod
    def _hostname(observable, data_type):
        """Host name of a domain, host name or URL observable, in lower case."""
        hostname = observable
        if data_type == "url":
            target = observable if "://" in observable else "http://" + observable
            try:
                hostname = urlparse(target).hostname or ""
            except ValueError:
                # Malformed URL (an unbalanced IPv6 bracket, for example).
                hostname = ""
        return hostname.strip().lower().rstrip(".")

    @staticmethod
    def _registered_domain(hostname):
        """Registered domain (eTLD+1) of a host name: crt.name only accepts that.

        None when the name has no public suffix, as an internal name (host.corp.local).
        """
        try:
            return get_tld(hostname, fix_protocol=True, as_object=True).fld
        except Exception:
            return None

    def _search(self, domain):
        response = None
        # The service sometimes answers a passing 5xx: one more try before failing the job.
        for attempt in range(2):
            try:
                response = requests.get(
                    SEARCH_URL,
                    params={"apex": domain, "format": "json", "dates": "1"},
                    timeout=TIMEOUT,
                    headers={"User-Agent": USER_AGENT},
                )
            except requests.exceptions.RequestException as e:
                self.error(
                    "Unable to reach crt.name: {}. Check the network and the proxy configured in "
                    "Cortex.".format(type(e).__name__)
                )
            if response.status_code < 500 or attempt == 1:
                break
            time.sleep(RETRY_DELAY)

        status = response.status_code
        if status == 429:
            self.error("crt.name is rate limiting requests (100 per IP per day on the free tier).")
        if status == 400:
            # The reason comes as plain text, e.g. a public suffix or an invalid name.
            reason = response.text.strip()
            if not reason or "<" in reason:
                reason = "no reason given"
            self.error("crt.name refused the search for '{}': {}".format(domain[:80], reason[:200]))
        if not response.ok:
            self.error("crt.name answered HTTP {}".format(status))

        try:
            rows = response.json()
        except ValueError:
            self.error("crt.name returned an answer that could not be read.")
        if not isinstance(rows, list):
            self.error("crt.name returned an unexpected answer.")
        return rows

    def run(self):
        if self.data_type not in ("domain", "fqdn", "url"):
            self.notSupported()
            return

        observable = str(self.get_data()).strip()
        host = self._hostname(observable, self.data_type)
        if not host:
            self.error("No host name could be read from the observable.")
        domain = self._registered_domain(host)
        if not domain:
            # Nothing is sent: the full name of an internal host must not leave Cortex.
            self.error(
                "No registered domain could be derived from '{}': it looks like an internal name. "
                "Nothing was sent to crt.name.".format(host[:80])
            )

        names = {}
        for row in self._search(domain):
            if isinstance(row, dict) and row.get("sub"):
                # Keep the earliest date if a name comes back twice.
                seen = row.get("first_seen")
                name = str(row["sub"]).lower()
                if name not in names or (seen and (not names[name] or seen < names[name])):
                    names[name] = seen
        # Most recently seen first: a name that appeared last week matters more than one from 2015.
        subdomains = sorted(
            ({"sub": name, "first_seen": seen} for name, seen in names.items()),
            key=lambda s: s["first_seen"] or "",
            reverse=True,
        )
        dates = [s["first_seen"] for s in subdomains if s["first_seen"]]
        # Dates are ISO 8601 in UTC, so they compare as text.
        cutoff = (datetime.now(timezone.utc) - timedelta(days=RECENT_DAYS)).strftime("%Y-%m-%dT%H:%M:%SZ")
        for entry in subdomains:
            entry["recent"] = bool(entry["first_seen"]) and entry["first_seen"] >= cutoff

        self.report(
            {
                "observable": observable,
                "apex": domain,
                # True when the search was made on the registered domain, not on the observable.
                "parent_lookup": domain != observable.lower().rstrip("."),
                # The observable's own host, looked up in the whole list, not only the rows kept.
                "host": host,
                "host_is_subdomain": host != domain,
                "host_on_file": host in names,
                "host_first_seen": names.get(host),
                "count": len(subdomains),
                "shown": min(len(subdomains), self.max_subdomains),
                "truncated": len(subdomains) > self.max_subdomains,
                "newest_first_seen": max(dates) if dates else None,
                "oldest_first_seen": min(dates) if dates else None,
                "recent_days": RECENT_DAYS,
                "recent_count": sum(1 for s in subdomains if s["recent"]),
                "subdomains": subdomains[: self.max_subdomains],
            }
        )

    def summary(self, raw):
        taxonomies = [self.build_taxonomy("info", "crt.name", "Subdomains", raw.get("count", 0))]
        if raw.get("host_is_subdomain"):
            # For a host name, the date that matters is when that exact host first appeared.
            seen = raw.get("host_first_seen")
            if seen:
                value = seen[:10]
            elif raw.get("host_on_file"):
                # crt.name lists many names without a date.
                value = "date unknown"
            else:
                value = "not on file"
            taxonomies.append(self.build_taxonomy("info", "crt.name", "HostFirstSeen", value))
        elif raw.get("newest_first_seen"):
            # For a domain: date of its last new name. A recent one is worth a look.
            taxonomies.append(self.build_taxonomy("info", "crt.name", "NewestSeen", raw["newest_first_seen"][:10]))
        return {"taxonomies": taxonomies}

    def artifacts(self, raw):
        # Offered to the analyst, who chooses which ones to import. Limited to the most recent:
        # one domain can return thousands of names.
        artifacts = []
        skip = {str(raw.get("observable") or "").lower().rstrip("."), raw.get("host")}
        for entry in raw.get("subdomains") or []:
            if len(artifacts) >= self.max_extracted:
                break
            name = entry.get("sub")
            # Wildcard entries (*.example.org) are not host names.
            if not name or "*" in name or name in skip:
                continue
            skip.add(name)
            tags = ["crt.name"]
            if entry.get("first_seen"):
                tags.append("first-seen:{}".format(entry["first_seen"][:10]))
            data_type = "domain" if name == raw.get("apex") else "fqdn"
            artifacts.append(self.build_artifact(data_type, name, tags=tags))
        return artifacts


if __name__ == "__main__":
    CrtNameAnalyzer().run()

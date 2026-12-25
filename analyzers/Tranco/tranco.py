#!/usr/bin/env python3
# encoding: utf-8

import io
import json
import os
import re
import tempfile
import time
import zipfile
from email.utils import parsedate_to_datetime

import requests
from cortexutils.analyzer import Analyzer
from tld import get_tld

BASE_URL = "https://tranco-list.eu"
# Static list of one million rows, not a per-query API: downloaded and looked up locally.
# The disk cache only survives between jobs when run as a local process, not as a container.
LIST_URL = BASE_URL + "/top-1m.csv.zip"
# Identifier of the list served at LIST_URL, to cite and to open the same list again.
LIST_ID_URL = BASE_URL + "/top-1m-id"
# Recent daily ranks of one domain (about five weeks), including ranks beyond the first
# million. Limited to 1 query per second.
RANKS_URL = BASE_URL + "/api/ranks/domain/{}"
USER_AGENT = "cortex-analyzer-tranco/1.0"
TIMEOUT = 60

BANDS = ((1000, "top 1k"), (10000, "top 10k"), (100000, "top 100k"), (1000000, "top 1M"))
NOT_IN_LIST = "not in top 1M"
HOSTNAME = re.compile(r"^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}$")


def band_of(rank):
    """'top 10k' for rank 4200; 'not in top 1M' for a domain outside the list."""
    if rank is None:
        return NOT_IN_LIST
    for limit, label in BANDS:
        if rank <= limit:
            return label
    return "top 1M"


class TrancoAnalyzer(Analyzer):
    def __init__(self):
        Analyzer.__init__(self)
        cache_dir = self.get_param("config.cache_dir", None) or tempfile.gettempdir()
        self.cache_path = os.path.join(cache_dir, "tranco_top1m.csv")
        self.meta_path = os.path.join(cache_dir, "tranco_top1m.json")
        self.cache_ttl_hours = float(self.get_param("config.cache_ttl_hours", 24))
        self.rank_bands = self.get_param("config.rank_bands", True)
        self.rank_history = self.get_param("config.rank_history", False)

    # -- The list ----------------------------------------------------------

    def _cache_is_fresh(self):
        if not os.path.isfile(self.cache_path):
            return False
        age_hours = (time.time() - os.path.getmtime(self.cache_path)) / 3600
        return age_hours < self.cache_ttl_hours

    def _get(self, url):
        try:
            response = requests.get(url, timeout=TIMEOUT, headers={"User-Agent": USER_AGENT})
        except requests.exceptions.RequestException as e:
            self.error(
                "Unable to reach the Tranco list at {}: {}. Check the network and the proxy "
                "configured in Cortex.".format(BASE_URL, type(e).__name__)
            )
        if not response.ok:
            self.error("Tranco answered HTTP {} for {}".format(response.status_code, url))
        return response

    def _write(self, path, data):
        """Write through a temporary file, so a job running at the same time never reads half a list."""
        folder = os.path.dirname(path)
        try:
            handle, temporary = tempfile.mkstemp(dir=folder, prefix=".tranco-")
            with os.fdopen(handle, "wb") as out:
                out.write(data)
            os.replace(temporary, path)
        except OSError as e:
            self.error("Unable to write the Tranco list to {}: {}. Check the cache_dir setting.".format(folder, e))

    def _refresh_cache(self):
        response = self._get(LIST_URL)
        try:
            with zipfile.ZipFile(io.BytesIO(response.content)) as archive:
                rows = archive.read(archive.namelist()[0])
        except (zipfile.BadZipFile, IndexError) as e:
            self.error("Unable to unpack the Tranco list: {}".format(e))

        meta = {"list_id": None, "list_date": None}
        try:
            generated = parsedate_to_datetime(response.headers.get("Last-Modified", ""))
            meta["list_date"] = generated.strftime("%Y-%m-%dT%H:%M:%SZ")
        except (TypeError, ValueError):
            pass
        try:
            # Not worth failing the job for: the rank is still right without the identifier.
            answer = requests.get(LIST_ID_URL, timeout=TIMEOUT, headers={"User-Agent": USER_AGENT})
            list_id = answer.text.strip()
            if answer.ok and re.match(r"^[A-Z0-9]{4,8}$", list_id):
                meta["list_id"] = list_id
        except requests.exceptions.RequestException:
            pass

        self._write(self.cache_path, rows)
        self._write(self.meta_path, json.dumps(meta).encode("utf-8"))

    def _list_meta(self):
        try:
            with open(self.meta_path, "r", encoding="utf-8") as f:
                meta = json.load(f)
            return meta if isinstance(meta, dict) else {}
        except (OSError, ValueError):
            return {}

    def _lookup(self, names):
        """Ranks of the given names, and the number of rows in the list."""
        if not self._cache_is_fresh():
            self._refresh_cache()
        wanted = set(names)
        ranks = {}
        size = 0
        with open(self.cache_path, "r", encoding="utf-8") as f:
            for line in f:
                rank, _, domain = line.strip().partition(",")
                if not domain:
                    continue
                size += 1
                domain = domain.lower()
                if domain in wanted:
                    ranks[domain] = int(rank)
        return ranks, size

    @staticmethod
    def _apex(domain):
        try:
            ext = get_tld(domain, fix_protocol=True, as_object=True)
            return "{}.{}".format(ext.domain, ext.tld)
        except Exception:
            return None

    # -- Rank history (optional: sends the domain to Tranco) ------------------

    def _history(self, domain):
        """Recent daily ranks. Never fails the job: the answer says why when the history could
        not be read."""
        if self.tlp > 2:
            return {
                "available": False,
                "note": "Not requested: the observable is TLP:RED and this lookup sends the domain to tranco-list.eu.",
            }
        response = None
        for _ in range(2):
            try:
                response = requests.get(
                    RANKS_URL.format(domain), timeout=TIMEOUT, headers={"User-Agent": USER_AGENT}
                )
            except requests.exceptions.RequestException as e:
                return {"available": False, "note": "Tranco could not be reached ({}).".format(type(e).__name__)}
            if response.status_code != 429:
                break
            time.sleep(2)
        if response.status_code == 429:
            return {
                "available": False,
                "note": "Tranco is rate limiting rank history (1 query per second). Run the analyzer again.",
            }
        if not response.ok:
            return {
                "available": False,
                "note": "Tranco answered HTTP {} for the rank history.".format(response.status_code),
            }
        try:
            rows = response.json().get("ranks") or []
        except (ValueError, AttributeError):
            return {"available": False, "note": "Tranco returned a rank history that could not be read."}

        days = sorted(
            (
                {"date": str(r.get("date")), "rank": r.get("rank")}
                for r in rows
                if isinstance(r, dict) and r.get("date")
            ),
            key=lambda r: r["date"],
            reverse=True,
        )
        ranked = [r for r in days if isinstance(r["rank"], int) and r["rank"] > 0]
        history = {"available": True, "days": len(days), "days_ranked": len(ranked), "ranks": days}
        if ranked:
            history.update(
                {
                    "first_date": ranked[-1]["date"],
                    "last_date": ranked[0]["date"],
                    "best_rank": min(r["rank"] for r in ranked),
                    "worst_rank": max(r["rank"] for r in ranked),
                    "oldest_rank": ranked[-1]["rank"],
                    "latest_rank": ranked[0]["rank"],
                }
            )
        return history

    # -- Job ---------------------------------------------------------------

    def run(self):
        if self.data_type not in ("domain", "fqdn"):
            self.notSupported()
            return

        observable = str(self.get_data()).strip().lower().rstrip(".")
        if not HOSTNAME.match(observable):
            self.error("'{}' does not look like a domain or host name.".format(observable[:80]))

        apex = self._apex(observable)
        names = [observable] + ([apex] if apex and apex != observable else [])
        ranks, size = self._lookup(names)

        checked = observable
        rank = ranks.get(observable)
        if rank is None and len(names) > 1:
            checked = apex
            rank = ranks.get(apex)

        meta = self._list_meta()
        list_id = meta.get("list_id")
        report = {
            "domain": observable,
            "checked_domain": checked,
            # True when the rank is the one of the registered domain, not of the host itself.
            "parent_lookup": checked != observable,
            "found": rank is not None,
            "rank": rank,
            "band": band_of(rank),
            "list_size": size,
            "list_id": list_id,
            "list_date": meta.get("list_date"),
            "list_url": "{}/list/{}".format(BASE_URL, list_id) if list_id else None,
        }
        if self.rank_history:
            history = self._history(checked)
            report["history"] = history
            if rank is None and history.get("latest_rank"):
                # Tranco ranks more than the million domains of the downloadable list.
                report["full_list_rank"] = history["latest_rank"]
                report["full_list_rank_date"] = history["last_date"]
        self.report(report)

    def summary(self, raw):
        # A rank says how popular a domain is, not whether it is safe: shared platforms,
        # URL shorteners and hosting services are all near the top. Always informational.
        rank = raw.get("rank")
        if rank is None:
            value = NOT_IN_LIST
        elif self.rank_bands:
            value = raw.get("band") or band_of(rank)
        else:
            value = rank
        return {"taxonomies": [self.build_taxonomy("info", "Tranco", "Rank", value)]}

    def artifacts(self, raw):
        return []


if __name__ == "__main__":
    TrancoAnalyzer().run()

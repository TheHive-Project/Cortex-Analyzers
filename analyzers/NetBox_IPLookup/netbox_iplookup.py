#!/usr/bin/env python3
# encoding: utf-8

import requests
from cortexutils.analyzer import Analyzer

# NetBox keeps an address in two places: the address record itself and the
# prefixes it falls into. The record answers "what is this host", the prefix
# answers "where is it" (site, VLAN, role), so both are fetched in one run.
ADDRESS_PATH = "/api/ipam/ip-addresses/"
PREFIX_PATH = "/api/ipam/prefixes/"
TIMEOUT = 15
USER_AGENT = "cortex-analyzer-netbox-iplookup/1.0"


class NetBoxIPLookup(Analyzer):
    def __init__(self):
        Analyzer.__init__(self)
        self.url = (self.get_param("config.url", None) or "").rstrip("/")
        self.token = self.get_param("config.token", None)

    def _get(self, path, params):
        # The address is passed as a query parameter, never interpolated into
        # the path, so an observable cannot reshape the URL.
        response = requests.get(
            self.url + path,
            params=params,
            headers={
                "Authorization": "Token {}".format(self.token),
                "Accept": "application/json",
                "User-Agent": USER_AGENT,
            },
            timeout=TIMEOUT,
        )
        response.raise_for_status()
        return response.json()

    def run(self):
        Analyzer.run(self)
        if self.data_type != "ip":
            self.notSupported()
            return
        if not self.url or not self.token:
            self.error("NetBox url and token are not configured")
            return

        data = self.get_data()
        try:
            addresses = self._get(ADDRESS_PATH, {"address": data}).get("results", [])
            prefixes = self._get(PREFIX_PATH, {"contains": data}).get("results", [])
        except requests.exceptions.HTTPError as e:
            self.error("NetBox returned {}: {}".format(e.response.status_code, e.response.text[:300]))
            return
        except requests.exceptions.RequestException as e:
            self.error("NetBox request failed: {}".format(e))
            return
        except Exception as e:
            self.unexpectedError(e)
            return

        self.report(
            {
                "ip": data,
                "addresses": [_address_record(a) for a in addresses],
                "prefixes": [_prefix_record(p) for p in sorted(prefixes, key=_mask_len, reverse=True)],
            }
        )

    def summary(self, raw):
        taxonomies = []
        if not raw.get("addresses"):
            taxonomies.append(self.build_taxonomy("info", "NetBox", "Address", "not found"))
        else:
            for a in raw["addresses"]:
                taxonomies.append(
                    self.build_taxonomy(
                        "info",
                        "NetBox",
                        "Address",
                        "{}{}".format(a["address"], " ({})".format(a["dns_name"]) if a["dns_name"] else ""),
                    )
                )
        site = next((p["site"] for p in raw.get("prefixes", []) if p["site"]), None)
        if site:
            taxonomies.append(self.build_taxonomy("info", "NetBox", "Site", site))
        return {"taxonomies": taxonomies}


def _named(obj):
    # Related objects (device, site, VLAN) carry "display"; choice fields
    # (status, role, tenant) carry "label" with the machine "value" beside it.
    if isinstance(obj, dict):
        return obj.get("display") or obj.get("label") or obj.get("name") or obj.get("value")
    return obj


def _address_record(a):
    assigned = a.get("assigned_object") or {}
    device = _named(assigned.get("device")) or _named(assigned.get("virtual_machine"))
    return {
        "address": a.get("address"),
        "dns_name": a.get("dns_name", ""),
        "status": _named(a.get("status")),
        "role": _named(a.get("role")),
        "tenant": _named(a.get("tenant")),
        "vrf": _named(a.get("vrf")),
        "device": device,
        "interface": assigned.get("name"),
        "description": a.get("description", ""),
    }


def _prefix_record(p):
    return {
        "prefix": p.get("prefix"),
        "status": _named(p.get("status")),
        "role": _named(p.get("role")),
        "site": _named(p.get("site")),
        "vlan": _named(p.get("vlan")),
        "vlan_id": (p.get("vlan") or {}).get("vid"),
        "tenant": _named(p.get("tenant")),
        "description": p.get("description", ""),
    }


def _mask_len(p):
    # Sort by real prefix length; the most specific prefix is shown first.
    prefix = p.get("prefix") or ""
    try:
        return int(prefix.split("/")[-1])
    except ValueError:
        return 0


if __name__ == "__main__":
    NetBoxIPLookup().run()

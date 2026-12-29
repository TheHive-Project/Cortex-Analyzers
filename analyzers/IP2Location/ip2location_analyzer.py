#!/usr/bin/env python3
import ipaddress

import requests
from cortexutils.analyzer import Analyzer


def _is_true(value):
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        return value.strip().lower() in ("yes", "true", "1", "y")
    return False


class IP2Location(Analyzer):
    """Look up an IP address with the ip2location.io API.

    The API key is optional: keyless lookups work (rate limited by the
    service), and when a key is configured it is sent as a Bearer token
    rather than in the URL so it does not end up in request logs.
    """

    API_URL = "https://api.ip2location.io/"

    def __init__(self):
        Analyzer.__init__(self)
        self.key = self.get_param("config.key", None)

    def _flag(self, raw, *names):
        for name in names:
            if name in raw:
                return _is_true(raw[name])
        proxy_type = str(raw.get("proxy_type") or "").upper()
        for name in names:
            token = name.replace("is_", "").upper()
            if token and token in proxy_type:
                return True
        return False

    def summary(self, raw):
        taxonomies = []
        namespace = "IP2Location"
        country = raw.get("country_name") or raw.get("country_code") or "None"
        taxonomies.append(
            self.build_taxonomy("info", namespace, "Country", str(country))
        )
        isp = raw.get("isp") or raw.get("as") or raw.get("asn")
        if isp:
            taxonomies.append(
                self.build_taxonomy("info", namespace, "ISP", str(isp))
            )
        for predicate, names in (
            ("VPN", ("is_vpn", "vpn")),
            ("Tor", ("is_tor", "tor")),
            ("Proxy", ("is_proxy", "proxy")),
        ):
            flagged = self._flag(raw, *names)
            level = "suspicious" if flagged else "info"
            taxonomies.append(
                self.build_taxonomy(
                    level, namespace, predicate, "Yes" if flagged else "No"
                )
            )
        return {"taxonomies": taxonomies}

    def run(self):
        Analyzer.run(self)
        if self.data_type != "ip":
            self.notSupported()
            return

        data = self.get_data()
        try:
            ipaddress.ip_address(str(data).strip())
        except ValueError:
            self.error("Invalid IP address: {}".format(data))
            return

        headers = {}
        if self.key:
            headers["Authorization"] = "Bearer {}".format(self.key)

        try:
            with requests.Session() as session:
                response = session.get(
                    self.API_URL,
                    params={"ip": str(data).strip()},
                    headers=headers,
                    timeout=10,
                )
                result = response.json()
        except requests.RequestException as e:
            self.error("HTTP request failed: {}".format(e))
            return
        except ValueError as e:
            self.error("Invalid response from IP2Location: {}".format(e))
            return
        except Exception as e:
            self.unexpectedError(e)
            return

        if isinstance(result, dict) and isinstance(result.get("error"), dict):
            err = result["error"]
            self.error(
                "IP2Location error {}: {}".format(
                    err.get("error_code", "unknown"),
                    err.get("error_message", "unknown error"),
                )
            )
            return

        self.report(result or {})


if __name__ == "__main__":
    IP2Location().run()

#!/usr/bin/env python3
# Copyright 2026 whatoblock.com
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Cortex analyzer for the whatoblock IP Intelligence API.

The taxonomy level follows the verdict, never the score: malicious, suspicious, safe for a known service and
info for an address that was not seen. A lookup that fails ends the job as a failure, so TheHive never shows
a safe or info result for an address that was not checked.
"""

import ipaddress
import json
import re
import signal
import time
import uuid
from datetime import datetime

import requests
from cortexutils.analyzer import Analyzer

API_URL = "https://api.whatoblock.com/v1/ip/"
USER_AGENT = "whatoblock-cortex/1.0"
TIMEOUT = (10, 30)  # connect, read
DEADLINE = 60  # seconds for one request, connection and body included
MAX_BODY = 2 * 1024 * 1024
MAX_RETRY_AFTER = 60
LEVELS = {"malicious": "malicious", "suspicious": "suspicious", "known_service": "safe", "not_seen": "info"}
NAMESPACE = "Whatoblock"
EVIDENCE_PREFIX = "https://whatoblock.com/"
SHA256 = re.compile(r"[0-9a-f]{64}")
KEY_FORMAT = re.compile(r"[\x21-\x7e]{1,256}")  # printable ASCII without spaces, as a header value needs
# Sent as they are: the API answers them as not globally routable, without counting them.
DOCUMENTATION = tuple(
    ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32", "3fff::/20")
)
# NAT64 and IPv4 compatible addresses hold an IPv4 address in their last 32 bits.
LAST_32_BITS = tuple(ipaddress.ip_network(n) for n in ("64:ff9b::/96", "::/96"))


class WhatoblockAnalyzer(Analyzer):
    def __init__(self, job_directory=None):
        super().__init__(job_directory)
        # cortexutils reads a missing TLP or PAP as AMBER: refuse instead, the address would leave the network.
        for field in ("tlp", "pap"):
            if not isinstance(self.get_param(field), int):
                self.error(f"The job has no {field.upper()}: nothing was sent")
        self.api_key = str(self.get_param("config.key") or "").strip()
        if not self.api_key:
            self.error("The whatoblock API key is missing from the analyzer configuration")
        if not KEY_FORMAT.fullmatch(self.api_key):
            self.error("The whatoblock API key in the analyzer configuration holds characters a key never has")

    def run(self):
        if self.data_type != "ip":
            self.error(f"Unsupported data type {self.data_type}: this analyzer looks up IP addresses")
        value = str(self.get_data()).strip()
        address = parse_address(value)
        if address is None:
            self.error(f"Not a single IP address: {value[:64]}")
        if not_sent(address):
            self.error(f"{address} is a private, local or reserved address: nothing was sent")
        try:
            answer = self.lookup(str(address))
        except requests.RequestException as exc:
            self.error(f"whatoblock API not reachable ({type(exc).__name__})")
        # The API answers 6to4, Teredo and NAT64 forms for the IPv4 address they hold.
        if parse_address(answer["ip"]) not in [address, *embedded_ipv4(address)]:
            self.error(f"whatoblock API answered for another address: {answer['ip'][:64]}")
        self.report(answer)

    def lookup(self, ip):
        # One key for both attempts: the API does not count a repeated request with the same key and address again.
        headers = {
            "X-API-Key": self.api_key,
            "Accept": "application/json",
            "User-Agent": USER_AGENT,
            "Idempotency-Key": uuid.uuid4().hex,
        }
        for attempt in (1, 2):
            try:
                status, response_headers, body = self.fetch(API_URL + ip, headers)
            except requests.ConnectTimeout:
                # No connection was made, so nothing was sent or counted.
                if attempt == 1:
                    time.sleep(2)
                    continue
                raise
            except requests.Timeout:
                self.error(f"whatoblock API did not answer within {TIMEOUT[1]} seconds")
            answer = parse_json(body)
            if status == 200:
                if not isinstance(answer, dict):
                    self.error("whatoblock API answered 200 with a body that is not a JSON object")
                problems = unexpected_fields(answer)
                if problems:
                    self.error("whatoblock API answered 200 with unexpected values in: " + ", ".join(problems))
                try:
                    json.dumps(answer)  # cortexutils writes the report as JSON, which fails on a value nested too deep
                except (TypeError, ValueError, RecursionError):
                    self.error("whatoblock API answered 200 with values that cannot be written to the report")
                return answer
            if 300 <= status < 400:
                self.error(f"whatoblock API answered {status}, a redirect, which is not followed")
            answer = answer if isinstance(answer, dict) else {}
            code = answer.get("code") if isinstance(answer.get("code"), str) else ""
            wait = retry_after(response_headers)
            if status == 429 and code in ("rate_limited", ""):
                wait = 1 if wait is None else wait
            elif status != 503:
                wait = None
            # quota_exhausted is never retried, and a 5xx without Retry-After is not retried either.
            if attempt == 1 and wait is not None and wait <= MAX_RETRY_AFTER:
                time.sleep(wait)
                continue
            self.error(failure_message(status, code, answer.get("message")))

    def fetch(self, url, headers):
        # The read timeout applies to each read only, so a body sent a byte at a time needs a clock of its own.
        signal.signal(signal.SIGALRM, deadline_reached)
        signal.alarm(DEADLINE)
        try:
            with requests.get(url, headers=headers, timeout=TIMEOUT, allow_redirects=False, stream=True) as response:
                status = response.status_code
                body = bytearray()
                try:
                    for chunk in response.iter_content(chunk_size=65536):
                        body += chunk
                        if len(body) > MAX_BODY:
                            self.error(f"whatoblock API answered {status} with a body over 2 MiB, not read")
                except requests.RequestException as exc:
                    self.error(f"whatoblock API answer {status} broke off before its end ({type(exc).__name__})")
                return status, response.headers, bytes(body)
        except DeadlineReached:
            self.error(f"whatoblock API did not send its whole answer within {DEADLINE} seconds")
        finally:
            signal.alarm(0)

    def summary(self, raw):
        verdict = raw["verdict"]
        level = LEVELS[verdict]
        taxonomies = [self.build_taxonomy(level, NAMESPACE, "verdict", verdict)]
        # The score ranks addresses within a verdict and is always 0 for known_service and not_seen.
        if verdict in ("malicious", "suspicious"):
            taxonomies.append(self.build_taxonomy(level, NAMESPACE, "score", raw["score"]))
        if raw["reasons"]:
            taxonomies.append(self.build_taxonomy(level, NAMESPACE, "reasons", ", ".join(raw["reasons"])))
        return {"taxonomies": taxonomies}

    def artifacts(self, raw):
        c2 = raw.get("c2") or {}
        artifacts = []
        # An address that served its own payload lists itself among the addresses it downloaded from.
        for source in dict.fromkeys(c2.get("downloads_from") or []):
            if source != raw["ip"]:
                artifacts.append(self.build_artifact("ip", source, tags=["whatoblock:c2-download-source"]))
        # A sample is listed once for each C2 that served it.
        for sha256 in dict.fromkeys(s["sha256"] for s in c2.get("samples") or []):
            artifacts.append(self.build_artifact("hash", sha256, tags=["whatoblock:c2-sample"]))
        return artifacts


class DeadlineReached(BaseException):
    """Raised by the alarm. Not an Exception, so that no library code on the way catches it."""


def deadline_reached(signum, frame):
    raise DeadlineReached()


def parse_address(value):
    # TheHive accepts values such as 999.1.1.1 or a network as ip observables, and Python accepts a zone id.
    if "%" in value:
        return None
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return None
    if address.version == 6 and address.ipv4_mapped:
        return address.ipv4_mapped
    return address


def embedded_ipv4(address):
    if address.version != 6:
        return []
    if address.sixtofour:
        return [address.sixtofour]
    if address.teredo:
        return list(address.teredo)  # server and client
    if any(address in network for network in LAST_32_BITS):
        return [ipaddress.IPv4Address(int(address) & 0xFFFFFFFF)]
    return []


def not_sent(address):
    inner = embedded_ipv4(address)
    if inner:
        return any(not_sent(a) for a in inner)
    if any(address in network for network in DOCUMENTATION):
        return False
    return not address.is_global or address.is_multicast


def parse_json(body):
    try:
        return json.loads(body.decode("utf-8"))
    except (ValueError, RecursionError):
        return None


def retry_after(headers):
    value = headers.get("Retry-After")
    if value is None:
        return None
    try:
        return max(int(value), 0)
    except ValueError:
        return MAX_RETRY_AFTER + 1


def failure_message(status, code, message):
    text = f"whatoblock API answered {status}" + (f" {code}" if code else "")
    if isinstance(message, str) and message.strip():
        text += ": " + "".join(c if c.isprintable() else " " for c in message.strip())[:300]
    elif not code:
        text += ": no JSON body"
    if status == 401:
        text = text.rstrip(".") + ". Check the key in the analyzer settings: repeated refused keys can block the client"
        text += " address for a while."
    return text


def is_time(value):
    if not isinstance(value, str):
        return False
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).tzinfo is not None
    except ValueError:
        return False


def is_list(value, item_type):
    return isinstance(value, list) and all(isinstance(item, item_type) for item in value)


def nullable(check):
    return lambda value: value is None or check(value)


def is_count(value):
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def is_c2(value):
    if not isinstance(value, dict):
        return False
    sources = value.get("downloads_from", [])
    samples = value.get("samples", [])
    return (
        is_list(sources, str)
        and all(parse_address(source) for source in sources)
        and is_list(samples, dict)
        and all(isinstance(s.get("sha256"), str) and SHA256.fullmatch(s["sha256"]) for s in samples)
    )


def is_asn(value):
    return isinstance(value, dict) and is_count(value.get("number")) and nullable(str)(value.get("name"))


# Every field the analyzer or the report templates read. The four first are always in an answer.
REQUIRED = {
    "ip": lambda v: isinstance(v, str) and parse_address(v) is not None,
    "verdict": lambda v: isinstance(v, str) and v in LEVELS,
    "score": lambda v: is_count(v) and v <= 100,
    "reasons": lambda v: is_list(v, str),
}
OPTIONAL = {
    "earlier_reasons": nullable(lambda v: is_list(v, str)),
    "first_seen": nullable(is_time),
    "last_seen": nullable(is_time),
    "valid_until": nullable(is_time),
    "evidence_url": nullable(lambda v: isinstance(v, str) and v.startswith(EVIDENCE_PREFIX)),
    "window": nullable(lambda v: isinstance(v, dict)),
    "country": nullable(lambda v: isinstance(v, str)),
    "hostname": nullable(lambda v: isinstance(v, str)),
    "asn": nullable(is_asn),
    "usage": nullable(lambda v: isinstance(v, dict)),
    "vpn": nullable(lambda v: isinstance(v, dict)),
    "shared_exit": nullable(lambda v: isinstance(v, bool)),
    "c2": nullable(is_c2),
    "known_bots": nullable(lambda v: is_list(v, dict)),
    "known_networks": nullable(lambda v: is_list(v, dict)),
    "tags": nullable(lambda v: is_list(v, dict)),
    "cves": nullable(lambda v: is_list(v, dict)),
    "ports": nullable(lambda v: is_list(v, dict)),
}


def unexpected_fields(answer):
    problems = [name for name, check in REQUIRED.items() if name not in answer or not check(answer[name])]
    return problems + [name for name, check in OPTIONAL.items() if name in answer and not check(answer[name])]


if __name__ == "__main__":
    WhatoblockAnalyzer().run()

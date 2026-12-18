#!/usr/bin/env python3
"""Shared JAMF Protect API helpers for the JAMFProtect analyzers.

Authentication, GraphQL calls with timeouts and readable errors, and the
hostname lookup (exact match, then short name, then a bounded substring
search) used by every flavor.
"""
from datetime import datetime, timezone

import requests

TIMEOUT = 30  # seconds, per HTTP request
MAX_COMPUTERS = 5  # computers reported for one observable
MIN_SUBSTRING_LENGTH = 3  # shorter values are not searched as a substring
MAX_SEARCH_PAGES = 5  # pages read while counting substring matches

FIND_COMPUTERS_QUERY = """
    query listComputers($page_size: Int, $next: String, $filter: ComputerFiltersInput) {
      listComputers(input: { pageSize: $page_size, next: $next, filter: $filter }) {
        items {
          uuid
          hostName
        }
        pageInfo {
          next
        }
      }
    }
    """


class JAMFProtectError(Exception):
    """An error whose message is written for the analyst or the admin."""


def parse_timestamp(value):
    """ISO 8601 string from the API -> aware datetime (UTC), or None."""
    if not value or not isinstance(value, str):
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        try:
            # Python < 3.11 rejects fractional seconds that are not 3 or 6 digits
            head, _, tail = text.partition(".")
            offset = ""
            for sign in ("+", "-"):
                if sign in tail:
                    offset = sign + tail.split(sign, 1)[1]
                    break
            parsed = datetime.fromisoformat(head + offset)
        except ValueError:
            return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def age_text(moment, now=None):
    """'12 min', '5 h', '3 d' since `moment`; None when unknown."""
    if moment is None:
        return None
    now = now or datetime.now(timezone.utc)
    seconds = max(0, int((now - moment).total_seconds()))
    if seconds < 3600:
        return f"{max(1, seconds // 60)} min"
    if seconds < 48 * 3600:
        return f"{seconds // 3600} h"
    return f"{seconds // 86400} d"


def clean_hostname(value):
    """Validates the observable and returns it trimmed. Raises JAMFProtectError."""
    name = str(value or "").strip().rstrip(".")
    if not name:
        raise JAMFProtectError("The observable is empty: a hostname is expected.")
    if len(name) > 253 or any(ch.isspace() for ch in name) or "/" in name or "@" in name:
        raise JAMFProtectError(
            f"'{name[:80]}' does not look like a hostname (no spaces, '/' or '@' expected)."
        )
    return name


class JAMFProtectClient:
    def __init__(self, base_url, client_id, password, page_size=100, permissions="Computers: Read"):
        self.base_url = str(base_url or "").strip().rstrip("/")
        self.client_id = client_id
        self.password = password
        try:
            self.page_size = max(1, min(int(page_size), 200))
        except (TypeError, ValueError):
            self.page_size = 100
        self.permissions = permissions
        self._token = None

    # -- HTTP ---------------------------------------------------------------

    def _post(self, path, what, **kwargs):
        try:
            response = requests.post(f"{self.base_url}{path}", timeout=TIMEOUT, **kwargs)
        except requests.exceptions.Timeout:
            raise JAMFProtectError(
                f"JAMF Protect did not answer within {TIMEOUT} s ({what}). Run the analyzer again; "
                "if it keeps happening, check the base_url setting and the proxy."
            )
        except requests.exceptions.SSLError:
            raise JAMFProtectError(
                f"TLS error while contacting JAMF Protect ({what}). Check the base_url setting and, "
                "behind an inspecting proxy, the CA certificates configured in Cortex."
            )
        except requests.exceptions.ConnectionError:
            raise JAMFProtectError(
                f"Could not connect to JAMF Protect ({what}). Check the base_url setting "
                "(https://<tenant>.protect.jamfcloud.com) and the proxy configured in Cortex."
            )
        except requests.exceptions.RequestException as exc:
            raise JAMFProtectError(f"Request to JAMF Protect failed ({what}): {type(exc).__name__}.")

        status = response.status_code
        if status == 429:
            raise JAMFProtectError(
                "JAMF Protect is rate limiting this API client (HTTP 429). Wait a minute and run again."
            )
        if status >= 500:
            raise JAMFProtectError(
                f"JAMF Protect answered HTTP {status} ({what}): the service has a problem. Try again later."
            )
        return response

    def token(self):
        if self._token:
            return self._token
        response = self._post(
            "/token", "authentication", json={"client_id": self.client_id, "password": self.password}
        )
        if response.status_code in (400, 401, 403):
            raise JAMFProtectError(
                f"JAMF Protect refused the API client credentials (HTTP {response.status_code}). "
                "Check client_id and password (the API client password, not a user password) and "
                "that base_url is this API client's tenant."
            )
        if response.status_code != 200:
            raise JAMFProtectError(
                f"Authentication to JAMF Protect failed (HTTP {response.status_code}). Check the base_url setting."
            )
        try:
            access_token = response.json().get("access_token")
        except ValueError:
            access_token = None
        if not access_token:
            raise JAMFProtectError(
                "JAMF Protect did not return an access token. Check that base_url is the tenant "
                "address (https://<tenant>.protect.jamfcloud.com)."
            )
        self._token = access_token
        return access_token

    def graphql(self, query, variables=None):
        response = self._post(
            "/graphql",
            "GraphQL query",
            headers={"Authorization": self.token(), "Content-Type": "application/json"},
            json={"query": query, "variables": variables or {}},
        )
        if response.status_code in (401, 403):
            raise JAMFProtectError(
                f"JAMF Protect refused the query (HTTP {response.status_code}). The API client's role "
                f"needs: {self.permissions}."
            )
        try:
            result = response.json()
        except ValueError:
            result = None
        if not isinstance(result, dict):
            raise JAMFProtectError(
                f"Unexpected answer from JAMF Protect (HTTP {response.status_code}, not JSON). "
                "Check the base_url setting."
            )
        if result.get("errors"):
            messages = "; ".join(
                str(err.get("message") if isinstance(err, dict) else err) for err in result["errors"]
            )[:400]
            lowered = messages.lower()
            if "authoriz" in lowered or "permission" in lowered or "denied" in lowered:
                raise JAMFProtectError(
                    f"The API client's role lacks a permission (needed: {self.permissions}). "
                    f"JAMF Protect said: {messages}"
                )
            raise JAMFProtectError(f"JAMF Protect rejected the query: {messages}")
        if response.status_code != 200 or not isinstance(result.get("data"), dict):
            raise JAMFProtectError(
                f"Unexpected answer from JAMF Protect (HTTP {response.status_code}, no data)."
            )
        return result["data"]

    # -- Computers ----------------------------------------------------------

    def list_computers(self, query, hostname_filter, max_pages=1):
        """Returns (items, more): `more` is True when pages were left unread."""
        items = []
        next_token = None
        for _ in range(max_pages):
            data = self.graphql(
                query,
                {"page_size": self.page_size, "next": next_token, "filter": {"hostName": hostname_filter}},
            )
            page = data.get("listComputers") or {}
            items.extend(page.get("items") or [])
            next_token = (page.get("pageInfo") or {}).get("next")
            if next_token is None:
                return items, False
        return items, True

    def lookup(self, hostname, query):
        """Finds the computer(s) for a hostname observable.

        1. exact match on the value;
        2. for a fully qualified name, exact match on its first label;
        3. substring match (case-insensitive), counted and capped at
           MAX_COMPUTERS; a name that differs only by case counts as exact.

        Returns a dict: computers (detailed with `query`), match
        (exact | short-name | contains | none), match_term, matched_total,
        matched_shown, matched_truncated, substring_searched.
        """
        name = clean_hostname(hostname)
        short = name.split(".")[0] if "." in name else None

        for mode, term in (("exact", name), ("short-name", short)):
            if not term:
                continue
            computers, more = self.list_computers(query, {"equals": term})
            if computers:
                return self._lookup_result(mode, term, computers[:MAX_COMPUTERS], len(computers), more, False)

        term = short or name
        if len(term) < MIN_SUBSTRING_LENGTH:
            return self._lookup_result("none", term, [], 0, False, False)

        found, more = self.list_computers(FIND_COMPUTERS_QUERY, {"contains": term}, MAX_SEARCH_PAGES)
        found.sort(key=lambda item: str(item.get("hostName") or "").lower())
        # The exact filter is case-sensitive, the substring one is not: a
        # name that only differs by case is the computer that was asked for.
        same_name = [
            item for item in found if str(item.get("hostName") or "").lower() in (name.lower(), term.lower())
        ]
        mode = "contains"
        if same_name:
            found, more, mode = same_name, False, ("exact" if term == name else "short-name")
        computers = []
        for light in found[:MAX_COMPUTERS]:
            detailed, _ = self.list_computers(query, {"equals": light.get("hostName")})
            same = [item for item in detailed if item.get("uuid") == light.get("uuid")]
            computers.append(same[0] if same else light)
        return self._lookup_result(mode if computers else "none", term, computers, len(found), more, True)

    @staticmethod
    def _lookup_result(match, term, computers, total, more, substring_searched):
        return {
            "computers": computers,
            "match": match,
            "match_term": term,
            "matched_total": total,
            "matched_shown": len(computers),
            "matched_truncated": bool(more or total > len(computers)),
            "matched_total_is_minimum": bool(more),
            "substring_searched": substring_searched,
        }

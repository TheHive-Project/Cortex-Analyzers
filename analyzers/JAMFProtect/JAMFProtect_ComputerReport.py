#!/usr/bin/env python3
from datetime import datetime, timezone

from cortexutils.analyzer import Analyzer

from jamfprotect_common import JAMFProtectClient, JAMFProtectError, age_text, parse_timestamp

LIST_COMPUTERS_QUERY = """
    query listComputers($page_size: Int, $next: String, $filter: ComputerFiltersInput) {
      listComputers(input: { pageSize: $page_size, next: $next, filter: $filter }) {
        items {
          hostName
          serial
          uuid
          updated
          checkin
          connectionStatus
          lastConnection
          lastConnectionIp
          lastDisconnection
          lastDisconnectionReason
          insightsUpdated
          insightsStatsFail
          insightsStatsPass
          insightsStatsUnknown
          version
          signaturesVersion
          installType
          plan {
            id
            uuid
            name
            description
            hash
            logLevel
            created
            updated
          }
          provisioningUDID
          osMajor
          osMinor
          osPatch
          osString
          arch
          certid
          configHash
          created
          kernelVersion
          memorySize
          modelName
          label
          tags
          webProtectionActive
          fullDiskAccess
        }
        pageInfo {
          next
        }
      }
    }
    """


STALE_AFTER_DAYS = 7


def assess(computer, now=None):
    """Summarises whether the agent on this computer can be relied on.

    Returns {"state": ok | attention | unknown, "connected": bool | None,
    "issues": [...], "last_seen": ISO string, "last_seen_age": "3 h"}.
    A closed laptop is disconnected, so a disconnection alone is reported
    but is not treated as a finding about the device.
    """
    now = now or datetime.now(timezone.utc)
    issues = []

    connection = str(computer.get("connectionStatus") or "").strip()
    connected = connection.lower() == "connected" if connection else None

    seen_candidates = [
        parse_timestamp(computer.get(field)) for field in ("checkin", "lastConnection", "lastDisconnection")
    ]
    seen_candidates = [moment for moment in seen_candidates if moment]
    last_seen = max(seen_candidates) if seen_candidates else None
    stale = bool(last_seen and (now - last_seen).days >= STALE_AFTER_DAYS)

    if connected is False:
        since = parse_timestamp(computer.get("lastDisconnection"))
        text = "Agent disconnected" if connection.lower() == "disconnected" else f"Agent not connected ({connection})"
        if since:
            text += f" for {age_text(since, now)}"
        reason = computer.get("lastDisconnectionReason")
        if reason:
            text += f", reason: {reason}"
        issues.append(text + ". Alerts and telemetry may be delayed until it reconnects.")
    if stale and connected is not True:
        issues.append(
            f"No contact for {age_text(last_seen, now)}: what JAMF Protect knows about this Mac is out of date."
        )

    full_disk_access = computer.get("fullDiskAccess")
    if full_disk_access and str(full_disk_access).lower() != "authorized":
        issues.append(
            f"Full Disk Access is {full_disk_access}: the agent cannot see all file activity on this Mac."
        )

    if connected is None and last_seen is None:
        state = "unknown"
    elif issues:
        state = "attention"
    else:
        state = "ok"

    return {
        "state": state,
        "connected": connected,
        "issues": issues,
        "last_seen": last_seen.strftime("%Y-%m-%dT%H:%M:%SZ") if last_seen else None,
        "last_seen_age": age_text(last_seen, now),
        "stale": stale,
    }


class JAMFProtect_ComputerReport(Analyzer):
    def __init__(self):
        Analyzer.__init__(self)
        self.client = JAMFProtectClient(
            self.get_param("config.base_url", None, "Missing JAMF Protect base URL"),
            self.get_param("config.client_id", None, "Missing JAMF Protect client ID"),
            self.get_param("config.password", None, "Missing JAMF Protect API client password"),
            self.get_param("config.page_size", 100),
            permissions="Computers: Read",
        )

    def run(self):
        Analyzer.run(self)
        if self.data_type not in ("hostname", "fqdn"):
            return self.notSupported()

        hostname = self.get_data()

        try:
            result = self.client.lookup(hostname, LIST_COMPUTERS_QUERY)
        except JAMFProtectError as e:
            self.error(str(e))
        except Exception as e:
            self.unexpectedError(e)

        computers = result.pop("computers")
        for computer in computers:
            computer["status"] = assess(computer)

        report = {"hostname": str(hostname).strip(), "found": bool(computers), "computers": computers}
        report.update(result)
        self.report(report)

    def summary(self, raw):
        taxonomies = []
        namespace = "JAMFProtect"
        predicate = "Computer"

        if not raw.get("found"):
            taxonomies.append(self.build_taxonomy("info", namespace, predicate, "Not found"))
            return {"taxonomies": taxonomies}

        computers = raw["computers"]
        if len(computers) > 1:
            total = raw.get("matched_total") or len(computers)
            plus = "+" if raw.get("matched_total_is_minimum") else ""
            taxonomies.append(
                self.build_taxonomy("info", namespace, predicate, f"{total}{plus} name matches")
            )
            return {"taxonomies": taxonomies}

        computer = computers[0]
        status = computer.get("status") or {}
        connection = computer.get("connectionStatus") or "Unknown"
        value = connection
        if status.get("connected") is not True and status.get("last_seen_age"):
            value = f"{connection}, seen {status['last_seen_age']} ago"
        if raw.get("match") == "contains":
            value = f"{connection} (partial match)"
        taxonomies.append(self.build_taxonomy("info", namespace, predicate, value))

        full_disk_access = computer.get("fullDiskAccess")
        if full_disk_access and str(full_disk_access).lower() != "authorized":
            taxonomies.append(
                self.build_taxonomy("suspicious", namespace, "FullDiskAccess", str(full_disk_access))
            )

        return {"taxonomies": taxonomies}

    def artifacts(self, raw):
        # The last connection address is only a pivot when the computer is
        # the one named by the observable, not a neighbour found by substring.
        if raw.get("match") not in ("exact", "short-name") or len(raw.get("computers", [])) != 1:
            return []
        artifacts = []
        for computer in raw.get("computers", []):
            ip = computer.get("lastConnectionIp")
            if ip:
                artifacts.append(
                    self.build_artifact(
                        "ip", ip, tags=[f"hostname={computer.get('hostName')}", "jamf-last-connection-ip"]
                    )
                )
        return artifacts


if __name__ == "__main__":
    JAMFProtect_ComputerReport().run()

#!/usr/bin/env python3
from datetime import datetime, timedelta, timezone
import json

from cortexutils.analyzer import Analyzer

from jamfprotect_common import FIND_COMPUTERS_QUERY, JAMFProtectClient, JAMFProtectError

LIST_ALERTS_QUERY = """
    query listAlerts($page_size: Int, $next: String, $filter: AlertFiltersInput) {
      listAlerts(input: { pageSize: $page_size, next: $next, filter: $filter }) {
        items {
          uuid
          status
          severity
          eventType
          created
          updated
          received
          eventTimestamp
          tags
          actions
          plan {
            id
            name
          }
          json
        }
        pageInfo {
          next
        }
      }
    }
    """

OPEN_STATUSES = {"New", "InProgress"}
SEVERITY_RANK = {"High": 3, "Medium": 2, "Low": 1, "Informational": 0}
VALID_STATUSES = ("New", "InProgress", "Resolved", "AutoResolved")

# Raw events are large. They are kept for the alerts that matter most and
# dropped for the rest, which still link to the console.
MAX_RAW_EVENTS = 10  # per report
MAX_RAW_EVENT_CHARS = 20000
MAX_HEADLINE_CHARS = 300


def extract_headline(details):
    """Pulls a human-readable one-liner out of the alert's opaque `json`
    blob. Most alerts wrap one or more analytic matches under
    `match.facts[].human` (e.g. "Screenshot taken"); raw Endpoint Security
    `exec` events instead carry the executed command under
    `event.exec.args`. Falls back to None if neither shape is present."""
    if not isinstance(details, dict):
        return None

    facts = ((details.get("match") or {}).get("facts")) or []
    humans = [f.get("human") for f in facts if f.get("human")]
    if humans:
        return "; ".join(humans)

    exec_args = ((details.get("event") or {}).get("exec") or {}).get("args")
    if exec_args:
        return " ".join(str(a) for a in exec_args)

    return None


def _dig(value, *path):
    for key in path:
        if not isinstance(value, dict):
            return None
        value = value.get(key)
    return value


def extract_evidence(details):
    """The few facts an analyst wants before opening the raw event: which
    analytic fired, the process and user involved, the command line, and
    whether the agent blocked or quarantined anything. Every field is
    optional because the event shape depends on the event type."""
    if not isinstance(details, dict):
        return None

    evidence = {}
    facts = _dig(details, "match", "facts") or []
    names = [f.get("name") for f in facts if isinstance(f, dict) and f.get("name")]
    if names:
        evidence["analytic"] = ", ".join(names)[:MAX_HEADLINE_CHARS]

    args = _dig(details, "event", "exec", "args")
    if isinstance(args, list) and args:
        command = " ".join(str(a) for a in args)
        evidence["command"] = command[:MAX_HEADLINE_CHARS] + ("..." if len(command) > MAX_HEADLINE_CHARS else "")

    process = _dig(details, "process", "executable", "path")
    if isinstance(process, str) and process:
        evidence["process"] = process[:MAX_HEADLINE_CHARS]

    user = _dig(details, "process", "audit_token", "e_username")
    if isinstance(user, str) and user:
        evidence["user"] = user

    if _dig(details, "match", "blocked") is True or _dig(details, "match", "event", "blocked") is True:
        evidence["blocked"] = True
    if _dig(details, "match", "quarantined") is True:
        evidence["quarantined"] = True

    return evidence or None


MAX_RELATED_PROCESSES = 15
MAX_FACT_TEXT = 600


def _text(value, limit=MAX_FACT_TEXT):
    if value is None or value == "":
        return None
    value = str(value)
    return value[:limit] + ("..." if len(value) > limit else "")


# signingInfo.signerType, as the vendor documents it.
SIGNER_TYPES = {0: "Apple", 1: "App Store", 2: "Developer ID", 3: "Ad hoc", 4: "Unsigned"}
# match.event.type of a file system event, as the vendor documents it.
FILE_EVENT_TYPES = {0: "Created", 1: "Deleted", 3: "Renamed", 4: "Modified", 7: "Created directory"}
USB_EVENT_TYPES = {0: "Device inserted", 1: "Device removed"}
# Hashes proposed as observables per report, worst alerts first.
MAX_HASH_OBSERVABLES = 30


def _when(value):
    """Times come as ISO text in one event format and as epoch numbers in
    the other: always hand the template ISO text in UTC."""
    if isinstance(value, bool) or value in (None, ""):
        return None
    if isinstance(value, (int, float)):
        try:
            seconds = value / 1000.0 if value > 1e11 else value
            return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        except (OverflowError, OSError, ValueError):
            return str(value)
    return str(value)


def _names(value, limit=12):
    """A list of plain names out of a list or an object's keys."""
    if isinstance(value, dict):
        value = list(value)
    if not isinstance(value, list):
        return None
    names = [_text(v, 200) for v in value if isinstance(v, (str, int, float)) and v != ""]
    return names[:limit] or None


def describe_process(role, source):
    """One process of the event as flat, labelled facts. The agent describes a
    process in three shapes (full record, audit token, related entry); every
    field is optional."""
    if not isinstance(source, dict):
        return None
    executable = source.get("executable") if isinstance(source.get("executable"), dict) else {}
    token = source.get("audit_token") if isinstance(source.get("audit_token"), dict) else {}
    signing = source.get("signingInfo") if isinstance(source.get("signingInfo"), dict) else {}
    stat = executable.get("stat") if isinstance(executable.get("stat"), dict) else {}
    command_line = source.get("command_line")
    if not command_line and isinstance(source.get("args"), list):
        command_line = " ".join(str(a) for a in source["args"])
    original_ppid = source.get("original_ppid")
    if original_ppid is None:
        original_ppid = source.get("originalParentPID", source.get("orginalParentPID"))
    flags = source.get("codesigning_flags")
    row = {
        "role": role,
        "path": _text(executable.get("path") or source.get("exec_path") or source.get("path")),
        "command_line": _text(command_line),
        "user": token.get("e_username") or source.get("e_username"),
        "uid": token.get("euid") if token else source.get("euid", source.get("uid")),
        "pid": token.get("pid") if token else source.get("pid"),
        "ppid": source.get("ppid"),
        "sha256": executable.get("sha256") or source.get("sha256"),
        "sha1": executable.get("sha1") or source.get("sha1"),
        "cdhash": source.get("cdhash") or signing.get("cdhash"),
        "signing_id": source.get("signing_id") or signing.get("appid"),
        "team_id": source.get("team_id") or signing.get("teamid"),
        "signer_type": SIGNER_TYPES.get(signing.get("signerType")),
        "signing_status": _text(signing.get("statusMessage"), 200),
        "platform_binary": source.get("is_platform_binary"),
        "start_time": _when(source.get("start_time") or source.get("startTimestamp")),
        "tty": source.get("tty"),
        # Signs of a process that was re-parented or whose code was tampered with.
        "original_ppid": original_ppid if original_ppid != source.get("ppid") else None,
        "session_id": source.get("session_id"),
        "codesigning_flags": "0x{:08x}".format(flags) if isinstance(flags, int) and not isinstance(flags, bool) else None,
        "validation_category": source.get("cs_validation_category"),
        "es_client": True if source.get("is_es_client") is True else None,
        "exit_code": source.get("exitCode"),
        "file_size": stat.get("st_size"),
        "file_created": _when(stat.get("st_birthtimespec")),
        "file_modified": _when(stat.get("st_mtimespec")),
    }
    row = {k: v for k, v in row.items() if v is not None and v != ""}
    return row if len(row) > 1 else None


MAX_RELATED_FILES = 15
MAX_EVENT_FIELDS = 60
MAX_RELATED_ACCOUNTS = 15


def _first(source, *paths):
    """First non-empty value among dotted paths: the agent names the same
    fact differently depending on the event format."""
    for path in paths:
        value = _dig(source, *path.split("."))
        if value not in (None, ""):
            return value
    return None


def describe_file(kind, source):
    """One file or binary the event relates to, as flat facts. Every field
    is optional."""
    if not isinstance(source, dict):
        return None
    downloaded_from = _first(source, "downloadedFrom", "xattrs.com.apple.metadata:kMDItemWhereFroms", "where_from")
    if isinstance(downloaded_from, list):
        downloaded_from = ", ".join(str(v) for v in downloaded_from if v not in (None, ""))
    row = {
        "kind": kind,
        "path": _text(_first(source, "path", "executable.path")),
        "sha256": _first(source, "sha256", "sha256hex", "executable.sha256"),
        "sha1": _first(source, "sha1", "sha1hex", "executable.sha1"),
        "size": _first(source, "size", "stat.st_size"),
        "signing_id": _first(source, "signing_id", "signingInfo.appid"),
        "team_id": _first(source, "team_id", "signingInfo.teamid"),
        "cdhash": _first(source, "cdhash", "signingInfo.cdhash"),
        "signer_type": SIGNER_TYPES.get(_dig(source, "signingInfo", "signerType")),
        "signing_status": _text(_dig(source, "signingInfo", "statusMessage"), 200),
        "platform_binary": source.get("is_platform_binary"),
        "modified": _when(_first(source, "modified", "stat.st_mtimespec")),
        "created": _when(_first(source, "created", "stat.st_birthtimespec")),
        "changed": _when(_first(source, "changed", "stat.st_ctimespec")),
        "downloaded": True if source.get("isDownload") is True else None,
        "downloaded_from": _text(downloaded_from),
        "owner_uid": _first(source, "uid", "stat.st_uid"),
        "attributes": _names(source.get("xattrs")),
        "is_directory": True if source.get("isDirectory") is True else None,
        "is_app_bundle": True if source.get("isAppBundle") is True else None,
        "is_screenshot": True if source.get("isScreenShot") is True else None,
    }
    row = {k: v for k, v in row.items() if v is not None and v != ""}
    return row if len(row) > 1 else None


def extract_facts(details):
    """Everything in the raw event an analyst reads during triage, as labelled
    facts: what fired and why, what the agent did, the processes involved with
    their hashes and signing identity, where and when. The raw event stays
    available below; this is so nobody has to read JSON to find a hash."""
    if not isinstance(details, dict):
        return None
    facts = {}

    match = details.get("match") if isinstance(details.get("match"), dict) else {}
    analytics = []
    for fact in match.get("facts") or []:
        if not isinstance(fact, dict):
            continue
        analytics.append(
            {
                "name": fact.get("name"),
                "description": _text(fact.get("human")),
                "reason": _text(fact.get("match_reason"), 1200),
                "severity": fact.get("severity"),
                "tags": [str(t) for t in fact.get("tags") or []][:12],
                "actions": [a.get("name") for a in fact.get("actions") or [] if isinstance(a, dict) and a.get("name")],
                "version": fact.get("version"),
            }
        )
    if analytics:
        facts["analytics"] = analytics[:10]

    if match:
        facts["outcome"] = {
            "blocked": match.get("blocked"),
            "quarantined": match.get("quarantined"),
            "actions": [a.get("name") for a in match.get("actions") or [] if isinstance(a, dict) and a.get("name")],
            "custom_analytic": match.get("custom"),
        }

    event = {
        "time": details.get("time"),
        "type": details.get("event_type_name"),
        "action_type": details.get("action_type_name"),
        "alert_type": details.get("alert_type"),
    }
    event = {k: v for k, v in event.items() if v not in (None, "")}
    if event:
        facts["event"] = event

    body = details.get("event") if isinstance(details.get("event"), dict) else {}
    processes = [describe_process("Process", details.get("process"))]
    process = details.get("process") if isinstance(details.get("process"), dict) else {}
    other = {}
    for kind, content in body.items():
        if not isinstance(content, dict):
            continue
        processes.append(describe_process("Target", content.get("target")))
        if isinstance(content.get("args"), list) and content["args"]:
            facts["command"] = _text(" ".join(str(a) for a in content["args"]), 2000)
        cwd = content.get("cwd")
        if isinstance(cwd, dict) and cwd.get("path"):
            facts["working_directory"] = _text(cwd["path"])
        # anything else the event names directly: paths, flags, counters
        for key, value in content.items():
            if key in ("target", "args", "cwd", "fds"):
                continue
            if isinstance(value, dict) and isinstance(value.get("path"), str):
                value = value["path"]
            if isinstance(value, (str, int, float, bool)) and value != "":
                other["{}.{}".format(kind, key)] = _text(value)
    # The other event format keeps the event under `match.event`: flat values
    # (a file path, the previous path of a rename, the matched threat), the
    # device of a USB event, and sometimes the process itself.
    flat = match.get("event") if isinstance(match.get("event"), dict) else {}
    kind_name = details.get("eventType") or event.get("type")
    for key, value in flat.items():
        if key == "process":
            processes.append(describe_process("Process", value))
        elif key == "type" and kind_name == "GPFSEvent" and value in FILE_EVENT_TYPES:
            other["event.type"] = "{} ({})".format(FILE_EVENT_TYPES[value], value)
        elif key == "type" and kind_name == "GPUSBEvent" and value in USB_EVENT_TYPES:
            other["event.type"] = "{} ({})".format(USB_EVENT_TYPES[value], value)
        elif key == "timestamp" and isinstance(value, (int, float)) and not isinstance(value, bool):
            other["event.timestamp"] = "{} UTC".format(_when(value).replace("T", " ").rstrip("Z"))
        elif isinstance(value, (str, int, float, bool)) and value != "":
            other["event.{}".format(key)] = _text(value)
    device = flat.get("device") if isinstance(flat.get("device"), dict) else match.get("device")
    if isinstance(device, dict):
        for key, value in device.items():
            if isinstance(value, (str, int, float, bool)) and value != "":
                other["device.{}".format(key)] = _text(value)
    for item in match.get("context") or []:
        if isinstance(item, dict) and item.get("name") and item.get("value") not in (None, ""):
            other["context.{}".format(item["name"])] = _text(item["value"])
    if flat.get("blocked") is True and "outcome" in facts:
        facts["outcome"]["blocked"] = True
    if "type" not in event and details.get("eventType"):
        facts.setdefault("event", event)["type"] = details["eventType"]

    processes.append(describe_process("Parent", process.get("parent_audit_token")))
    processes.append(describe_process("Responsible", process.get("responsible_audit_token")))
    processes = [p for p in processes if p]
    if processes:
        facts["processes"] = processes
    if other:
        facts["event_fields"] = [{"name": k, "value": v} for k, v in sorted(other.items())][:MAX_EVENT_FIELDS]
        facts["event_fields_total"] = len(other)

    host = details.get("host") if isinstance(details.get("host"), dict) else {}
    host = {
        "ips": [str(i) for i in host.get("ips") or []][:10],
        "os": host.get("os"),
        "agent_version": host.get("protectVersion"),
        "hostname": host.get("hostname"),
        "serial": host.get("serial"),
    }
    host = {k: v for k, v in host.items() if v not in (None, "", [])}
    if host:
        facts["host"] = host

    related = _dig(details, "related", "processes")
    if isinstance(related, list) and related:
        rows = []
        for entry in related[:MAX_RELATED_PROCESSES]:
            row = describe_process("Target" if isinstance(entry, dict) and entry.get("is_target") else "Related", entry)
            if row:
                rows.append(row)
        facts["related_processes"] = rows
        facts["related_processes_total"] = len(related)

    files = []
    total_files = 0
    for kind, key in (("Binary", "binaries"), ("File", "files")):
        entries = _dig(details, "related", key)
        if not isinstance(entries, list):
            continue
        total_files += len(entries)
        for entry in entries:
            row = describe_file(kind, entry)
            if row and len(files) < MAX_RELATED_FILES:
                files.append(row)
    if files:
        facts["related_files"] = files
        facts["related_files_total"] = total_files

    for key, id_key in (("users", "uid"), ("groups", "gid")):
        entries = _dig(details, "related", key)
        if not isinstance(entries, list):
            continue
        names = []
        for entry in entries[:MAX_RELATED_ACCOUNTS]:
            if not isinstance(entry, dict):
                continue
            name = _text(entry.get("name"), 100)
            number = entry.get(id_key)
            if name or number is not None:
                names.append({"name": name, "id": number})
        if names:
            facts["related_" + key] = names

    return facts or None


class JAMFProtect_GetAlerts(Analyzer):
    def __init__(self):
        Analyzer.__init__(self)
        self.client = JAMFProtectClient(
            self.get_param("config.base_url", None, "Missing JAMF Protect base URL"),
            self.get_param("config.client_id", None, "Missing JAMF Protect client ID"),
            self.get_param("config.password", None, "Missing JAMF Protect API client password"),
            self.get_param("config.page_size", 100),
            permissions="Computers: Read and Alerts: Read",
        )
        self.days_back = self._int_param("config.days_back", 30, 1, 365)
        self.max_alerts = self._int_param("config.max_alerts", 200, 1, 1000)
        self.raw_events_left = MAX_RAW_EVENTS
        statuses = self.get_param("config.status_filter", []) or []
        if isinstance(statuses, str):
            statuses = [statuses]
        self.status_filter = [s.strip() for s in statuses if isinstance(s, str) and s.strip()]
        unknown = [s for s in self.status_filter if s not in VALID_STATUSES]
        if unknown:
            self.error(
                f"status_filter contains unknown value(s) {', '.join(unknown)}. "
                f"Allowed: {', '.join(VALID_STATUSES)} (case-sensitive)."
            )

    def _int_param(self, name, default, lowest, highest):
        try:
            return max(lowest, min(int(self.get_param(name, default)), highest))
        except (TypeError, ValueError):
            return default

    def find_alerts(self, computer_uuid, since):
        """Returns (alerts, truncated), worst first: open before closed, then
        by severity, then newest."""
        alert_filter = {
            "computerUuid": {"equals": computer_uuid},
            "created": {"greaterThanOrEqual": since},
        }
        if self.status_filter:
            alert_filter["status"] = {"in": self.status_filter}

        alerts = []
        next_token = None
        truncated = False

        while True:
            variables = {
                "page_size": min(self.client.page_size, self.max_alerts - len(alerts)),
                "next": next_token,
                "filter": alert_filter,
            }
            page = self.client.graphql(LIST_ALERTS_QUERY, variables).get("listAlerts") or {}
            alerts.extend(page.get("items") or [])
            next_token = (page.get("pageInfo") or {}).get("next")
            if next_token is None:
                break
            if len(alerts) >= self.max_alerts:
                truncated = True
                break

        for alert in alerts:
            # The `json` field is an AWSJSON scalar (a JSON-encoded string),
            # not a nested GraphQL object - decode it for easier consumption.
            raw_json = alert.pop("json", None)
            details = None
            if raw_json:
                try:
                    details = json.loads(raw_json)
                except (TypeError, ValueError):
                    details = raw_json
            alert["_details"] = details
            alert["_details_chars"] = len(raw_json) if isinstance(raw_json, str) else 0

            headline = extract_headline(details) or alert.get("eventType")
            if headline and len(headline) > MAX_HEADLINE_CHARS:
                headline = headline[:MAX_HEADLINE_CHARS] + "..."
            alert["headline"] = headline
            alert["link"] = f"{self.client.base_url}/alerts/{alert['uuid']}"
            evidence = extract_evidence(details)
            if evidence:
                alert["evidence"] = evidence
            facts = extract_facts(details)
            if facts:
                alert["facts"] = facts

            alert["open"] = alert.get("status") in OPEN_STATUSES
            severity_rank = SEVERITY_RANK.get(alert.get("severity"), -1)
            alert["_priority"] = (10 if alert["open"] else 0) + severity_rank

        # ISO timestamps sort as text; two stable passes give priority
        # descending, then newest first.
        alerts.sort(key=lambda a: str(a.get("created") or ""), reverse=True)
        alerts.sort(key=lambda a: a["_priority"], reverse=True)

        for alert in alerts:
            details = alert.pop("_details")
            chars = alert.pop("_details_chars")
            if details is None:
                continue
            if self.raw_events_left > 0 and chars <= MAX_RAW_EVENT_CHARS:
                alert["details"] = details
                self.raw_events_left -= 1
            else:
                alert["details_omitted"] = True

        return alerts, truncated

    @staticmethod
    def count(alerts):
        open_alerts = [a for a in alerts if a.get("open")]
        ranked = sorted(
            (open_alerts or alerts), key=lambda a: SEVERITY_RANK.get(a.get("severity"), -1), reverse=True
        )
        return {
            "total": len(alerts),
            "open": len(open_alerts),
            "top_open_severity": ranked[0].get("severity") if open_alerts else None,
            "top_severity": ranked[0].get("severity") if ranked else None,
        }

    def run(self):
        Analyzer.run(self)
        if self.data_type not in ("hostname", "fqdn"):
            return self.notSupported()

        hostname = self.get_data()
        since = (datetime.now(timezone.utc) - timedelta(days=self.days_back)).strftime("%Y-%m-%dT%H:%M:%SZ")

        try:
            result = self.client.lookup(hostname, FIND_COMPUTERS_QUERY)
            computers = result.pop("computers")
            for computer in computers:
                alerts, truncated = self.find_alerts(computer["uuid"], since)
                computer["alerts"] = alerts
                computer["alerts_truncated"] = truncated
                computer["counts"] = self.count(alerts)
        except JAMFProtectError as e:
            self.error(str(e))
        except Exception as e:
            self.unexpectedError(e)

        report = {
            "hostname": str(hostname).strip(),
            "found": bool(computers),
            "computers": computers,
            # What was searched, so that "no alerts" can be interpreted.
            "search": {
                "days_back": self.days_back,
                "since": since,
                "statuses": self.status_filter or list(VALID_STATUSES),
                "status_filtered": bool(self.status_filter),
                "max_alerts": self.max_alerts,
            },
        }
        report.update(result)
        self.report(report)

    def artifacts(self, raw):
        """Observables found in the report by Cortex, plus the SHA-256 of the
        processes and files the alerts are about, tagged with their origin.
        Hashes of Apple platform binaries are left out: /bin/sh in an alert
        is context, not an indicator. The tagged hashes are proposed even
        when automatic extraction is turned off for the analyzer: that
        setting only governs what Cortex finds by itself in the text."""
        artifacts = super().artifacts(raw)

        # Text that only looks like an indicator: code signing identifiers
        # (com.apple.curl), event field names (exec.script) and the links to
        # the alerts in the JAMF Protect console.
        noise = set()
        for computer in raw.get("computers", []):
            for alert in computer.get("alerts", []):
                facts = alert.get("facts") or {}
                for row in (facts.get("processes") or []) + (facts.get("related_processes") or []) + (facts.get("related_files") or []):
                    if row.get("signing_id"):
                        noise.add(str(row["signing_id"]).lower())
                for field in facts.get("event_fields") or []:
                    noise.add(str(field.get("name")).lower())
        console = self.client.base_url.lower()
        artifacts = [
            a for a in artifacts
            if str(a.get("data")).lower() not in noise and not str(a.get("data")).lower().startswith(console)
        ]
        # Only when the computer is the one named by the observable.
        if raw.get("match") not in ("exact", "short-name") or len(raw.get("computers", [])) != 1:
            return artifacts

        tagged = {}  # sha256 -> tags
        platform = set()
        for computer in raw.get("computers", []):
            for alert in computer.get("alerts", []):
                facts = alert.get("facts") or {}
                rows = [("jamf-alert-process", row) for row in facts.get("processes") or [] if row.get("role") in ("Process", "Target")]
                rows += [("jamf-alert-file", row) for row in facts.get("related_files") or []]
                for tag, row in rows:
                    apple = row.get("platform_binary") is True or row.get("signer_type") == "Apple"
                    for field in ("sha256", "sha1", "cdhash"):
                        if apple and row.get(field):
                            platform.add(str(row[field]).lower())
                    sha256 = row.get("sha256")
                    if not isinstance(sha256, str) or apple:
                        continue
                    if sha256.lower() not in tagged and len(tagged) >= MAX_HASH_OBSERVABLES:
                        continue
                    tags = tagged.setdefault(sha256.lower(), [])
                    for value in (tag, "hostname={}".format(computer.get("hostName")), "jamf-alert-severity={}".format(alert.get("severity"))):
                        if value not in tags:
                            tags.append(value)

        kept = [
            a for a in artifacts
            if not (a.get("dataType") == "hash" and str(a.get("data")).lower() in (platform | set(tagged)))
        ]
        for sha256, tags in tagged.items():
            if sha256 not in platform:
                kept.append(self.build_artifact("hash", sha256, tags=tags))
        return kept

    def summary(self, raw):
        taxonomies = []
        namespace = "JAMFProtect"
        predicate = "Alerts"

        if not raw.get("found"):
            taxonomies.append(self.build_taxonomy("info", namespace, predicate, "Not found"))
            return {"taxonomies": taxonomies}

        days = (raw.get("search") or {}).get("days_back")
        computers = raw["computers"]
        total = sum(c["counts"]["total"] for c in computers)
        open_count = sum(c["counts"]["open"] for c in computers)
        plus = "+" if any(c.get("alerts_truncated") for c in computers) else ""
        top = max(
            (c["counts"]["top_open_severity"] for c in computers if c["counts"]["top_open_severity"]),
            key=lambda severity: SEVERITY_RANK.get(severity, -1),
            default=None,
        )

        # An open High or Medium detection on the device deserves a look.
        # It says the device may be affected, not that the hostname is
        # hostile, so the level stops at suspicious. No alert in the window
        # is not evidence that the device is clean, so it stays info.
        if total == 0:
            level = "info"
            value = f"None in {days}d"
        elif open_count == 0:
            level = "info"
            value = f"0 open / {total}{plus} in {days}d"
        else:
            level = "suspicious" if top in ("High", "Medium") else "info"
            # Most important part first: TheHive shortens long tags.
            value = f"{open_count} open ({top}) / {total}{plus} in {days}d"
        if len(computers) > 1:
            value += f" ({len(computers)} name matches)"
        elif raw.get("match") == "contains":
            value += " (partial match)"

        taxonomies.append(self.build_taxonomy(level, namespace, predicate, value))
        return {"taxonomies": taxonomies}


if __name__ == "__main__":
    JAMFProtect_GetAlerts().run()

#!/usr/bin/env python3
# encoding: utf-8

import os
import re

import maldoctrace
from cortexutils.analyzer import Analyzer

# A "clean" verdict means that nothing was found, hence not more than "safe"
LEVELS = {"malicious": "malicious", "suspicious": "suspicious", "clean": "safe"}

# MaldocTrace indicator type -> TheHive observable data type
DATA_TYPES = {
    "url": "url",
    "domain": "domain",
    "ipv4": "ip",
    "sha256": "hash",
    "registry": "registry",
    "user_agent": "user-agent",
}


def reports(report):
    """The report and the reports of the files found inside, at any depth."""
    yield report
    for child in report.get("children") or []:
        if child.get("report"):
            yield from reports(child["report"])


def items(report, section):
    """The items of a section in every report, each with the name of its file."""
    for r in reports(report):
        name = (r.get("file") or {}).get("name", "")
        for item in r.get(section) or []:
            yield name, item


def pick(report, section, *keys):
    return [dict({"file": name}, **{k: item.get(k) for k in keys}) for name, item in items(report, section)]


def indicators(report):
    """Deduplicated (data type, value) pairs, in the order of the report."""
    pairs = ((DATA_TYPES.get(i.get("type")), i.get("value")) for _, i in items(report, "indicators"))
    return list(dict.fromkeys(p for p in pairs if all(p)))


class MaldocTraceAnalyzer(Analyzer):
    def __init__(self):
        Analyzer.__init__(self)
        self.timeout = int(self.get_param("config.timeout", 120))
        self.passwords = [p for p in self.get_param("config.passwords", None) or [] if p]
        self.max_artifacts = int(self.get_param("config.max_artifacts", 100))

    def summary(self, raw):
        verdict = raw["verdict"]
        level = LEVELS.get(verdict, "info")
        taxonomies = [
            self.build_taxonomy(level, "MaldocTrace", "Verdict", "{} ({}/100)".format(verdict, raw["risk_score"]))
        ]
        if raw["commands"]:
            taxonomies.append(self.build_taxonomy(level, "MaldocTrace", "Commands", len(raw["commands"])))
        return {"taxonomies": taxonomies}

    def artifacts(self, raw):
        return [
            self.build_artifact(i["type"], i["value"], tags=["MaldocTrace"])
            for i in raw["indicators"][: self.max_artifacts]
        ]

    def run(self):
        if self.data_type != "file":
            self.error("Wrong data type. Expected file")
        path = self.get_param("file", None, "File is missing")
        # The job holds the file under a random name. A script is recognized by
        # its extension too, so it is analyzed under its own name.
        name = os.path.basename(self.get_param("filename", path).replace("\\", "/"))
        name = re.sub(r"[^\w. -]", "_", name)[-100:].strip(" .") or "file"
        try:
            with open(path, "rb") as f:
                report = maldoctrace.analyze_bytes(
                    f.read(), name=name, timeout="{}s".format(self.timeout), passwords=self.passwords
                )
        except (OSError, RuntimeError, ValueError) as e:
            self.error("MaldocTrace failed: {}".format(e))

        commands = pick(report, "commands", "kind", "command_line", "attack")
        findings = pick(report, "static_findings", "kind", "severity", "target", "detail", "attack")
        self.report(
            {
                "verdict": report.get("verdict", "unknown"),
                "risk_score": report.get("risk_score", 0),
                "verdict_reasons": report.get("verdict_reasons") or [],
                "format": report.get("format"),
                "status": report.get("status"),
                "sha256": (report.get("file") or {}).get("sha256"),
                "tool_version": report.get("tool_version"),
                "attack": sorted({t for i in commands + findings for t in i["attack"] or []}),
                "commands": commands,
                "static_findings": findings,
                "decoded_payloads": pick(report, "decoded_payloads", "kind", "language", "file_type", "size", "sha256"),
                "malware_configs": pick(report, "malware_configs", "family", "confidence", "endpoints", "settings"),
                "inner_files": [
                    {"name": r["file"].get("name"), "format": r.get("format"), "verdict": r.get("verdict")}
                    for r in reports(report)
                    if r is not report and r.get("file")
                ],
                "indicators": [{"type": t, "value": v} for t, v in indicators(report)],
            }
        )


if __name__ == "__main__":
    MaldocTraceAnalyzer().run()

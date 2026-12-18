#!/usr/bin/env python3
from cortexutils.analyzer import Analyzer

from jamfprotect_common import JAMFProtectClient, JAMFProtectError

LIST_COMPUTERS_QUERY = """
    query listComputers($page_size: Int, $next: String, $filter: ComputerFiltersInput) {
      listComputers(input: { pageSize: $page_size, next: $next, filter: $filter }) {
        items {
          hostName
          serial
          uuid
          insightsUpdated
          insightsStatsFail
          insightsStatsPass
          insightsStatsUnknown
          scorecard {
            uuid
            label
            description
            section
            pass
            tags
            enabled
          }
        }
        pageInfo {
          next
        }
      }
    }
    """


STATUS_ORDER = {"fail": 0, "disabled": 1, "pass": 2}


class JAMFProtect_ComplianceReport(Analyzer):
    def __init__(self):
        Analyzer.__init__(self)
        self.client = JAMFProtectClient(
            self.get_param("config.base_url", None, "Missing JAMF Protect base URL"),
            self.get_param("config.client_id", None, "Missing JAMF Protect client ID"),
            self.get_param("config.password", None, "Missing JAMF Protect API client password"),
            self.get_param("config.page_size", 100),
            permissions="Computers: Read and Insights: Read",
        )

    @staticmethod
    def process_scorecard(scorecard):
        compliant, noncompliant, disabled = 0, 0, 0
        controls = []

        for item in scorecard or []:
            if not item.get("enabled"):
                disabled += 1
                status = "disabled"
            elif item.get("pass"):
                compliant += 1
                status = "pass"
            else:
                noncompliant += 1
                status = "fail"
            control = {"label": item.get("label"), "section": item.get("section"), "status": status}
            if status == "fail":
                # What the control checks is only worth the space when it failed.
                control["description"] = item.get("description")
                control["tags"] = item.get("tags") or []
            controls.append(control)

        # Failed controls first, then disabled ones, passes last.
        controls.sort(
            key=lambda c: (STATUS_ORDER[c["status"]], str(c.get("section") or ""), str(c.get("label") or ""))
        )

        return {
            "compliant": compliant,
            "noncompliant": noncompliant,
            "disabled": disabled,
            "total": len(controls),
            "controls": controls,
        }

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
            computer["complianceSummary"] = self.process_scorecard(computer.pop("scorecard", None))

        report = {"hostname": str(hostname).strip(), "found": bool(computers), "computers": computers}
        report.update(result)
        self.report(report)

    def summary(self, raw):
        taxonomies = []
        namespace = "JAMFProtect"
        predicate = "Compliance"

        if not raw.get("found"):
            taxonomies.append(self.build_taxonomy("info", namespace, predicate, "Not found"))
            return {"taxonomies": taxonomies}

        computers = raw["computers"]
        if len(computers) > 1:
            taxonomies.append(
                self.build_taxonomy("info", namespace, predicate, f"{len(computers)} name matches")
            )
            return {"taxonomies": taxonomies}

        # Hardening posture is context for the investigation, not a verdict
        # on the device: most managed Macs fail a few benchmark controls, so
        # the level stays informational and the numbers carry the message.
        summary = computers[0]["complianceSummary"]
        level = "info"
        if summary["compliant"] + summary["noncompliant"] == 0:
            # Nothing was evaluated (insights never collected or all controls
            # disabled): that is an absence of data, not a clean result.
            value = "No insights data"
        else:
            value = f"{summary['noncompliant']} failed / {summary['compliant']} passed"
        if raw.get("match") == "contains":
            value += " (partial match)"
        taxonomies.append(self.build_taxonomy(level, namespace, predicate, value))

        return {"taxonomies": taxonomies}


if __name__ == "__main__":
    JAMFProtect_ComplianceReport().run()

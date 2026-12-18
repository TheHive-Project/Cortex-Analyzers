### JAMF Protect Reports

These analyzers query the [JAMF Protect GraphQL API](https://docs.jamf.com/jamf-protect/documentation/Jamf_Protect_API.html) for a `hostname` (or `fqdn`) observable and tell the analyst what JAMF Protect knows about that Mac. They only read.

- **JAMFProtect_ComputerReport**: is this Mac enrolled, is its agent connected and when was it last in contact, does the agent have Full Disk Access, which agent version and plan, then the device details (macOS, model, serial number, enrolment date). The last connection IP address is added as an observable.
- **JAMFProtect_ComplianceReport**: the compliance (insights) scorecard: failed hardening controls first, each with what it checks, then disabled and passed controls behind a count. These are configuration checks, not detections, so the tag is informational.
- **JAMFProtect_GetAlerts**: alerts raised on the Mac within a configurable period, open and most severe first. Each alert shows a one-line summary, the analytic that fired and why, what the agent did (blocked, quarantined), the processes involved with user, command line, hashes and signing identity, the files, users and groups the event relates to, the event's own values (for example the vendor and serial number of a USB device, or the previous path of a renamed file) and a link to the alert in JAMF Protect. The report states the period, the statuses searched and whether the `max_alerts` limit was reached. The command line and the raw event are shown as JAMF Protect returns them.

#### Observables

- ComputerReport proposes the last connection IP address, tagged `jamf-last-connection-ip`.
- GetAlerts proposes the SHA-256 of the processes and files its alerts are about, tagged `jamf-alert-process` or `jamf-alert-file`, with the host name and the alert severity. Apple platform binaries and Apple-signed files are left out, and at most 30 hashes are proposed per report, from the most important alerts first.
- Both only do so when exactly one computer matched the observable by its exact or short name.

#### How the computer is found

1. Exact match on the observable value.
2. For a fully qualified name (`mac01.corp.example.com`), exact match on the short name (`mac01`).
3. Any computer whose name contains the value (not case-sensitive; values shorter than 3 characters are not searched this way). A name that differs only by upper or lower case is treated as an exact match. Otherwise the report opens with a "Partial name match" warning, states how many computers matched and shows at most 5 of them.

"Not found" is a successful answer: the device is not enrolled in this tenant, or is enrolled under another name.

#### What the tags mean

| Tag | Level | Meaning |
|---|---|---|
| `JAMFProtect:Computer="Connected"` / `"Disconnected, seen 3 d ago"` | info | Agent connection state. A closed laptop is disconnected, so this alone is not a finding. |
| `JAMFProtect:FullDiskAccess="..."` | suspicious | Only present when Full Disk Access is not authorized: the agent cannot see all file activity. |
| `JAMFProtect:Compliance="21 failed / 39 passed"` | info | Hardening posture, for context. |
| `JAMFProtect:Alerts="1 open (High) / 4 in 30d"` | suspicious when an alert of severity High or Medium is open, otherwise info | "0 open" or no alert in the period is not proof that the Mac is clean. |
| `...="Not found"` | info | No computer with that name. |

#### Setup

- In JAMF Protect, navigate to **Administrative** > **Account**.
- Create a role with permission **Computers: Read** (add **Insights: Read** for the compliance report and **Alerts: Read** for the alerts report). No write permission is needed.
- Create an API client and assign it that role.
- In Cortex, set `base_url` (`https://<tenant>.protect.jamfcloud.com`), `client_id` and `password` (the API client password).

GetAlerts options: `days_back` (default 30), `max_alerts` per computer (default 200), `status_filter` (empty for all; values `New`, `InProgress`, `Resolved`, `AutoResolved`). To keep reports small, the raw event is included for the 10 most important alerts of a report; the others link to the JAMF Protect console.

Each request has a 30 second timeout. Errors say what to check (credentials, role permission, tenant address, proxy).

#### Reports

![JAMF Protect computer report](assets/JAMFProtect_ComputerReport.png)

![JAMF Protect compliance report](assets/JAMFProtect_ComplianceReport.png)

![JAMF Protect alerts](assets/JAMFProtect_GetAlerts.png)

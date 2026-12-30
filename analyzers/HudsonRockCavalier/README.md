### HudsonRockCavalier

[Hudson Rock](https://www.hudsonrock.com/) collects the logs of infostealer malware (RedLine,
Raccoon, Vidar, ...). This analyzer checks whether an observable shows up in that data, using
Hudson Rock's free Cavalier endpoints. No API key is needed.

A hit means the account or machine was compromised; the observable itself is not malicious.
No hit only means Hudson Rock has not collected a log for it.

#### What it reports

| Data type | Lookup |
| --- | --- |
| `mail` | Email address |
| `other` | Username. Every `other` observable is searched as a username. |
| `ip` | IP address |
| `domain` | Domain |
| `fqdn` | Registered domain of the host: `www.example.org` is searched as `example.org`, and the report says so. |

- **Email, username, IP:** the infected machines, each with computer name, operating system,
  IP address, date compromised, malware path and antivirus when known. Logins, passwords and
  most IP addresses are masked by the service.
- **Domain:** totals only, no names: employee, user and third-party record counts, stealer
  families, password strength, and the login URLs and third-party domains most seen in the logs.

#### Observables extracted

| Search | Extracted | Tags |
| --- | --- | --- |
| Email, username, IP | IP addresses of the infected machines. Masked addresses (`45.243.***.***`) are skipped. | `HudsonRock` |
| Domain | Login URLs of the domain seen in stealer logs: up to 15 employee and 15 client URLs. Masked URLs are skipped. | `HudsonRock`, `employee-login-url` or `client-login-url` |

A captured URL can carry a token, such as an account activation link: check that it is no longer
valid.

#### Tags

| Tag | Level | When |
| --- | --- | --- |
| `HudsonRock:Infostealer="2 machine(s)"` | suspicious | Email, username or IP found on infected machines |
| `HudsonRock:Infostealer="1284 record(s)"` | info | Domain with records |
| `HudsonRock:Infostealer="not found"` | info | Nothing found |

#### Settings

None. The free endpoints have no published documentation or terms: they are the free tier of
a commercial product, and access could change.

#### What leaves Cortex

Every run sends the observable (email, username, IP address or domain) to Hudson Rock. By
default the analyzer does not run on observables above TLP:AMBER or PAP:AMBER (`max_tlp` and
`max_pap` in the analyzer settings).

Nothing is sent for a private or reserved IP address, or for a domain or host name without a
public suffix (`host.corp.local`): the job fails and says so.

Hudson Rock refuses some searches, such as reserved domains (`example.com`) and malformed
emails; the job then fails with the reason given.

#### What is stored in TheHive

Reports hold what Hudson Rock returns about the infected machines: computer names, masked
logins and passwords, IP addresses and the sites where they were captured.

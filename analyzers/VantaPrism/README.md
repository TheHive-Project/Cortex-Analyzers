### VantaPrism

[VantaPrism](https://vantaprism.io) indexes the logs of infostealer malware. This analyzer checks
whether an observable shows up in that data, using the
[free VantaPrism API](https://docs.vantaprism.io/free-osint-api/overview). No account or API key
is needed.

A hit means the account or machine was compromised; the observable itself is not malicious. No
hit does not prove that it is safe.

#### What it reports

| Data type | Lookup | Report |
| --- | --- | --- |
| `mail` | Email address | Infected machines: date compromised, stealer family, operating system, IP address, country, credential count and logins |
| `other` | Username. Every `other` observable is searched as a username. | Same as `mail` |
| `ip` | IP address | Same as `mail` |
| `domain`, `fqdn` | Registered domain: `www.example.org` is searched as `example.org`, and the report says so | Employee and user machine counts, latest compromise dates, stealer families, login pages, third-party services and subdomains |

The API answers in pages of machines. Only the first page is read: when there are more, the report
and the tag show a `+` after the count.

No observables are extracted.

#### Tags

| Tag | Level | When |
| --- | --- | --- |
| `VantaPrism:Infostealer="2 machine(s)"` | suspicious | Email, username or IP address found on infected machines |
| `VantaPrism:Infostealer="1284 machine(s)"` | info | Domain with records |
| `VantaPrism:Infostealer="not found"` | info | Nothing found |

#### Settings

| Name | Required | Description |
| --- | --- | --- |
| `key` | No | VantaPrism API key. It raises the [rate limit](https://docs.vantaprism.io/free-osint-api/rate-limits). |

#### What leaves Cortex

Every run sends the observable to `api.vantaprism.io`. For a host name, only its registered domain
is sent. By default the analyzer does not run on observables above TLP:AMBER or PAP:AMBER.

Nothing is sent for a private or reserved IP address, or for a name without a public suffix
(`host.corp.local`): the job fails and says so.

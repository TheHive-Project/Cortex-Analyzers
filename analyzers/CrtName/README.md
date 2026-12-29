### CrtName

[crt.name](https://crt.name/) indexes the subdomains seen in public Certificate Transparency
logs. This analyzer lists the subdomains of a domain, each with the date it was first seen, most
recent first. No API key is needed.

A subdomain that first appeared a few days ago is often the useful part: a newly issued
certificate can point to infrastructure set up for a campaign.

#### What it reports

| Data type | Lookup |
| --- | --- |
| `domain` | The domain |
| `fqdn` | Registered domain of the host: `www.example.org` is searched as `example.org`, and the report says so. |
| `url` | Registered domain of the URL's host |

- The number of subdomains on file, and the dates of the oldest and most recent ones.
- How many names were first seen in the last 30 days; they are marked `new` in the list.
- For a host name or URL: whether that exact host is on file, and when it was first seen.
- The subdomains, most recently seen first. A popular domain has thousands: the report keeps the
  500 most recent by default (`max_subdomains`), and always gives the total.

#### Observables extracted

The 100 most recently seen subdomains (`max_extracted`) are offered as `fqdn` observables, tagged
`crt.name` and `first-seen:YYYY-MM-DD`. The analyst chooses which ones to import. Wildcard
entries (`*.example.org`) are skipped.

#### Tags

| Tag | Level | When |
| --- | --- | --- |
| `crt.name:Subdomains="108"` | info | Always: the number of subdomains on file |
| `crt.name:NewestSeen="2026-12-23"` | info | Domain observable: date its most recent subdomain was first seen |
| `crt.name:HostFirstSeen="2024-06-21"` | info | Host name or URL observable: date that exact host was first seen, `date unknown` when crt.name lists it without a date, or `not on file` |

#### Settings

| Setting | Default | Meaning |
| --- | --- | --- |
| `max_subdomains` | 500 | Maximum number of subdomains kept in the report, most recently seen first |
| `max_extracted` | 100 | Maximum number of subdomains offered as observables, most recently seen first. 0 to offer none |

The free tier allows 100 requests per IP address per day. crt.name publishes no terms of use,
and access could change.

#### What leaves Cortex

Every run sends the registered domain of the observable to crt.name, never the full URL or host
name. By default the analyzer does not run on observables above TLP:AMBER or PAP:AMBER
(`max_tlp` and `max_pap` in the analyzer settings).

crt.name only searches registered domains. When none can be derived from the observable, as for
an internal host name (`host.corp.local`), nothing is sent and the job fails with that reason.
A public suffix such as `github.io` is refused by crt.name; the job then fails with the reason
given.

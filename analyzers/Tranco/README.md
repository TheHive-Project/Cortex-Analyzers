### Tranco

[Tranco](https://tranco-list.eu/) is a free, research-grade ranking of the one million most popular
domains, built to resist manipulation. This analyzer gives the rank of a `domain` or `fqdn`
observable in the current daily list.

A high rank does not make a domain safe: shared platforms, URL shorteners and hosting services
rank near the top, and attackers use them. Most legitimate domains (internal, regional, low
traffic) are not in the list at all. Every tag is informational.

#### What it reports

- The rank and its band (`top 1k`, `top 10k`, `top 100k`, `top 1M`), or "not in top 1M".
- For a host name that is not ranked itself, the rank of its registered domain, with a warning that
  this says nothing about who controls the host. Hosts under a public suffix such as `blogspot.com`
  or `duckdns.org` are never given the rank of the platform.
- Which list was used: its Tranco identifier, a permanent link to it, and when it was generated.
- Optionally, the domain's recent daily ranks (about five weeks): days ranked, first and last day
  seen, best and worst rank. A domain that entered the ranking a few days ago reads differently from
  one that has been there all month. Tranco ranks more than a million domains, so this also gives
  the rank of a domain that is outside the downloadable top 1M.

#### Tags

| Tag | Level | When |
| --- | --- | --- |
| `Tranco:Rank="top 10k"` | info | Ranked; band shown when `rank_bands` is on (default) |
| `Tranco:Rank="4211"` | info | Ranked; exact rank when `rank_bands` is off |
| `Tranco:Rank="not in top 1M"` | info | Not in the list |

#### Requirements and settings

No API key or registration is needed.

| Setting | Default | Meaning |
| --- | --- | --- |
| `rank_bands` | on | Show a band in the tag instead of the exact rank. The long report always shows both. |
| `rank_history` | off | Fetch the recent daily ranks. See "What leaves Cortex". |
| `cache_ttl_hours` | 24 | Local process only: how long the downloaded list is reused. The list is published once a day. |
| `cache_dir` | system temporary directory | Local process only: where the list is kept (about 25 MB). |

#### When the list is downloaded

- **As a Docker image (the usual way):** every job runs in a new container, so the list (about
  10 MB zipped) is downloaded on every run. `cache_ttl_hours` and `cache_dir` have no effect.
- **As a local process:** the list is kept in `cache_dir` and downloaded again only when it is
  older than `cache_ttl_hours`.

#### What leaves Cortex

By default, nothing about the observable: the analyzer downloads the whole list from
`tranco-list.eu` and looks the domain up locally.

With `rank_history` on, each run sends the looked-up domain to `tranco-list.eu`. That API allows
one query per second; when it refuses, the report says so and still gives the rank. The history is
not requested for TLP:RED observables.

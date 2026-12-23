### Whatoblock_IPLookup

Looks up an IP address in the [whatoblock IP Intelligence API](https://whatoblock.com/documentation/ip-lookup-api)
and returns its verdict, score, reasons, `valid_until` and the evidence behind them as the full report. whatoblock
runs its own sensors: the answer says what an address did against them, such as scanning, login attempts, exploit
attempts or botnet C2 traffic, and whether it belongs to a known service such as a search engine crawler.

#### Requirements

A whatoblock account and an API key from your profile on [whatoblock.com](https://whatoblock.com). Set it as `key`
when you enable the analyzer. A free account has a small daily allowance of lookups, paid plans have more. Every
lookup of a public address counts against the allowance, also when the answer is `not_seen`.

#### Report

The taxonomy level follows the verdict, never the score:

| Verdict | Level |
| --- | --- |
| `malicious` | malicious |
| `suspicious` | suspicious |
| `known_service` | safe |
| `not_seen` | info |

The short report shows `Whatoblock:verdict`, `Whatoblock:reasons` when there are reasons, and `Whatoblock:score`
for a malicious or suspicious address. The score ranks addresses within one verdict and is 0 for the other two.

The long report shows the reasons and earlier reasons, `valid_until`, first and last seen, the window the answer
covers, the network, known bots and networks, botnet C2 links, behaviour tags, CVE tags, ports and a link to the
evidence page (IPv4 only). The verdict holds until `valid_until`. Run the analyzer again before you act on an older
report.

C2 download sources come back as `ip` artifacts tagged `whatoblock:c2-download-source` and linked malware samples
as `hash` artifacts (SHA256) tagged `whatoblock:c2-sample`, ready to import as new observables.

#### Failures

A lookup that does not give an answer ends the job as a failure with the reason, never as a safe or info result:

- a wrong or deleted key. Fix the key before you run more jobs, because repeated refused keys can block the
  client address for a while.
- a used up allowance (`quota_exhausted`). The message says when it resets.
- a rate limit or a busy API that sends no answer after one retry. The analyzer waits for `Retry-After` once when it
  is 60 seconds or less, and sends the same `Idempotency-Key` again, so the retry is never counted twice.
- an answer that is not the expected JSON, a redirect, or an answer that takes longer than a minute.
- an observable that is not a single IPv4 or IPv6 address, such as a network.
- a private, loopback, link local, shared or multicast address, also inside a 6to4, Teredo, NAT64 or IPv4
  compatible IPv6 address. It is never sent. Documentation addresses such as
  `192.0.2.1` are sent: the API answers them as `not_seen` without counting them, which makes them a good first
  test.

#### Configuration notes

The analyzer refuses observables above TLP:AMBER or PAP:AMBER (TLP:AMBER+STRICT, TLP:RED and PAP:RED), because
the address is sent to the API. A job without a TLP or PAP is refused too.

The analyzer uses the proxy and CA certificate settings of Cortex, so it also works behind a proxy that inspects
TLS. It never follows a redirect.

Cortex answers a new run of the same observable within its job cache time (10 minutes by default) with the earlier
report. Set the analyzer's job cache to a few minutes or to 0. Set a rate limit on the analyzer that fits your
allowance, so that automatic runs do not use up the day.

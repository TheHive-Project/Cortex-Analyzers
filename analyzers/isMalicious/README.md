### isMalicious

[isMalicious](https://ismalicious.com) is a threat intelligence service that aggregates threat feeds,
blocklists and enrichment sources into a reputation verdict for IP addresses, domains and URLs.
This analyzer looks up `ip`, `domain` and `fqdn` observables with the `GET /check` endpoint of the
[isMalicious API](https://ismalicious.com/api-docs), at the `standard` enrichment level.

#### Requirements

You need an isMalicious account to use the analyzer; free accounts are available
([plans and quotas](https://ismalicious.com/pricing)).

- `api_key` (required): the **X-API-KEY value** shown under *API credentials* on your isMalicious
  account page, i.e. the Base64 encoding of `apiKey:apiSecret`. Or the API key alone, with its secret
  in `api_secret`: the analyzer then builds the Base64 itself. Either way it is sent as
  `Authorization: Bearer <value>`.
- `api_secret` (optional): the API secret, only when `api_key` holds the API key alone. Leave it
  empty when `api_key` is the X-API-KEY value.

An `api_key` that holds the API key without its secret (and no `api_secret`) fails at once with an
explicit error, before any call: the API refuses it on every request.

- `api_url` (optional): defaults to `https://api.ismalicious.com`. Configurations that still use the
  former default, `https://ismalicious.com`, keep working.

#### Report

- **Status**: derived from the action the API recommends for the observable (`evidence.recommendedAction`,
  see the [API reference](https://ismalicious.com/api-docs)); the long report also shows the action itself.
  Reports stored by an earlier version of the analyzer have no recommended action and are read from the
  `malicious` flag, then from the risk level. The `malicious` flag alone is not the verdict: for an IP
  address it is only set when scanners flag it, so a high-risk IP can carry `malicious: false`.
- **Risk score**: 0-100 with the level computed by the API (`safe`, `low`, `medium`, `high`, `critical`,
  or `inconclusive` when there is too little evidence for a verdict).
- **Classification**, **categories** and **detection sources**: only threat listings are reported as
  detections.
- **Infrastructure**: what the observable is known as (for example `cloud`, `cdn`, `tor-exit`,
  `doh-resolver`), drawn from listings that describe it rather than accuse it. These listings are
  not counted as detection sources.
- **Reputation** counters, geolocation and network (ASN) information when available. Country and ASN are
  returned as `other` artifacts.

#### Taxonomies

| Predicate        | Value                                         | Level                                                              |
| ---------------- | --------------------------------------------- | ------------------------------------------------------------------ |
| `Status`         | from the recommended action, see below        | see below                                                          |
| `Risk Score`     | score and API level, e.g. `72 (high)`         | critical, high: malicious; medium: suspicious; low, safe: safe; inconclusive: info |
| `Category`       | primary classification                        | info                                                               |
| `Sources`        | number of threat listings                     | malicious when the status is malicious, info otherwise             |
| `Infrastructure` | infrastructure attributes, comma separated    | info                                                               |

| Recommended action | `Status` value | Level     |
| ------------------ | -------------- | --------- |
| `block`            | `Malicious`    | malicious |
| `escalate`         | `High risk`    | malicious |
| `review`           | `Suspicious`   | suspicious |
| `monitor`          | `Low risk`     | info      |
| `allow`            | `Not listed`   | safe      |

Without a recommended action (reports stored by an earlier version), a `malicious` flag gives `Malicious`, a
critical or high risk gives `High risk`, a medium risk gives `Suspicious`, and anything else gives `Unknown`
(info). The analyzer never reports `Clean`.

#### Errors

A rejected key (HTTP 401, with the API's explanation), an exhausted rate limit or quota (HTTP 429)
and a redirect from `api_url` are reported as explicit analyzer errors. Redirects are not followed, so the key is only sent to the
configured `api_url`.

### InternetData

Look up an IP address, a domain or an autonomous system with [InternetData](https://internetdata.io/?utm_source=github&utm_medium=referral&utm_campaign=integration-cortex-analyzers).

- **IP address**: the country, the network and AS, the hostname, and whether it is a Tor node or a privacy relay such as iCloud Private Relay. With a paid key it also says whether it is a VPN, a residential, datacenter, mobile, ISP or public proxy, a hosting or CDN address, or a known bot, with the provider behind each where one is known, plus the city, the company and its abuse contact.
- **Domain**: whether it is registered and which DNS record types it has, and with a paid key the records themselves and more.
- **Autonomous system** (`AS15169` or `15169`): its name, country, registry, allocation date and domain, and with a paid key its type, prefixes, peers, upstreams and downstreams.

It works without an API key. An API key goes in `key`: a free one answers the same basics on its organization's quota, and a [paid plan](https://internetdata.io/pricing?utm_source=github&utm_medium=referral&utm_campaign=integration-cortex-analyzers), at the volume you need, answers the rest. It is sent in the `X-Api-Key` header, never in the URL. Private and reserved addresses are not looked up.

The short report shows the address's `Country` and `ASN` and one taxonomy per detection, `suspicious` for a VPN, Tor node or proxy and `info` for a relay, hosting, CDN and bots, each valued with its provider, or `InternetData:Detection="None"` when nothing is detected. When the answer leaves a flag out, as it does without a paid key, that reads `None (partial)`, or `Partial` beside what was detected, since that flag was not checked, and the raw report's `partial` is `true`. A domain shows `Registered`, and an AS its name and `Country`. A key past its organization's quota is refused, so the job fails.

The raw report is the API's JSON answer, plus `partial` for an address, e.g. for a Tor node without a key:

```json
{
  "ip": "185.220.101.1",
  "is_bogon": false,
  "is_tor": true,
  "is_relay": false,
  "is_anycast": false,
  "location": {"continent": "EU", "country": "DE", "country_name": "Germany", "timezone": "Europe/Berlin"},
  "tor": {"provider": "", "provider_name": "", "confidence": "high", "last_seen": "2026-12-15"},
  "relay": {},
  "asn": {"asn": 60729, "name": "Stiftung Erneuerbare Freiheit", "prefix": "185.220.101.0/24", "country": "DE"},
  "hostname": "berlin01.tor-exit.artikel10.org",
  "partial": true
}
```

API reference: [docs.internetdata.io/api](https://docs.internetdata.io/api?utm_source=github&utm_medium=referral&utm_campaign=integration-cortex-analyzers). Privacy: [internetdata.io/privacy](https://internetdata.io/privacy?utm_source=github&utm_medium=referral&utm_campaign=integration-cortex-analyzers).

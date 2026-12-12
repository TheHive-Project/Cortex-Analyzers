# SiberKapan Analyzer

Looks up an observable in [SiberKapan](https://siberkapan.org), a threat intelligence platform based in Turkey. The analyzer uses the public SiberKapan API, so no API key or registration is needed.

## Supported Data Types

- `ip` - IP reputation from SiberKapan's own sensors (honeypots, Fail2ban, nginx and web sensors)
- `domain`, `fqdn` - phishing and malware domain records
- `url` - the hostname of the URL is extracted locally and looked up as a domain. Only the hostname is sent, never the path, query string or credentials of the URL.

## Data Sources

- **IP addresses** come only from SiberKapan's own sensors. The record includes a threat score (0-100), a background noise score and class (mass scanning, focused, opportunistic) over the last 90 days, observed attack types, sensor types, first and last seen dates, ASN and country.
- **Domains** come from SiberKapan's own phishing detection (Certificate Transparency monitoring, mostly brands operating in Turkey) and from the public USOM list of the Turkish national CERT. Each match says whether it is on the exact host or on a parent domain. For example `login.example.test` matches a record for `example.test` as a parent domain match.

## Configuration

| Parameter | Description | Default |
|-----------|-------------|---------|
| `base_url` | Base URL of the SiberKapan API | `https://siberkapan.org` |
| `timeout` | HTTP timeout in seconds | `15` |
| `malicious_score` | IP threat score from which the IP is reported as malicious, lower scores are reported as suspicious | `75` |

## Taxonomies

| Case | Level | Taxonomy |
|------|-------|----------|
| Not listed | info | `SiberKapan:Listed="no"` |
| Listed IP, score >= `malicious_score` | malicious | `SiberKapan:Score="90/100"` |
| Listed IP, lower score | suspicious | `SiberKapan:Score="40/100"` |
| Listed IP with a noise class | info | `SiberKapan:Noise="mass"` |
| Domain with an exact match | malicious | `SiberKapan:Category="Phishing"`, `SiberKapan:Match="exact"` |
| Domain with only a parent domain match | suspicious | `SiberKapan:Category="Phishing"`, `SiberKapan:Match="parent"` |

An observable that is not listed is not necessarily safe, so the analyzer never reports the `safe` level.

## Limits

The public API is rate limited per client IP (about 60 lookups per minute with a short burst). The analyzer reports HTTP 429 responses as an explicit error.

## Related

SiberKapan is also available as a MISP default feed and as a misp-modules expansion module.

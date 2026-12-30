### OTILabs

Look up a domain or hostname with the [OTI Labs Domain Intelligence API](https://oti-labs.com/domain-intelligence-api). One job returns:

- registration: registrar, created, updated and expiry dates, status and nameservers (RDAP, with WHOIS as a fallback)
- DNS records, with the network that runs each address
- the TLS certificate the host serves now: issuer, validity and names
- subdomains, with the ones that resolve now listed apart once that check has run
- SPF, DMARC and DKIM. DKIM is checked for common selectors only

It needs an API key in `key`. A [free key](https://oti-labs.com/free-api-key) gives 1,000 lookups a month, and one job uses one lookup. The key is sent in the `X-OTI-Key` header, never in the URL.

The lookup is not fully passive: OTI Labs' servers resolve the domain, check candidate subdomain names in DNS and open a TLS connection to the host. The domain you look up is sent to OTI Labs.

The short report shows when the domain was registered (`suspicious` when that was less than 30 days ago), how long the certificate is still valid, the DMARC policy and the number of subdomains. A domain that isn't registered reads `OTILabs:Registered="No"`. For a hostname, the registration data is that of the domain it belongs to.

The addresses the domain resolves to are extracted as observables. The subdomains are not, since there can be up to 2,000 of them.

The raw report is the API's JSON answer plus `age_days`, the days since registration. API reference: [oti-labs.com/openapi.json](https://oti-labs.com/openapi.json). Privacy: [oti-labs.com/privacy](https://oti-labs.com/privacy).

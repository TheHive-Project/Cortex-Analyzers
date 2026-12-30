### IPWho

Look up the location and network of an IP address with [IPWho.org](https://www.ipwho.org), an IP geolocation API.

It needs an API key, which goes in `key`. A free key works, within its rate limit; get one at [ipwho.org](https://www.ipwho.org). The key is sent in the `X-API-Key` header, never in the URL. Only public unicast IPv4 and IPv6 addresses are looked up; private, loopback, link-local and multicast addresses are refused before any request is made.

The report holds location and network data only: country, country code, region, city, postal code, coordinates and accuracy radius, and the AS number, AS name, ISP and organization. An IP address location is an estimate, and a field the API has no value for (the region and city can be missing) is `null` in the report and shown as "-". The API's answer has other sections; the analyzer does not read them, so they are not in the report.

The short report shows one `info` taxonomy for the country, the city, the AS number and the organization (or the ISP when there is no organization), or `IPWho:Location="None"` when the API has nothing for the address.

The raw report, e.g. for a US address:

```json
{
  "ip": "76.102.11.203",
  "location": {
    "country": "United States",
    "country_code": "US",
    "region": "California",
    "city": "Los Altos",
    "postal_code": "94022",
    "latitude": 37.3793,
    "longitude": -122.12,
    "accuracy_radius": 10.0
  },
  "network": {
    "asn": 7922,
    "as_name": "Comcast Cable Communications, LLC",
    "isp": "Comcast Cable",
    "organization": "Comcast Cable"
  }
}
```

API reference: [ipwho.org/docs](https://www.ipwho.org/docs).

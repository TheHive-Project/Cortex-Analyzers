# NetBox_IPLookup

Looks an IP address up in a NetBox instance and answers the first triage question for an internal address: what is this host and where does it sit.

For the observable it returns:

- the IP address records matching the address (DNS name, status, role, tenant, VRF, the device or virtual machine and the interface it is assigned to, description);
- the prefixes containing it, most specific first (site, VLAN and its id, role, tenant, status).

## Requirements

A NetBox account with a read-only API token. Only `GET` requests are made to `ipam/ip-addresses` and `ipam/prefixes`.

| Config | Description |
|---|---|
| `url` | Base URL of the NetBox instance, for example `https://netbox.example.com` |
| `token` | API token (under `url`) |

## Notes

- The observable is sent as a query parameter and never interpolated into the request path.
- When several address records exist (for example the same address in different VRFs) all of them are shown.
- An address that is not registered in NetBox is reported as such, not as an error: an undocumented host is itself a finding.

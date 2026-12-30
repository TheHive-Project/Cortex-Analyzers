# Changelog

## [3.12.0](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.12.0) (2026-12-30)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.11.1...3.12.0)

**Merged pull requests:**

-  Velociraptor: robustness improvement [\#1618](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1618) ([nusantara-self](https://github.com/nusantara-self))
- OTXQuery, Shodan: fix summaries that fail [\#1617](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1617) ([gorkemhayan](https://github.com/gorkemhayan))
- Inoitsu: make the analyzer work again [\#1616](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1616) ([gorkemhayan](https://github.com/gorkemhayan))
- HudsonRockCavalier: do not send internal names and addresses [\#1615](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1615) ([gorkemhayan](https://github.com/gorkemhayan))
- Add CrtName analyzer [\#1613](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1613) ([nusantara-self](https://github.com/nusantara-self))
- MISPWarningLists: report once and compare with the main branch [\#1610](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1610) ([RoshFps](https://github.com/RoshFps))
- FireHOL: match whole addresses in ipset files [\#1609](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1609) ([RoshFps](https://github.com/RoshFps))
- Add Hudson Rock Cavalier analyzer [\#1608](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1608) ([nusantara-self](https://github.com/nusantara-self))
- EmlParser: keep attachments that share a name or have no type [\#1606](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1606) ([gorkemhayan](https://github.com/gorkemhayan))
- MsgParser: offer attachments that have a content id [\#1605](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1605) ([gorkemhayan](https://github.com/gorkemhayan))
- VirusTotal: keep the verdict in the summary, fix "Not detected!" tags [\#1604](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1604) ([gorkemhayan](https://github.com/gorkemhayan))
- PaloAltoNGFW: take the observable of an alert by its data type [\#1603](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1603) ([gorkemhayan](https://github.com/gorkemhayan))
- Elasticsearch: keep the hits of every endpoint, search the fields of e-mails [\#1602](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1602) ([Bungic](https://github.com/Bungic))
- Virusshare: do not replace the report of a found hash with "Not Found" [\#1601](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1601) ([Bungic](https://github.com/Bungic))
- Add Tranco analyzer [\#1599](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1599) ([nusantara-self](https://github.com/nusantara-self))
- SendGrid: fail the job when the message is not sent [\#1596](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1596) ([Bungic](https://github.com/Bungic))
- Wazuh: build the active-response request body with json.dumps [\#1590](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1590) ([gorkemhayan](https://github.com/gorkemhayan))
- Nessus: check every address of an fqdn against allowed\_network [\#1589](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1589) ([gorkemhayan](https://github.com/gorkemhayan))
- EmlParser: read a body part without a Content-Type as text/plain [\#1588](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1588) ([gorkemhayan](https://github.com/gorkemhayan))

## [3.11.1](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.11.1) (2026-12-21)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.11.0...3.11.1)

**Merged pull requests:**

- CuckooSandbox: verify the server with the CA file of cert\_path [\#1587](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1587) ([gorkemhayan](https://github.com/gorkemhayan))
- AnyRun: pass the configured browser to URL analyses [\#1586](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1586) ([gorkemhayan](https://github.com/gorkemhayan))
- Nessus: read the allowed\_network setting declared in Nessus.json [\#1585](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1585) ([gorkemhayan](https://github.com/gorkemhayan))
- Splunk: search mail-subject observables as mail\_subject [\#1584](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1584) ([gorkemhayan](https://github.com/gorkemhayan))
- VPNDetection: report ISP proxies [\#1582](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1582) ([UmanShahzad](https://github.com/UmanShahzad))

## [3.11.0](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.11.0) (2026-12-18)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.10.7...3.11.0)

**Closed issues:**

- \[Bug\] EchoTrail\_1\_0 returns HTTP 401 — incompatible with current EchoTrail API [\#1506](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1506)

**Merged pull requests:**

- JAMFProtect: add ComputerReport, ComplianceReport and GetAlerts analyzers [\#1581](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1581) ([nusantara-self](https://github.com/nusantara-self))
- MsgParser 4.0: attachments and body pictures as observables, offline … [\#1580](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1580) ([nusantara-self](https://github.com/nusantara-self))
- Zscaler: stop wildcard entries from blocking shared hosting and shared platforms [\#1579](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1579) ([nusantara-self](https://github.com/nusantara-self))
-  Verify TLS certificates in four analyzers/responders, bump 23 dependencies [\#1578](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1578) ([nusantara-self](https://github.com/nusantara-self))
- isMalicious - Status from the API's recommended action, never "Clean" for a high-risk observable [\#1577](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1577) ([hexablob](https://github.com/hexablob))
- isMalicious - Accept the API key and secret separately, explain a key without its secret [\#1575](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1575) ([hexablob](https://github.com/hexablob))
- clusterhawk api update [\#1573](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1573) ([marvinuku](https://github.com/marvinuku))
- Fix EchoTrail analyzer for the current API \(Bearer auth, /v1/process\) [\#1572](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1572) ([Amogh-DG](https://github.com/Amogh-DG))
- Hunterio: show the API's answer when the search fails [\#1569](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1569) ([Anbu-00001](https://github.com/Anbu-00001))
- NSRL: report "not found" when grep finds nothing [\#1568](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1568) ([Anbu-00001](https://github.com/Anbu-00001))
- HIBP: wait before retrying a rate-limited request [\#1567](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1567) ([Anbu-00001](https://github.com/Anbu-00001))
- PaloAltoNGFW: read the configuration names the responders declare [\#1564](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1564) ([Anbu-00001](https://github.com/Anbu-00001))
- MSRiskIQ: read the project\_visibility parameter [\#1563](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1563) ([Anbu-00001](https://github.com/Anbu-00001))
- URLhaus: fix empty summary for URL, domain and IP results [\#1562](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1562) ([GTosetti](https://github.com/GTosetti))
- Add VPNDetection analyzer [\#1558](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1558) ([UmanShahzad](https://github.com/UmanShahzad))
- Add TweetFeed analyzer [\#1514](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1514) ([0xDanielLopez](https://github.com/0xDanielLopez))

## [3.10.7](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.10.7) (2026-12-04)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.10.6...3.10.7)

**Merged pull requests:**

- Bump pylookyloo to 1.43.2 [\#1566](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1566) ([nusantara-self](https://github.com/nusantara-self))

## [3.10.6](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.10.6) (2026-12-04)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.10.5...3.10.6)

**Merged pull requests:**

- Lookyloo analyzer -  fix failure when categories config is left empty [\#1559](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1559) ([nusantara-self](https://github.com/nusantara-self))
- Bump setuptools from 84.0.0 to 84.1.0 in /analyzers/Cylance [\#1556](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1556) ([dependabot[bot]](https://github.com/apps/dependabot))

## [3.10.5](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.10.5) (2026-11-19)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.10.4...3.10.5)

**Merged pull requests:**

- MsgParser 3.1 - Extract URLs from MSG files [\#1555](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1555) ([nusantara-self](https://github.com/nusantara-self))
- Dependency bumps [\#1554](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1554) ([nusantara-self](https://github.com/nusantara-self))
- Bump setuptools from 84.0.0 to 84.1.0 in /analyzers/DomainTools [\#1542](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1542) ([dependabot[bot]](https://github.com/apps/dependabot))

## [3.10.4](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.10.4) (2026-11-12)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.10.3...3.10.4)

**Merged pull requests:**

- EmlParser - bump pillow version and preview fix [\#1541](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1541) ([nusantara-self](https://github.com/nusantara-self))
- Bump setuptools from 83.0.0 to 84.1.0 in /analyzers/GRR [\#1540](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1540) ([dependabot[bot]](https://github.com/apps/dependabot))
- Bump dnspython from 2.8.0 to 2.9.0 in /analyzers/DNSSinkhole [\#1539](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1539) ([dependabot[bot]](https://github.com/apps/dependabot))
- Bump black from 26.5.1 to 26.10.1 in /analyzers/Jupyter [\#1538](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1538) ([dependabot[bot]](https://github.com/apps/dependabot))
- Bump nbconvert from 7.17.1 to 7.17.2 in /analyzers/Jupyter [\#1537](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1537) ([dependabot[bot]](https://github.com/apps/dependabot))

## [3.10.3](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.10.3) (2026-11-10)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.10.2...3.10.3)

**Merged pull requests:**

- Update Dockerfile - base image from bookworm to trixie [\#1536](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1536) ([nusantara-self](https://github.com/nusantara-self))
- WOT: fix summary\(\) so the analyzer returns a taxonomy [\#1535](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1535) ([arpitjain099](https://github.com/arpitjain099))
- ScanMalware: fix www. lookups and the search link [\#1533](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1533) ([jonaslejon](https://github.com/jonaslejon))
- Bump msgpack from 1.2.2 to 1.2.3 in /analyzers/DomainTools [\#1531](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1531) ([dependabot[bot]](https://github.com/apps/dependabot))
- Bump tornado from 6.5.10 to 6.6 in /responders/Jupyter [\#1530](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1530) ([dependabot[bot]](https://github.com/apps/dependabot))
- Bump dnspython from 2.8.0 to 2.9.0 in /responders/DNS-RPZ [\#1529](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1529) ([dependabot[bot]](https://github.com/apps/dependabot))

## [3.10.2](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.10.2) (2026-10-29)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.10.1...3.10.2)

**Closed issues:**

- New Responder: Suspicious\_Verdict [\#1496](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1496)

**Merged pull requests:**

- TestAnalyzer - Artifacts support [\#1528](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1528) ([nusantara-self](https://github.com/nusantara-self))
- Bump nbconvert from 7.17.1 to 7.17.2 in /responders/Jupyter [\#1524](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1524) ([dependabot[bot]](https://github.com/apps/dependabot))
- Bump setuptools from 84.0.0 to 84.1.0 in /responders/PaloAltoNGFW [\#1523](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1523) ([dependabot[bot]](https://github.com/apps/dependabot))
- Bump black from 26.5.1 to 26.10.1 in /responders/Jupyter [\#1522](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1522) ([dependabot[bot]](https://github.com/apps/dependabot))
- Bump pillow from 12.3.0 to 13.0.0 in /analyzers/QrDecode [\#1521](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1521) ([dependabot[bot]](https://github.com/apps/dependabot))
- Bump pillow from 12.3.0 to 13.0.0 in /analyzers/PDFPreview [\#1519](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1519) ([dependabot[bot]](https://github.com/apps/dependabot))
- ES timeout [\#1512](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1512) ([vpiserchia](https://github.com/vpiserchia))
- \[ANY.RUN Analyzers update\] Add proxy feature, alternative domains, and opt\_automated\_interactivity [\#1511](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1511) ([anyrun-integrations](https://github.com/anyrun-integrations))
- ScanMalware: take a verdict only from a scan of the observable [\#1510](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1510) ([jonaslejon](https://github.com/jonaslejon))
- Bump setuptools from 80.10.2 to 83.0.0 in /analyzers/GRR [\#1509](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1509) ([dependabot[bot]](https://github.com/apps/dependabot))

## [3.10.1](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.10.1) (2026-10-06)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.10.0...3.10.1)

**Merged pull requests:**

- isMalicious - Fix mini-report, count threat listings only, default to the API host [\#1507](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1507) ([hexablob](https://github.com/hexablob))
- Run Dependabot on the 1st and 15th [\#1505](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1505) ([nusantara-self](https://github.com/nusantara-self))
- Security/pin python dependencies [\#1504](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1504) ([nusantara-self](https://github.com/nusantara-self))
- Add Suspicious\_Verdict Responder [\#1503](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1503) ([EnzoCyberSec](https://github.com/EnzoCyberSec))
- Splunk Integration - ES notable status sync [\#1499](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1499) ([nusantara-self](https://github.com/nusantara-self))
- Add ScanMalware analyzer [\#1497](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1497) ([jonaslejon](https://github.com/jonaslejon))
- Add macadress.com analyzer for MAC address enrichment [\#1495](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1495) ([samymassoud](https://github.com/samymassoud))
- Add RDAP analyzer [\#1484](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1484) ([yatuk](https://github.com/yatuk))
- Add XposedOrNot analyzer \(email breach lookup, no API key
  required\) [\#1471](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1471) ([DevaOnBreaches](https://github.com/DevaOnBreaches))

## [3.10.0](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.10.0) (2026-09-03)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.9.3...3.10.0)

**Closed issues:**

- \[FR\] New analyzer: macadress.com \(MAC address enrichment\) [\#1494](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1494)

**Merged pull requests:**

- MSEntraID - GetManagedDevices tentative fix [\#1502](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1502) ([nusantara-self](https://github.com/nusantara-self))
- EmlParser - Security hardening [\#1501](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1501) ([nusantara-self](https://github.com/nusantara-self))
- New analyzer - ThreatFox [\#1500](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1500) ([nusantara-self](https://github.com/nusantara-self))
- CheckPoint Harmony Email & Collaboration - Responders [\#1498](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1498) ([nusantara-self](https://github.com/nusantara-self))
- Add Elastic Security responder to sync alert statuses [\#1493](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1493) ([nusantara-self](https://github.com/nusantara-self))
- MSDefenderOffice365 - Fix wrong json descriptions & output-corrupting error handling [\#1491](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1491) ([3lina](https://github.com/3lina))
- MSDefenderOffice365 - Fix SafeLinks host-detection bypass & misused error handling [\#1490](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1490) ([3lina](https://github.com/3lina))

## [3.9.3](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.9.3) (2026-08-20)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.9.2...3.9.3)

**Merged pull requests:**

- Analyzer dependency updates [\#1492](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1492) ([nusantara-self](https://github.com/nusantara-self))
- CI Dependencies update [\#1489](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1489) ([nusantara-self](https://github.com/nusantara-self))

## [3.9.2](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.9.2) (2026-08-13)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.9.1...3.9.2)

**Closed issues:**

- \[FR\] Clarification based on recent changes [\#1486](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1486)
- \[FR\] ClusterHawk explanations for predictions [\#1476](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1476)

**Merged pull requests:**

- LdapQuery 3.1 - Add configurable TLS security level [\#1488](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1488) ([nusantara-self](https://github.com/nusantara-self))
- Vendor folder renaming / improvements [\#1487](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1487) ([nusantara-self](https://github.com/nusantara-self))
- ClusterHawk - Clarification [\#1485](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1485) ([marvinuku](https://github.com/marvinuku))

## [3.9.1](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.9.1) (2026-08-06)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.9.0...3.9.1)

**Merged pull requests:**

- FileInfo - Update Dockerfile [\#1483](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1483) ([nusantara-self](https://github.com/nusantara-self))
- MSEntraID responders - Fix missing dataType check & update datetime usage [\#1482](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1482) ([3lina](https://github.com/3lina))
- MSEntraID analyzers - Bug fix & 3 new analyzers \(directory roles, sign-ins by IP and risky user\) [\#1481](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1481) ([3lina](https://github.com/3lina))
- Initial commit - MSDefenderForEndpoint analyzers v1 \(device lookup & hash reputation\) [\#1480](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1480) ([3lina](https://github.com/3lina))
- MSDefenderForEndpoint responder - Rename, OAuth v2.0 migration, bug fixes & new action [\#1479](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1479) ([3lina](https://github.com/3lina))

## [3.9.0](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.9.0) (2026-07-28)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.8.9...3.9.0)

**Merged pull requests:**

- MSExchangeOnline - Inbox rules integration [\#1478](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1478) ([nusantara-self](https://github.com/nusantara-self))
- Prediction explanations [\#1477](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1477) ([marvinuku](https://github.com/marvinuku))
- Add PDFPreview Analyzer [\#1473](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1473) ([nusantara-self](https://github.com/nusantara-self))

## [3.8.9](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.8.9) (2026-07-14)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.8.8...3.8.9)

**Closed issues:**

- \[ENG\] Analyzer template missing for GreyNoise version 3.2 [\#1469](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1469)
- \[Bug\] Urlscan.io\_Scan analyzer doesn't work anymore [\#1468](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1468)
- \[FR\] ClusterHawk IPv6 support [\#1459](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1459)
- \[Bug\] Elasticsearch analyzer "keys" field is required but should not be [\#1291](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1291)

**Merged pull requests:**

- Urlscan.io - Fix analyzers & bump to 0.2.0 [\#1472](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1472) ([nusantara-self](https://github.com/nusantara-self))
- Update GreyNoise analyzer template for version 3.2 [\#1470](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1470) ([kiaora17](https://github.com/kiaora17))
- Fix Elasticsearch analyzer TypeError when optional configurations are… [\#1455](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1455) ([jeffrey-theog06](https://github.com/jeffrey-theog06))

## [3.8.8](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.8.8) (2026-06-29)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.8.7...3.8.8)

**Merged pull requests:**

- Analyzers - Security hardening [\#1466](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1466) ([nusantara-self](https://github.com/nusantara-self))
- ANY.RUN - update analyzers description [\#1461](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1461) ([nusantara-self](https://github.com/nusantara-self))

## [3.8.7](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.8.7) (2026-06-19)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.8.6...3.8.7)

**Closed issues:**

- \[FR\] OpenCVE cortex analyzer [\#1236](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1236)

**Merged pull requests:**

- Platform supports IPv6 now, clarification [\#1460](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1460) ([marvinuku](https://github.com/marvinuku))
- Add OpenCVE analyzer [\#1458](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1458) ([thunderstornX](https://github.com/thunderstornX))

## [3.8.6](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.8.6) (2026-06-11)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.8.5...3.8.6)

**Merged pull requests:**

- UnshortenLink - Security Hardening [\#1457](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1457) ([nusantara-self](https://github.com/nusantara-self))
- EmlParser - Security Hardening [\#1456](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1456) ([nusantara-self](https://github.com/nusantara-self))

## [3.8.5](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.8.5) (2026-06-03)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.8.4...3.8.5)

**Closed issues:**

- \[FR\] ClusterHawk prediction response enhancement [\#1451](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1451)
- \[ENG\] Feature Request: Create OVH Cloud Neurons to check Domain Name availability, Buy it & Redirect it. [\#1440](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1440)

**Merged pull requests:**

- Zscaler - URL filtering, Denylist, Cloud Firewall, SecurityExceptions responders [\#1454](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1454) ([nusantara-self](https://github.com/nusantara-self))

## [3.8.4](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.8.4) (2026-05-14)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.8.3...3.8.4)

**Merged pull requests:**

- Changes to prediction responses [\#1452](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1452) ([marvinuku](https://github.com/marvinuku))
- \[ANY.RUN Analyzers update\] Update and improve Sandbox analyzers, add TI Lookup analyzer [\#1449](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1449) ([pro-100-bro](https://github.com/pro-100-bro))

## [3.8.3](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.8.3) (2026-05-06)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.8.2...3.8.3)

**Merged pull requests:**

- MSOffice365 Responder - Fix Dockerfile [\#1450](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1450) ([nusantara-self](https://github.com/nusantara-self))

## [3.8.2](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.8.2) (2026-04-14)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.8.1...3.8.2)

**Merged pull requests:**

- OpenCTI v6 Analyzers [\#1447](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1447) ([nusantara-self](https://github.com/nusantara-self))

## [3.8.1](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.8.1) (2026-04-10)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.8.0...3.8.1)

**Merged pull requests:**

- Cortex XDR - new responder flavors [\#1446](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1446) ([nusantara-self](https://github.com/nusantara-self))
- Add Dockerfile with openssl [\#1444](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1444) ([nusantara-self](https://github.com/nusantara-self))
- Restore original LdapQuery Dockerfile [\#1445](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1445) ([nusantara-self](https://github.com/nusantara-self))

## [3.8.0](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.8.0) (2026-04-06)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.7.13...3.8.0)

**Merged pull requests:**

- GHA - SHA pinning [\#1439](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1439) ([nusantara-self](https://github.com/nusantara-self))
- Checkpoint Harmony Email & Collaboration analyzers [\#1442](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1442) ([nusantara-self](https://github.com/nusantara-self))
- OVH Cloud Analyzers & Responders [\#1441](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1441) ([kiaora17](https://github.com/kiaora17))

## [3.7.13](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.7.13) (2026-03-25)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.7.12...3.7.13)

## [3.7.12](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.7.12) (2026-03-11)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.7.11...3.7.12)

**Merged pull requests:**

- Disable VirustotalDownloader - use newer VirusTotal integrations [\#1437](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1437) ([nusantara-self](https://github.com/nusantara-self))
- AbuseIPDB v2 - support CIDRs & improvements [\#1436](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1436) ([nusantara-self](https://github.com/nusantara-self))
- DomainMailSPFDMARC v1.2 - Support analysis for sender domain in .eml files  [\#1435](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1435) ([nusantara-self](https://github.com/nusantara-self))
- CSFalcon - disable unofficial/deprecated analyzers & responders [\#1434](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1434) ([nusantara-self](https://github.com/nusantara-self))

## [3.7.11](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.7.11) (2026-03-04)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.7.10...3.7.11)

**Merged pull requests:**

- Analyzer templates - Add error templates [\#1433](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1433) ([nusantara-self](https://github.com/nusantara-self))
- Lookyloo - support for categories [\#1432](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1432) ([nusantara-self](https://github.com/nusantara-self))

## [3.7.10](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.7.10) (2026-03-03)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.7.9...3.7.10)

**Merged pull requests:**

- Folder structure - Matching analyzer & responder folder name for same vendor [\#1431](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1431) ([nusantara-self](https://github.com/nusantara-self))
- EmlParser - Extract sender domain & reply-to domain [\#1430](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1430) ([nusantara-self](https://github.com/nusantara-self))

## [3.7.9](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.7.9) (2026-03-02)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.7.8...3.7.9)

**Merged pull requests:**

- Virustotal - save IDS rules and YARA rules as files [\#1428](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1428) ([nusantara-self](https://github.com/nusantara-self))

## [3.7.8](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.7.8) (2026-02-27)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.7.7...3.7.8)

**Merged pull requests:**

- SentinelOne: Add SDL PowerQuery support, fix DV bugs, add DNS Reverse Lookup [\#1429](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1429) ([nusantara-self](https://github.com/nusantara-self))
- Lookyloo - Add ability to configure capture listing public [\#1427](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1427) ([nusantara-self](https://github.com/nusantara-self))
- EmlParser analyzer improvements [\#1426](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1426) ([nusantara-self](https://github.com/nusantara-self))
- Bump aquasecurity/trivy-action from 0.33.1 to 0.34.1 in /.github/workflows [\#1425](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1425) ([dependabot[bot]](https://github.com/apps/dependabot))

## [3.7.7](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.7.7) (2026-02-11)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.7.6...3.7.7)

**Merged pull requests:**

- MSEntraID - Add support for extended search and other datatypes [\#1424](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1424) ([nusantara-self](https://github.com/nusantara-self))
- URLHaus - Error handling improvements [\#1423](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1423) ([nusantara-self](https://github.com/nusantara-self))

## [3.7.6](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.7.6) (2026-02-05)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.7.5...3.7.6)

**Merged pull requests:**

- CI - Publish Catalogs automatically [\#1422](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1422) ([nusantara-self](https://github.com/nusantara-self))
- New Analyzer & Update Responders Watcher [\#1421](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1421) ([ygalnezri](https://github.com/ygalnezri))
- MS Defender Office365 update [\#1418](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1418) ([vpiserchia](https://github.com/vpiserchia))
- Update Elasticsearch Analyzer: [\#1419](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1419) ([vpiserchia](https://github.com/vpiserchia))
- Update MSEntraID analyzers [\#1417](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1417) ([vpiserchia](https://github.com/vpiserchia))
- Update MS Defender Responders [\#1416](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1416) ([vpiserchia](https://github.com/vpiserchia))
- Add tag to artifacts depending on service [\#1414](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1414) ([vpiserchia](https://github.com/vpiserchia))

## [3.7.5](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.7.5) (2026-01-26)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.7.4...3.7.5)

**Merged pull requests:**

- CSFalcon TI Analyzer - Fix query for hashes [\#1420](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1420) ([nusantara-self](https://github.com/nusantara-self))

## [3.7.4](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.7.4) (2026-01-22)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.7.3...3.7.4)

**Merged pull requests:**

- Slack - Fix lookup performance issues [\#1415](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1415) ([nusantara-self](https://github.com/nusantara-self))

## [3.7.3](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.7.3) (2026-01-21)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.7.2...3.7.3)

**Closed issues:**

- \[FR\] Clusterhawk template enhancement [\#1410](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1410)

**Merged pull requests:**

- AbuseIPDB - Report Responder & improvements [\#1411](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1411) ([nusantara-self](https://github.com/nusantara-self))

## [3.7.2](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.7.2) (2026-01-13)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.7.1...3.7.2)

**Merged pull requests:**

- Clusterhawk template enhancement [\#1409](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1409) ([marvinuku](https://github.com/marvinuku))
- Better context for analyzers & responders - integration type / subscription info [\#1408](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1408) ([nusantara-self](https://github.com/nusantara-self))

## [3.7.1](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.7.1) (2026-01-08)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.7.0...3.7.1)

**Closed issues:**

- \[FR\] New Analyzer urlDNA.io [\#1303](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1303)

**Merged pull requests:**

- More vendors rename [\#1407](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1407) ([nusantara-self](https://github.com/nusantara-self))
- feature: add urlDNA.io analyzers [\#1304](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1304) ([redaelli](https://github.com/redaelli))

## [3.7.0](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.7.0) (2026-01-05)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.6.9...3.7.0)

**Merged pull requests:**

- Rename okta folder to correct vendor name [\#1404](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1404) ([nusantara-self](https://github.com/nusantara-self))
- CI - support build for more than 256 analyzers [\#1406](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1406) ([nusantara-self](https://github.com/nusantara-self))
- Folder/vendor structure & subscription/homepage info improvements [\#1405](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1405) ([nusantara-self](https://github.com/nusantara-self))
- Add CrowdStrike Falcon Threat Intelligence analyzer [\#1397](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1397) ([nusantara-self](https://github.com/nusantara-self))

## [3.6.9](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.6.9) (2026-01-02)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.6.8...3.6.9)

**Merged pull requests:**

- Rename jupyter neurons to correct vendor name [\#1403](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1403) ([nusantara-self](https://github.com/nusantara-self))
- rename Cloudflare folder to proper vendor name [\#1402](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1402) ([nusantara-self](https://github.com/nusantara-self))

## [3.6.8](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.6.8) (2025-12-31)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.6.7...3.6.8)

**Merged pull requests:**

- feat: Add isMalicious analyzer for threat intelligence [\#1401](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1401) ([hexablob](https://github.com/hexablob))
- Add Zscaler Internet Access URL Lookup analyzer [\#1400](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1400) ([nusantara-self](https://github.com/nusantara-self))
- add Safelink analyzer files [\#1399](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1399) ([Lohuss](https://github.com/Lohuss))

## [3.6.7](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.6.7) (2025-12-19)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.6.6...3.6.7)

**Merged pull requests:**

- Fix: PaloAltoWildFire typo [\#1398](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1398) ([nusantara-self](https://github.com/nusantara-self))

## [3.6.6](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.6.6) (2025-12-12)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.6.5...3.6.6)

**Merged pull requests:**

- fix: Update Defender API base URL to unified v1.0 endpoint [\#1396](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1396) ([nusantara-self](https://github.com/nusantara-self))

## [3.6.5](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.6.5) (2025-12-11)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.6.4...3.6.5)

**Merged pull requests:**

- ONYPHE : bugfix for running analyzer with data type IP and no hostname field in matching results [\#1395](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1395) ([jimbobnet](https://github.com/jimbobnet))

## [3.6.4](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.6.4) (2025-12-09)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.6.3...3.6.4)

**Merged pull requests:**

- New Orion Malware Analyzer integration [\#1394](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1394) ([meutal](https://github.com/meutal))
- Add Google Threat Intelligence \(GTI\) analyzers [\#1393](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1393) ([avadhsonagara](https://github.com/avadhsonagara))
- Handle arrays as hit results [\#1392](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1392) ([vpiserchia](https://github.com/vpiserchia))

## [3.6.3](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.6.3) (2025-11-11)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.6.2...3.6.3)

**Closed issues:**

- \[FR\] Add ClusterHawk analyzer for IP classification [\#1389](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1389)

**Merged pull requests:**

- Update onyphe\_analyzer.py [\#1391](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1391) ([vpiserchia](https://github.com/vpiserchia))

## [3.6.2](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.6.2) (2025-11-03)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.6.1...3.6.2)

**Merged pull requests:**

- Add ClusterHawk analyzer and template [\#1390](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1390) ([marvinuku](https://github.com/marvinuku))
- Support elasticsearch-py ~= 9.x [\#1388](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1388) ([vpiserchia](https://github.com/vpiserchia))

## [3.6.1](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.6.1) (2025-10-07)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.6.0...3.6.1)

**Merged pull requests:**

- Slack responder - Improvements [\#1387](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1387) ([nusantara-self](https://github.com/nusantara-self))
- Velociraptor - support for b64 api configuration for SaaS deployments [\#1386](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1386) ([nusantara-self](https://github.com/nusantara-self))

## [3.6.0](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.6.0) (2025-10-06)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.5.26...3.6.0)

**Merged pull requests:**

- Update requirements.txt [\#1385](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1385) ([vpiserchia](https://github.com/vpiserchia))
- Add Slack responder to sync created channels into task [\#1384](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1384) ([nusantara-self](https://github.com/nusantara-self))
- CI - Add trivy scans & manual full rebuild [\#1383](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1383) ([nusantara-self](https://github.com/nusantara-self))
- Update Velociraptor Responder [\#986](https://github.com/TheHive-Project/Cortex-Analyzers/pull/986) ([weslambert](https://github.com/weslambert))

## [3.5.26](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.5.26) (2025-09-09)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.5.25...3.5.26)

**Merged pull requests:**

- Analyzer Capa - Fixes [\#1382](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1382) ([nusantara-self](https://github.com/nusantara-self))
- Proofpoint - Fix a typo in folder and neurons name [\#1381](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1381) ([nusantara-self](https://github.com/nusantara-self))
- CI - Build Improvements [\#1380](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1380) ([nusantara-self](https://github.com/nusantara-self))
- Add CIRCL AIL Onion-Lookup Analyzer [\#1379](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1379) ([nusantara-self](https://github.com/nusantara-self))
- Neurons description improvements [\#1378](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1378) ([nusantara-self](https://github.com/nusantara-self))

## [3.5.25](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.5.25) (2025-08-25)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.5.24...3.5.25)

**Merged pull requests:**

- CI - Revert to Python-slim builds for K8S compatibility [\#1377](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1377) ([nusantara-self](https://github.com/nusantara-self))
- Malwarebazaar: Bugfix for new authentication header key [\#1376](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1376) ([bytinbit](https://github.com/bytinbit))
- Analyzers & Responders for testing / development purpose [\#1375](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1375) ([nusantara-self](https://github.com/nusantara-self))

## [3.5.24](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.5.24) (2025-08-18)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.5.23...3.5.24)

**Merged pull requests:**

- Elasticsearch Analyzer: Fix deprecated timeout constructor argument [\#1374](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1374) ([bytinbit](https://github.com/bytinbit))

## [3.5.23](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.5.23) (2025-08-12)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.5.22...3.5.23)

**Closed issues:**

- \[Bug\] GreyNoise - new SDK breaks analyzer [\#1368](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1368)
- Can't run mailer.py responder: "doesn't have image" [\#953](https://github.com/TheHive-Project/Cortex-Analyzers/issues/953)
- \[Bug\] Mailer Responder is checking for recipient tags starting with "mail:" [\#847](https://github.com/TheHive-Project/Cortex-Analyzers/issues/847)
- \[FR\] - Responder Mailer\_1.0 - Add Case number of the subject of the sent email [\#1370](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1370)
- \[Bug\] Cortex Mailer Responder does not add Date header \(per RFC5322\) [\#1222](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1222)

**Merged pull requests:**

- Mailer - Tiny fixes & improvements [\#1372](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1372) ([nusantara-self](https://github.com/nusantara-self))
- AbuseIPDB 1.1 - Contextual improvements / Analyzer template  [\#1371](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1371) ([nusantara-self](https://github.com/nusantara-self))

## [3.5.22](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.5.22) (2025-08-01)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.5.21...3.5.22)

**Merged pull requests:**

- Slack integration - Create Channel / War room [\#1369](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1369) ([nusantara-self](https://github.com/nusantara-self))
- \[greynoise\] Updates analyzer to support GreyNoise v3 API [\#1367](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1367) ([bradchiappetta](https://github.com/bradchiappetta))

## [3.5.21](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.5.21) (2025-07-30)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.5.20...3.5.21)

**Merged pull requests:**

- MSEntraID - Enhancements & bug fixes [\#1366](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1366) ([nusantara-self](https://github.com/nusantara-self))

## [3.5.20](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.5.20) (2025-07-28)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.5.19...3.5.20)

**Merged pull requests:**

- Various small improvements [\#1365](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1365) ([nusantara-self](https://github.com/nusantara-self))

## [3.5.19](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.5.19) (2025-07-24)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.5.18...3.5.19)

**Merged pull requests:**

- JA4 FoxIO - JA4 fingerprint analyzer [\#1364](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1364) ([nusantara-self](https://github.com/nusantara-self))
- Gatewatcher - Add new features [\#1363](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1363) ([ghost](https://github.com/ghost))
- URLHaus - Add API Key requirement [\#1362](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1362) ([Lohuss](https://github.com/Lohuss))

## [3.5.18](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.5.18) (2025-06-23)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.5.17...3.5.18)

**Closed issues:**

- \[FR\] BitcoinAbuse analyzer fails – upstream API migrated to ChainAbuse [\#1360](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1360)

**Merged pull requests:**

- Migrates BitcoinAbuse analyzer to new ChainAbuse [\#1361](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1361) ([nusantara-self](https://github.com/nusantara-self))

## [3.5.17](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.5.17) (2025-06-13)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.5.16...3.5.17)

**Merged pull requests:**

- Added the n8n responder [\#1359](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1359) ([elohim666](https://github.com/elohim666))

## [3.5.16](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.5.16) (2025-06-06)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.5.15...3.5.16)

**Merged pull requests:**

- Fix links for Joe Sandbox analyzer [\#1358](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1358) ([nusantara-self](https://github.com/nusantara-self))

## [3.5.15](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.5.15) (2025-05-27)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.5.14...3.5.15)

**Merged pull requests:**

- Add Lookyloo analyzer [\#1357](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1357) ([PoloOctopus](https://github.com/PoloOctopus))

## [3.5.14](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.5.14) (2025-05-26)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.5.13...3.5.14)

**Closed issues:**

- \[FR\] CIRCL Vulnerability-Lookup Analyzer [\#1352](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1352)

**Merged pull requests:**

- Add CIRCL Vulnerability-Lookup analyzer [\#1356](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1356) ([nusantara-self](https://github.com/nusantara-self))

## [3.5.13](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.5.13) (2025-05-23)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.5.12...3.5.13)

**Closed issues:**

- MISP Analyzer \(misp:2 image\) fails with 'input: null' and 'worker didn't generate output file' on Python 3.13.3 [\#1355](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1355)

**Merged pull requests:**

- Fix analyzer: incompatible ctx.io api \[Malwares\] [\#1350](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1350) ([Ignatella](https://github.com/Ignatella))

## [3.5.12](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.5.12) (2025-05-07)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.5.11...3.5.12)

**Merged pull requests:**

- New Analyzer & Responders Watcher [\#1353](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1353) ([ygalnezri](https://github.com/ygalnezri))

## [3.5.11](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.5.11) (2025-04-17)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.5.10...3.5.11)

**Closed issues:**

- New Analyzer - LupovisProwlAnalyzer [\#1277](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1277)

**Merged pull requests:**

- MSEntra ID - Fix short reports [\#1349](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1349) ([nusantara-self](https://github.com/nusantara-self))
- Fix analyzer: remove missing fields \[TorBlutmagie\]  [\#1348](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1348) ([Ignatella](https://github.com/Ignatella))
- Added new LupovisProwlAnalyzer \#1277 [\#1278](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1278) ([stacsirt](https://github.com/stacsirt))

## [3.5.10](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.5.10) (2025-04-11)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.5.9...3.5.10)

**Closed issues:**

- \[Bug\] MSEntraID - User Principal Names may produce invalid key [\#1346](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1346)

**Merged pull requests:**

- MSEntra ID - Use GUIDs instead of UPNs for better compatibility [\#1347](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1347) ([nusantara-self](https://github.com/nusantara-self))

## [3.5.9](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.5.9) (2025-04-04)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.5.8...3.5.9)

**Merged pull requests:**

- Various improvements & fixes [\#1345](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1345) ([nusantara-self](https://github.com/nusantara-self))

## [3.5.8](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.5.8) (2025-03-31)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.5.7...3.5.8)

**Merged pull requests:**

- CI & docker images - update, improvements, fixes [\#1344](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1344) ([nusantara-self](https://github.com/nusantara-self))

## [3.5.7](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.5.7) (2025-03-28)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.5.6...3.5.7)

## [3.5.6](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.5.6) (2025-03-28)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.5.5...3.5.6)

## [3.5.5](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.5.5) (2025-03-28)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.5.4...3.5.5)

## [3.5.4](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.5.4) (2025-03-28)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.5.3...3.5.4)

**Closed issues:**

- \[FR\] CI Refactor - ARM64 support & GHCR migration [\#1343](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1343)

**Merged pull requests:**

- CI Refactor - GHCR.io migration / ARM64 Support [\#1341](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1341) ([nusantara-self](https://github.com/nusantara-self))
- CI Refactor - GHCR.io migration / ARM64 Support [\#1342](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1342) ([nusantara-self](https://github.com/nusantara-self))

## [3.5.3](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.5.3) (2025-03-18)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.5.2...3.5.3)

**Closed issues:**

- \[Bug\] Zscaler Analyzer v1.3 failing execution [\#1268](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1268)
- zscaler \[Bug\] [\#1217](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1217)
- OpenCTI analyzers not working [\#1122](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1122)
- \[Bug\]OpenCTI analyzer 'Unknown type \"CryptographicKey\" [\#1120](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1120)
- \[Bug\] Unknown type "X509V3ExtensionsType" Python Error in OpenCTI Anlyzers [\#1104](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1104)
- tfa [\#1081](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1081)
- \[FR\] IntezerCommunity search by hash [\#1026](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1026)
- OpenCTi connector issue : \_\_init\_\_\(\) takes from 3 to 5 positional arguments but 6 were given [\#994](https://github.com/TheHive-Project/Cortex-Analyzers/issues/994)
- \[Bug\] Cortex Analyzer OpenCTI  [\#919](https://github.com/TheHive-Project/Cortex-Analyzers/issues/919)
- \[FR\] Support of http\(s\) proxies in OpenCTI Analyzer [\#814](https://github.com/TheHive-Project/Cortex-Analyzers/issues/814)
- Zscaler Analyzer [\#424](https://github.com/TheHive-Project/Cortex-Analyzers/issues/424)

**Merged pull requests:**

- TestAnalyzer - Add Unicode data output [\#1340](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1340) ([nusantara-self](https://github.com/nusantara-self))
- ZScaler - Clearer configuration [\#1339](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1339) ([nusantara-self](https://github.com/nusantara-self))
- Ibmxfe updates [\#1040](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1040) ([viviandsilva](https://github.com/viviandsilva))
- OTX query does not have actionable intelligence [\#1036](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1036) ([viviandsilva](https://github.com/viviandsilva))
- \[IntezerCommunity\] Added support for hash \(sha256\) type [\#1029](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1029) ([vivekmittal](https://github.com/vivekmittal))

## [3.5.2](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.5.2) (2025-03-14)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.5.1...3.5.2)

**Merged pull requests:**

- Various Analyzer templates improvements [\#1338](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1338) ([nusantara-self](https://github.com/nusantara-self))
- Added support for ONYPHE Ctiscan and ActiveScan analyzers. Updated existing analyzers. [\#1333](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1333) ([jimbobnet](https://github.com/jimbobnet))

## [3.5.1](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.5.1) (2025-03-13)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.5.0...3.5.1)

**Closed issues:**

- \[Bug\]  Cortex Elasticsearch Analyzer Error [\#1189](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1189)
- \[Bug\] Splunk Analyzers [\#1180](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1180)
- \[Bug\] Talos Reputation analyzer is not working [\#1145](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1145)
- \[Bug\] TalosReputation analyser returns error "Unexpected Error: Detected a Cloudflare version 2 challenge, This feature is not available in the opensource \(free\) version." [\#1084](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1084)
- \[Bug\] Splunk analyser missing cortexutils [\#936](https://github.com/TheHive-Project/Cortex-Analyzers/issues/936)
- Splunk Search Analyzer [\#97](https://github.com/TheHive-Project/Cortex-Analyzers/issues/97)
- \[Bug\] Unable to use IP-API analyzer [\#1265](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1265)

**Merged pull requests:**

- CERTatPassiveDNS - Improvements [\#1337](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1337) ([nusantara-self](https://github.com/nusantara-self))
- IP-API - Improvements & Pro license support [\#1336](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1336) ([nusantara-self](https://github.com/nusantara-self))

## [3.5.0](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.5.0) (2025-03-12)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.4.4...3.5.0)

**Closed issues:**

- \[Bug\] Fortiguard Captcha [\#1192](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1192)
- \[FR\] Update to Ldap\_Query to support the observable type account [\#1187](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1187)
- Umbrella Analyzer API not supported [\#1155](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1155)
- \[FR\] Add Palo Alto Cortex XDR responder [\#1103](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1103)
- \[FR\] Netcraft Takedown service responder [\#1052](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1052)
- \[FR\] PaloAlto Wildfire responder [\#1051](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1051)
- missing users field in Azure Token revoker responder: [\#1034](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1034)
- \[FR\] Yara: Support GitHub repositories for YARA rules [\#1328](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1328)
- \[ENG\] Feature Request: LdapQuery could import Observables, Tags, Custom Fields [\#1326](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1326)
- \[FR\] Smaller and updated Docker images based on Alpine [\#1166](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1166)

**Merged pull requests:**

- Mailer responder needs to be fixed when checking description [\#1059](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1059) ([priamai](https://github.com/priamai))
- Fix TeamCymru analyzer [\#1335](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1335) ([nusantara-self](https://github.com/nusantara-self))
- Deprecation support for analyzers & responders in CI [\#1334](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1334) ([nusantara-self](https://github.com/nusantara-self))
- Yara 3.0 - Performance improvements & hard limit [\#1332](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1332) ([nusantara-self](https://github.com/nusantara-self))
- Add Test analyzer [\#1331](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1331) ([nusantara-self](https://github.com/nusantara-self))
- Update Umbrella.py [\#1330](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1330) ([Noatun](https://github.com/Noatun))
- Yara analyzer version 3.0 - GitHub repositories support [\#1329](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1329) ([nusantara-self](https://github.com/nusantara-self))
- LdapQuery3.0: Import Observables, Tags and Custom Fields [\#1327](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1327) ([kiaora17](https://github.com/kiaora17))
- Alpine docker images support + dockerfile & Requirements.txt cleanup [\#1325](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1325) ([nusantara-self](https://github.com/nusantara-self))
- CI - improvements [\#1324](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1324) ([nusantara-self](https://github.com/nusantara-self))
- MSEntraID - Additional Analyzers & Responders + Improvements [\#1317](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1317) ([nusantara-self](https://github.com/nusantara-self))
- Paloalto wildfire responder [\#1054](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1054) ([korteke](https://github.com/korteke))

## [3.4.4](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.4.4) (2025-02-07)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.4.3...3.4.4)

**Closed issues:**

- \[FR\] - Feedback for the MSEntraID Responder [\#1302](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1302)
- \[Bug\] Elasticsearch analyzer does not work with index that has no @timestamp field [\#1290](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1290)

**Merged pull requests:**

- CI - Fixes and improvements [\#1323](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1323) ([nusantara-self](https://github.com/nusantara-self))
- Update Elasticsearch Analyzer to not fail when @timestamp has no mapping in searched indices [\#1322](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1322) ([vpiserchia](https://github.com/vpiserchia))
- Shuffle - Support all datatypes as trigger for responder [\#1321](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1321) ([nusantara-self](https://github.com/nusantara-self))
- CSFalcon Spotlight -- fix filename [\#1320](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1320) ([nusantara-self](https://github.com/nusantara-self))
- Rename thehive template for ES [\#1314](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1314) ([vpiserchia](https://github.com/vpiserchia))
- Fix AnyRun Analyzer for data type 'file' [\#1313](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1313) ([backb1](https://github.com/backb1))
- DShield - exception resolved in ipv6 address [\#1037](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1037) ([viviandsilva](https://github.com/viviandsilva))

## [3.4.3](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.4.3) (2025-01-16)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.4.2...3.4.3)

**Closed issues:**

- \[FR\] Crowdstrike Falcon: support custom base URL [\#1309](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1309)

**Merged pull requests:**

- utils improvements [\#1311](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1311) ([nusantara-self](https://github.com/nusantara-self))
- Crowdstrike Falcon - Custom Base URL support [\#1310](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1310) ([nusantara-self](https://github.com/nusantara-self))

## [3.4.2](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.4.2) (2024-12-26)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.4.1...3.4.2)

**Closed issues:**

- \[FR\] CrowdStrike Falcon - Implement TheHive custom user-agent [\#1306](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1306)
- \[FR\] Analyzer for observable validation [\#1305](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1305)
- \[FR\] New Analyzer: Axur Ioc's \(WIP\) [\#1190](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1190)

**Merged pull requests:**

- Add ValidateObservable analyzer [\#1308](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1308) ([nusantara-self](https://github.com/nusantara-self))
- CrowdStrike Falcon - Implement TheHive custom user-agent across integrations [\#1307](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1307) ([nusantara-self](https://github.com/nusantara-self))
- feat\(c25\): adds cluster25's cortex analyzer [\#1241](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1241) ([Mv35](https://github.com/Mv35))
- Implemented Axur ioc's analyzer [\#1191](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1191) ([Paulovgarcia](https://github.com/Paulovgarcia))

## [3.4.1](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.4.1) (2024-12-17)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.4.0...3.4.1)

**Merged pull requests:**

- Capa Analyzer - auto-download latest capa binary [\#1301](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1301) ([nusantara-self](https://github.com/nusantara-self))
- Domaintools dependency issues [\#1300](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1300) ([nusantara-self](https://github.com/nusantara-self))
- Fix anyrun\_analyzer.py for submit file [\#1299](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1299) ([dollce](https://github.com/dollce))
- add proxies to phishtank\_checkurl.py [\#1298](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1298) ([Labuiga](https://github.com/Labuiga))

## [3.4.0](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.4.0) (2024-12-09)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.3.8...3.4.0)

**Closed issues:**

- \[FR\] Enhance Crowdstrike Falcon integration with TheHive  [\#1296](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1296)

**Merged pull requests:**

- Multiple Analyzers & Responders for CrowdstrikeFalcon [\#1297](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1297) ([nusantara-self](https://github.com/nusantara-self))
- Capa Analyzer - Code improvements [\#1295](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1295) ([nusantara-self](https://github.com/nusantara-self))

## [3.3.8](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.3.8) (2024-11-08)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.3.7...3.3.8)

**Closed issues:**

- \[Bug\] OpenCTI Analyzer [\#1280](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1280)
- \[Bug\] Requirements don't get installed for new responder [\#1259](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1259)
- \[Bug\] Fortiguard parser error [\#1228](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1228)
- \[Bug\]\[URLhaus\_2\_0\] - Empty summary for positive results [\#1210](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1210)
- \[FR\] Add Microsoft 365 Defender responder for Tenant Allow/Block List [\#1102](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1102)
- \[FR\] Add EchoTrail analyzer [\#1099](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1099)
- \[Bug\] KnowBe4 Responder Missing Config Options [\#1086](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1086)
- \[FR\] JAMF Protect Prevent list responder [\#1292](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1292)
- \[FR\] Add AWS Lambda responder [\#1289](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1289)
- \[FR\] Censys Analyzer v2 [\#1287](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1287)
- \[FR\] Fix the version of TheHive4py dependencies in existing responders [\#1281](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1281)
- \[Bug\] Phistank analyzer failing [\#1276](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1276)
- New Analyzer: QrDecode [\#1274](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1274)
- \[FR\] Update Triage Analyzer to Configure Sandbox API [\#1263](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1263)
- \[FR\] mail-subject dataType should be used instead of mail\_subject [\#1260](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1260)
- \[FR\] EclecticIQ Responder [\#1257](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1257)
- \[FR\] EclecticIQ Analyser [\#1255](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1255)
- \[FR\] Added capabilities/features for Microsoft Defender for Endpoint responder [\#1229](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1229)
- \[FR\]Binalyze AIR responder [\#1218](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1218)
- AWX Responder [\#1213](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1213)
- Add a responder to send case information to Telegram [\#1132](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1132)
- Hybrid Analysis Analyzer not working anymore [\#1090](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1090)
- \[FR\] DNSDumpster analyzer [\#1056](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1056)
- \[FR\] Okta User Lookup Analyzer [\#1047](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1047)
- Abuse\_Finder\_3\_0 \[KeyError: '\\s'\] [\#940](https://github.com/TheHive-Project/Cortex-Analyzers/issues/940)
- TorBlutmagie\_1\_0 doesn't work \[Bug\] [\#829](https://github.com/TheHive-Project/Cortex-Analyzers/issues/829)
- New Analyzer: Fireeye Capa \(WIP\) [\#822](https://github.com/TheHive-Project/Cortex-Analyzers/issues/822)

**Merged pull requests:**

- Update urlcategory.py [\#1154](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1154) ([lucamemini](https://github.com/lucamemini))
- Netcraft Cortex responder [\#1053](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1053) ([korteke](https://github.com/korteke))
- Update analyzers & responders upgrade guide [\#1294](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1294) ([nusantara-self](https://github.com/nusantara-self))
- Add JAMF Protect Prevent List responder [\#1293](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1293) ([nusantara-self](https://github.com/nusantara-self))
- Refactor Censys Analyzer for Censys API Version 2 [\#1288](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1288) ([nusantara-self](https://github.com/nusantara-self))
- MSEntraID Folder structure & naming adjustments [\#1286](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1286) ([nusantara-self](https://github.com/nusantara-self))
- Rename & rework existing Azure AD analyzer & responder for Entra ID name change [\#1285](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1285) ([nusantara-self](https://github.com/nusantara-self))
- utils improvements [\#1284](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1284) ([nusantara-self](https://github.com/nusantara-self))
- Add DNSDumpster analyzer templates [\#1283](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1283) ([nusantara-self](https://github.com/nusantara-self))
- Pin thehive4py package version to 1.8.x [\#1282](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1282) ([nusantara-self](https://github.com/nusantara-self))
- Added QrDecode Analyzer [\#1275](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1275) ([EnzoCyberSec](https://github.com/EnzoCyberSec))
- \[CrowdSec\] Update analyzer \(1.0 =\> 1.1\) [\#1273](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1273) ([julienloizelet](https://github.com/julienloizelet))
- SpamHausDBL fix: replace query function \(not working\) with resolve function [\#1272](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1272) ([emalderson](https://github.com/emalderson))
- PhishTank fix: add User-Agent header to make phishtank api work again [\#1271](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1271) ([emalderson](https://github.com/emalderson))
- KasperskyTIP fix: previously ignored category orange now is malicious [\#1270](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1270) ([emalderson](https://github.com/emalderson))
- Handle invalid UTF-8 bytes during decode for emlParser [\#1267](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1267) ([nusantara-self](https://github.com/nusantara-self))
- Add AWS Invoke Lambda responder [\#1266](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1266) ([nusantara-self](https://github.com/nusantara-self))
- \#1263 Update Triage Analyzer [\#1264](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1264) ([rpitts-recordedfuture](https://github.com/rpitts-recordedfuture))
- Quick updates [\#1262](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1262) ([vpiserchia](https://github.com/vpiserchia))
- add dataType mail-subject [\#1261](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1261) ([Guiiix](https://github.com/Guiiix))
- EclecticIQ responder [\#1258](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1258) ([deepanshu-eiq](https://github.com/deepanshu-eiq))
- Added EclecticIQ Analyser [\#1256](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1256) ([deepanshu-eiq](https://github.com/deepanshu-eiq))
- Filters format migration for OpenCTI 5.12 [\#1245](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1245) ([evost](https://github.com/evost))
- Update Gatewatcher CTI Analyzer for 'unknown' risk [\#1232](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1232) ([ghost](https://github.com/ghost))
- Fixes and added features to Defender for endpoints responder [\#1225](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1225) ([louismaxx](https://github.com/louismaxx))
- TheHive Binalyze integration [\#1219](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1219) ([binalyze-murat](https://github.com/binalyze-murat))
- Added responder for Ansible AWX [\#1215](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1215) ([Timmu91](https://github.com/Timmu91))
- Azure sign in retriever [\#1212](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1212) ([jahamilto](https://github.com/jahamilto))
- Duo Account Bypass Mode \(Correction\) [\#1208](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1208) ([jahamilto](https://github.com/jahamilto))
- Azure Token Revoker Responder [\#1207](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1207) ([jahamilto](https://github.com/jahamilto))
- added responder input to Shuffle API call [\#1194](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1194) ([tbi88](https://github.com/tbi88))
- FalconCrowstrikeCustomIOC Responder v2 [\#1188](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1188) ([nicoctn](https://github.com/nicoctn))
- When you get whenCreated attribute datetime fix [\#1181](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1181) ([p1kusmie](https://github.com/p1kusmie))
- Cloudflare Account IP Access List Responder [\#1177](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1177) ([nickbabkin](https://github.com/nickbabkin))
- Add a responder to send case information to Telegram [\#1163](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1163) ([alexkolnik](https://github.com/alexkolnik))
- Search users in Okta. [\#1157](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1157) ([mjleesment](https://github.com/mjleesment))
- AnyRun Sandbox Analyzer v1.1 [\#1142](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1142) ([nolsen311](https://github.com/nolsen311))
- bump abuse\_finder [\#1135](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1135) ([Augustin-FL](https://github.com/Augustin-FL))
- Update of NERD analyzer [\#1121](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1121) ([vaclavbartos](https://github.com/vaclavbartos))
- \[FIX\] HybridAnalysis API V2 [\#1117](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1117) ([X0x1RG9f](https://github.com/X0x1RG9f))
- Update TorBlutMagie to point to alternative domain [\#1114](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1114) ([red-ship-it](https://github.com/red-ship-it))
- Updated Censys Analyzer for latest API [\#1083](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1083) ([Gandalf098](https://github.com/Gandalf098))
- Make analyzer work with template [\#1061](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1061) ([ch0wm3in](https://github.com/ch0wm3in))
- DNSdumpster analyzer. Initial commit. [\#1058](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1058) ([korteke](https://github.com/korteke))
- cortexutils not installed in RT4 Responder Docker Image [\#1055](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1055) ([hajjiwajih](https://github.com/hajjiwajih))
- Add Capa Analyzer [\#1027](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1027) ([weslambert](https://github.com/weslambert))

## [3.3.7](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.3.7) (2024-04-11)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.3.6...3.3.7)

**Closed issues:**

- \[Bug\] MISP\_2\_1 analyzer [\#1249](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1249)
- 'Triage' analyzer adapation to fit Recorded Future solution \(based on Triage\) [\#1237](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1237)
- \[Bug\] Proofpoint error: "Unexpected Error: Strings must be encoded before hashing" [\#1250](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1250)

**Merged pull requests:**

- \#1250 fix: use file\_digest to hash file [\#1251](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1251) ([To-om](https://github.com/To-om))

## [3.3.6](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.3.6) (2024-02-16)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.3.5...3.3.6)

**Closed issues:**

- \[Bug\] CrowdSec Analyzer: requests module missing [\#1227](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1227)

**Merged pull requests:**

- Update requirements.txt [\#1248](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1248) ([nusantara-self](https://github.com/nusantara-self))
- Update requirements.txt [\#1247](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1247) ([cyberpescadito](https://github.com/cyberpescadito))

## [3.3.5](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.3.5) (2024-02-05)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.3.4...3.3.5)

**Merged pull requests:**

- Updated ONYPHE documentation. Fixed potential naming conflict with legacy analyzer.  [\#1244](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1244) ([jimbobnet](https://github.com/jimbobnet))
- New ONYPHE Search, ASM and Vulnscan analyzers. Updated Summary Analyzer.  [\#1242](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1242) ([jimbobnet](https://github.com/jimbobnet))
- Fix missing requirements.txt in CrowdSec Analyzer [\#1224](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1224) ([AlteredCoder](https://github.com/AlteredCoder))
- StamusNetworks: fix error on empty network info [\#1220](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1220) ([regit](https://github.com/regit))

## [3.3.4](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.3.4) (2024-01-10)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.3.3...3.3.4)

**Closed issues:**

- New Analyzer: QR Code Parser [\#1238](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1238)
- \[FR\] Include additional intelligence from Recorded Future enrichment [\#1231](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1231)
- \[Bug\] Virustotal Analyzer Docker stuck "In Progress" [\#1239](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1239)

## [3.3.3](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.3.3) (2023-12-28)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.3.2...3.3.3)

**Closed issues:**

- \[Bug\] Misp Analyzer [\#1235](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1235)

**Merged pull requests:**

- fix build for Autofocus and MalwareClustering [\#1233](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1233) ([vdebergue](https://github.com/vdebergue))
- Fix build for several analyzers & responders [\#1230](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1230) ([vdebergue](https://github.com/vdebergue))
- \#1231 Update Recorded Future Analyzer [\#1234](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1234) ([rpitts-recordedfuture](https://github.com/rpitts-recordedfuture))
- Update Elasticsearch analyzer with unix format  [\#1023](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1023) ([ajrios33](https://github.com/ajrios33))

## [3.3.2](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.3.2) (2023-08-28)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.3.1...3.3.2)

**Closed issues:**

- \[Bug\] sveral fixes for 3.3.1 [\#1214](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1214)

**Merged pull requests:**

- Fix/sekoiaio analyzer [\#1216](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1216) ([TonioRyo](https://github.com/TonioRyo))

## [3.3.1](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.3.1) (2023-08-18)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.3.0...3.3.1)

## [3.3.0](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.3.0) (2023-08-16)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.2.9...3.3.0)

**Closed issues:**

- \[FR\] Azure Sign In Retriever [\#1211](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1211)
- \[Bug\] Azure Revoke Session Token Responder [\#1202](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1202)
- \[FR\] Add Bypass option for Duo Security responder [\#1200](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1200)
- Missing requirements from analyzers [\#1171](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1171)
- \[Bug\] Checkpoint responder not building [\#1209](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1209)
- \[Bug\] VirusTotal get report ip\_addresses do not return 'resolutions' [\#1204](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1204)
- \[Bug\] VirusTotal get report ip\_addresses do not return report summary [\#1203](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1203)
- \[Bug\] OpenCTI Analyser [\#1182](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1182)
- \[FR\] Rename LastInfoSec Analyzer to Gatewatcher and add feature [\#1152](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1152)
- HarfangLab responder contribution [\#1125](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1125)

**Merged pull requests:**

- Adding 'Object' key to event filters [\#1185](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1185) ([cyberpescadito](https://github.com/cyberpescadito))
- Rectified a typo error and added a requirement, Added a requirements.txt file [\#1172](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1172) ([Black-Pearl25](https://github.com/Black-Pearl25))
- \[NEW\] Jupyter analyzer+responder for Cortex [\#1199](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1199) ([LetMeR00t](https://github.com/LetMeR00t))
- Fix analyzer and long report templates [\#1196](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1196) ([TonioRyo](https://github.com/TonioRyo))
- Editing bug related to https://github.com \#1182 [\#1183](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1183) ([FormindMPO](https://github.com/FormindMPO))
- Rename 'LastInfoSec' analyzer to 'Gatewatcher CTI' and add feature [\#1153](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1153) ([remydewa](https://github.com/remydewa))
- fix lacking json enclosure [\#1144](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1144) ([topi-chan](https://github.com/topi-chan))
- HarfangLab EDR responder contribution [\#1126](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1126) ([Pierre-HarfangLab](https://github.com/Pierre-HarfangLab))

## [3.2.9](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.2.9) (2023-05-04)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.2.8...3.2.9)

**Closed issues:**

- \[FR\] in-progress - Analyzer - Crowdstrike API to enrich observables [\#1176](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1176)

## [3.2.8](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.2.8) (2023-03-09)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.2.7...3.2.8)

**Closed issues:**

- \[Bug\] Eml Parser except Exception as e: error \(Extra Spaces\) in parse.py [\#1168](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1168)

## [3.2.7](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.2.7) (2023-03-09)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.2.6...3.2.7)

**Merged pull requests:**

- fix: unexpected identations [\#1167](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1167) ([GDumail](https://github.com/GDumail))

## [3.2.6](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.2.6) (2023-03-02)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.2.5...3.2.6)

**Merged pull requests:**

- CrowdSec: Set user agent of crowdsec analyzer to crowdsec-cortex/v1.0.0 [\#1164](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1164) ([sbs2001](https://github.com/sbs2001))

## [3.2.5](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.2.5) (2023-03-01)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.2.4...3.2.5)

## [3.2.4](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.2.4) (2023-03-01)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.2.3...3.2.4)

**Closed issues:**

- \[Bug\] Analyzer Crt\_sh\_Transparency\_Logs\_1\_0 not working [\#1139](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1139)
- \[Bug\] Analyzer GoogleDNS\_resolve\_1\_0\_0 not working [\#1136](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1136)
- \[Bug\] Container for analyzer FalconSandbox missing dependencies [\#1108](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1108)
- \[FR\] New Analyzer: Palo Alto Wildfire Sandbox [\#910](https://github.com/TheHive-Project/Cortex-Analyzers/issues/910)
- \[Bug\] error with emlparser  [\#1162](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1162)
- \[Bug\] ProofPoint\_Lookup\_1\_0 fails with "Strings must be encoded before hashing" [\#1160](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1160)
- \[Bug\] Analyzer Maltiverse\_Report\_1\_0 type url not working [\#1140](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1140)
- \[Bug\] Censys analyzer not working [\#1134](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1134)

**Merged pull requests:**

- Use github actions for CI [\#1165](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1165) ([vdebergue](https://github.com/vdebergue))
- \#1160 Encode string before hashing [\#1161](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1161) ([To-om](https://github.com/To-om))
- \#1086 Fix type in KnowBe4 configuration item [\#1159](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1159) ([To-om](https://github.com/To-om))

## [3.2.3](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.2.3) (2022-11-09)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.2.2...3.2.3)

**Closed issues:**

- \[Bug\] Falcon Responder: update python path [\#1131](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1131)
- \[Bug\] Virustotal not working correctly with proxy settings [\#1130](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1130)
- \[Bug\] MSDefender Responder has no module named cortexutils [\#1107](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1107)

## [3.2.2](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.2.2) (2022-10-27)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.2.1...3.2.2)

**Closed issues:**

- update version of Emlparser report template [\#1129](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1129)

## [3.2.1](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.2.1) (2022-10-25)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.2.0...3.2.1)

**Closed issues:**

- \[Bug\] fix perms on main programs [\#1128](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1128)

## [3.2.0](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.2.0) (2022-10-21)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.1.1...3.2.0)

**Closed issues:**

- \[FR\] Upgrade OpenCTI analyzer for v4 compatibility [\#929](https://github.com/TheHive-Project/Cortex-Analyzers/issues/929)
- Updates for documentation website [\#1113](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1113)
- Build and manage images of private and custom analyzers/responders [\#1112](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1112)
- little improvements [\#1110](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1110)
- \[FR\] Virustotal Analyzer and VT API v3? \(v2 will go offline soon\)  [\#1012](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1012)
- \[FR\] Verifalia analyzer [\#1007](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1007)
- \[FR\] ThreatMiner analyzer [\#1005](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1005)
- \[FR\] Kaspersky Threat Intelligence Portal analyzer [\#1003](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1003)
- \[FR\] IP-API analyzer [\#1001](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1001)
- \[FR\] CheckPhish Analyzer [\#997](https://github.com/TheHive-Project/Cortex-Analyzers/issues/997)
- \[FR\] Bitcoin Abuse Analyzer [\#995](https://github.com/TheHive-Project/Cortex-Analyzers/issues/995)
- \[FR\] SentinelOne Hash Blacklister \(Responder\) [\#781](https://github.com/TheHive-Project/Cortex-Analyzers/issues/781)

**Merged pull requests:**

- KasperskyTIP analyzer [\#1004](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1004) ([pjuhas](https://github.com/pjuhas))
- Implement Microsoft 365 Defender responder [\#1124](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1124) ([joeslazaro-cdw](https://github.com/joeslazaro-cdw))
- Implement Palo Alto Cortex XDR responder [\#1123](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1123) ([joeslazaro-cdw](https://github.com/joeslazaro-cdw))
- Add Crowdsec CTI analyzer [\#1116](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1116) ([CERT-ARKEA](https://github.com/CERT-ARKEA))
- Virustotal v3 [\#1111](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1111) ([lamachin3](https://github.com/lamachin3))
- Improved emlParser [\#1109](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1109) ([lamachin3](https://github.com/lamachin3))
- Implement EchoTrail analyzer [\#1100](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1100) ([joeslazaro-cdw](https://github.com/joeslazaro-cdw))
- Implement CIS MCAP analyzer [\#1098](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1098) ([joeslazaro-cdw](https://github.com/joeslazaro-cdw))
- Implement Palo Alto WildFire analyzer [\#1094](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1094) ([joeslazaro-cdw](https://github.com/joeslazaro-cdw))
- feat: Improve templates for SEKOIA analyzers [\#1093](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1093) ([Darkheir](https://github.com/Darkheir))
- Add authentication option for Maltiverse [\#1087](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1087) ([jlopezzarza](https://github.com/jlopezzarza))
- Add additional taxonomy for IPinfo [\#1085](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1085) ([dafal](https://github.com/dafal))
- Verifalia analyzer [\#1008](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1008) ([pjuhas](https://github.com/pjuhas))
- ThreatMiner analyzer [\#1006](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1006) ([pjuhas](https://github.com/pjuhas))
- IP-API analyzer [\#1002](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1002) ([pjuhas](https://github.com/pjuhas))
- CheckPhish analyzer [\#1000](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1000) ([pjuhas](https://github.com/pjuhas))
- Bitcoin Abuse analyzer [\#999](https://github.com/TheHive-Project/Cortex-Analyzers/pull/999) ([pjuhas](https://github.com/pjuhas))
- added initial sentinelOne responder [\#782](https://github.com/TheHive-Project/Cortex-Analyzers/pull/782) ([jobscry](https://github.com/jobscry))

## [3.1.1](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.1.1) (2022-06-21)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.1.0...3.1.1)

**Closed issues:**

- \[Bug\]   programs are missing executable permission [\#1106](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1106)
- \[Bug\] Can't install dependencies for MSDefenderEnpoints [\#1105](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1105)
- \[Bug\] Docker image CIRCLHashlookup built without the execute bit on the python script [\#1101](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1101)
- \[Bug\] Shuffle\_1\_0 docker Permission denied [\#1091](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1091)
- \[Bug\]  Elasticsearch\_Analysis\_1\_0  docker Permission denied [\#1089](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1089)

## [3.1.0](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.1.0) (2022-06-20)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.0.3...3.1.0)

**Closed issues:**

- \[FR\] CIRCLHashlookup 1.1  [\#1077](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1077)
- \[Bug\]FalconCustomIOC Endpoint changed [\#1075](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1075)
- \[FR\] Allow analysts to mark an untouched task to not be deleted when closing the case [\#1072](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1072)
- \[QUESTION\] Get analyser jobs per case ? [\#1070](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1070)
- \[FR\] Get analyser jobs per case [\#1067](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1067)
- \[DOC\] How to create custom Analyzers or Responders catalogs [\#1060](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1060)
- \[Bug\] VirusTotal\_GetReport\_3\_0 Error 403 [\#946](https://github.com/TheHive-Project/Cortex-Analyzers/issues/946)
- \[Bug\] CortexNeurons error parsing version in analyzer.json or responder.json [\#901](https://github.com/TheHive-Project/Cortex-Analyzers/issues/901)
- System proxy settings not set using global configuration  [\#884](https://github.com/TheHive-Project/Cortex-Analyzers/issues/884)
- \[Bug\] EmlParser reports does not display correctly on small screens [\#1042](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1042)
- \[Bug\] Ldap\_Query\_2\_0 Cortex Analyzer uid\_search\_field is missing Error [\#1030](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1030)
- \[FR\] Zscaler analyzer \(New\) [\#982](https://github.com/TheHive-Project/Cortex-Analyzers/issues/982)
- \[FR\] Cylance analyzer \(New\) [\#980](https://github.com/TheHive-Project/Cortex-Analyzers/issues/980)
- Censys analyzer is failing [\#917](https://github.com/TheHive-Project/Cortex-Analyzers/issues/917)
- \[FR\] Develop Responder for Microsoft Defender for Endpoint [\#908](https://github.com/TheHive-Project/Cortex-Analyzers/issues/908)
- Analyzer for Crowdstrike Falcon X - Sandbox [\#796](https://github.com/TheHive-Project/Cortex-Analyzers/issues/796)

**Merged pull requests:**

- Update: CIRCLHashlookup 1.1 [\#1076](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1076) ([nsmfoo](https://github.com/nsmfoo))
- feat: Add analyzer looking into SEKOIA's observables [\#1073](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1073) ([Darkheir](https://github.com/Darkheir))
- Issue:1030 Ldap\_Query\_2\_0\_Fix uid\_search\_field attribute when reading… [\#1031](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1031) ([psyopm](https://github.com/psyopm))
- Update README.md [\#1025](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1025) ([staf711](https://github.com/staf711))
- Updated JSB analyzer [\#1022](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1022) ([iamELG](https://github.com/iamELG))
- New analyzers and templates for RiskIQ Illuminate [\#1013](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1013) ([aeetos](https://github.com/aeetos))
- Mailer Responder | Create requirements.txt [\#990](https://github.com/TheHive-Project/Cortex-Analyzers/pull/990) ([du5hyant](https://github.com/du5hyant))
- Zscaler analyzer [\#981](https://github.com/TheHive-Project/Cortex-Analyzers/pull/981) ([nsmfoo](https://github.com/nsmfoo))
- Cylance analyzer [\#979](https://github.com/TheHive-Project/Cortex-Analyzers/pull/979) ([nsmfoo](https://github.com/nsmfoo))
- A number of small enhancements to TheHive templates [\#951](https://github.com/TheHive-Project/Cortex-Analyzers/pull/951) ([buzzdeee](https://github.com/buzzdeee))
- New responder for Microsoft defender for Endpoints [\#909](https://github.com/TheHive-Project/Cortex-Analyzers/pull/909) ([korteke](https://github.com/korteke))
- Velociraptor: Add upload functionality for flow results [\#852](https://github.com/TheHive-Project/Cortex-Analyzers/pull/852) ([weslambert](https://github.com/weslambert))
- Added a Analyzer for Crowdstrikes Falcon X Sandbox [\#797](https://github.com/TheHive-Project/Cortex-Analyzers/pull/797) ([foenyxxyneof](https://github.com/foenyxxyneof))

## [3.0.3](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.0.3) (2021-11-15)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.0.2...3.0.3)

**Closed issues:**

- \[BUG\] error=2, No such file or directory when running responder [\#1041](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1041)
- \[Bug\] FileInfo cannot build successfully [\#1019](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1019)
- \[Bug\]\[EMLParser\] incomplete headers [\#976](https://github.com/TheHive-Project/Cortex-Analyzers/issues/976)

## [3.0.2](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.0.2) (2021-08-05)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.0.1...3.0.2)

## [3.0.1](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.0.1) (2021-07-29)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/3.0.0...3.0.1)

## [3.0.0](https://github.com/TheHive-Project/Cortex-Analyzers/tree/3.0.0) (2021-07-27)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/2.9.7...3.0.0)

**Closed issues:**

- \[FR\] Hashlookup \(CIRCL\) [\#1014](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1014)
- \[FR\] Improve MISP analyzer results [\#984](https://github.com/TheHive-Project/Cortex-Analyzers/issues/984)
- \[Bug\] Malware Clustering - py2neo [\#983](https://github.com/TheHive-Project/Cortex-Analyzers/issues/983)
- Update Cyberprotect Analyzer [\#973](https://github.com/TheHive-Project/Cortex-Analyzers/issues/973)
- \[FR\] Update GreyNoise Analyzer to support Community API [\#969](https://github.com/TheHive-Project/Cortex-Analyzers/issues/969)
- \[FR\] New Analyzer: Diario [\#966](https://github.com/TheHive-Project/Cortex-Analyzers/issues/966)
- \[FR\] Analyzer for Scirius Security Platform [\#958](https://github.com/TheHive-Project/Cortex-Analyzers/issues/958)
- \[Improvement\] EmlParser: manage report new observables of type 'file' [\#937](https://github.com/TheHive-Project/Cortex-Analyzers/issues/937)
- \[FR\] GreyNoise V3 - API update [\#912](https://github.com/TheHive-Project/Cortex-Analyzers/issues/912)
- \[Doc\] Check schema flavor json files [\#900](https://github.com/TheHive-Project/Cortex-Analyzers/issues/900)
- FileInfo: Add default value for manalyze\_enable [\#881](https://github.com/TheHive-Project/Cortex-Analyzers/issues/881)
- Improve DShield   [\#879](https://github.com/TheHive-Project/Cortex-Analyzers/issues/879)
- \[Bug\] Mail Responder recipient address not found in tags [\#860](https://github.com/TheHive-Project/Cortex-Analyzers/issues/860)
- \[OSCD Initiative\] Develop Responder for Gmail [\#859](https://github.com/TheHive-Project/Cortex-Analyzers/issues/859)
- \[OSCD Initiative\] Develop Responder for Azure Active Directory [\#858](https://github.com/TheHive-Project/Cortex-Analyzers/issues/858)
- \[OSCD Initiative\] Develop Responder for Palo Alto NGFW [\#855](https://github.com/TheHive-Project/Cortex-Analyzers/issues/855)
- \[FR\] Update AnyRun Analyzer to include privacy setting [\#853](https://github.com/TheHive-Project/Cortex-Analyzers/issues/853)
- \[Bug\] OTXQuery\_2\_0 analyzer does not work [\#850](https://github.com/TheHive-Project/Cortex-Analyzers/issues/850)
- \[Bug\] Wazuh Responder Not Working [\#844](https://github.com/TheHive-Project/Cortex-Analyzers/issues/844)
- New Analyzer: ElasticSearch Query [\#841](https://github.com/TheHive-Project/Cortex-Analyzers/issues/841)
- \[FR\] Merge new VMRay Analyzer [\#824](https://github.com/TheHive-Project/Cortex-Analyzers/issues/824)
- \[Bug\] CIRCLPassiveSSL uncaught exception on unexpected server behavior [\#805](https://github.com/TheHive-Project/Cortex-Analyzers/issues/805)
- \[improvements\] EMLParser: ensure observables are reported only once and detect URL in HTML messages  [\#793](https://github.com/TheHive-Project/Cortex-Analyzers/issues/793)
- Add Analyzer for GRR [\#570](https://github.com/TheHive-Project/Cortex-Analyzers/issues/570)
- New Analyser: Strings [\#315](https://github.com/TheHive-Project/Cortex-Analyzers/issues/315)

**Merged pull requests:**

- Updated VMRay Analyzer [\#959](https://github.com/TheHive-Project/Cortex-Analyzers/pull/959) ([53A-1](https://github.com/53A-1))
- update full report link for VirusTotal GetReport Template [\#950](https://github.com/TheHive-Project/Cortex-Analyzers/pull/950) ([buzzdeee](https://github.com/buzzdeee))
- Change the link back to VirusTotal Template using content.permalink [\#948](https://github.com/TheHive-Project/Cortex-Analyzers/pull/948) ([buzzdeee](https://github.com/buzzdeee))
- Feature/update docs [\#947](https://github.com/TheHive-Project/Cortex-Analyzers/pull/947) ([dadokkio](https://github.com/dadokkio))
- virustotal flow [\#933](https://github.com/TheHive-Project/Cortex-Analyzers/pull/933) ([dadokkio](https://github.com/dadokkio))
- Update mnemonic pdns.py with correct API URI [\#927](https://github.com/TheHive-Project/Cortex-Analyzers/pull/927) ([jvbrandis](https://github.com/jvbrandis))
- Update Fileinfo [\#915](https://github.com/TheHive-Project/Cortex-Analyzers/pull/915) ([dadokkio](https://github.com/dadokkio))
- GreyNoise - Update API to new version 3 [\#911](https://github.com/TheHive-Project/Cortex-Analyzers/pull/911) ([markus-nclose](https://github.com/markus-nclose))
- fix case id, error if type is not guessed [\#894](https://github.com/TheHive-Project/Cortex-Analyzers/pull/894) ([dadokkio](https://github.com/dadokkio))
- Add proxies support to torproject analyzer [\#888](https://github.com/TheHive-Project/Cortex-Analyzers/pull/888) ([dadokkio](https://github.com/dadokkio))
- Merging \#603 code in censys analyzer [\#869](https://github.com/TheHive-Project/Cortex-Analyzers/pull/869) ([dadokkio](https://github.com/dadokkio))
- Add fqdn to Umbrella analyzer [\#868](https://github.com/TheHive-Project/Cortex-Analyzers/pull/868) ([LaZyDK](https://github.com/LaZyDK))
- Fixes status\_code 503 error caused by Cloudflare [\#861](https://github.com/TheHive-Project/Cortex-Analyzers/pull/861) ([omererdem](https://github.com/omererdem))
- Included privacy type setting for URL/File analysis [\#854](https://github.com/TheHive-Project/Cortex-Analyzers/pull/854) ([aacgood](https://github.com/aacgood))
- Use Response.text instead of Response.content [\#851](https://github.com/TheHive-Project/Cortex-Analyzers/pull/851) ([lukaszrzasik](https://github.com/lukaszrzasik))
- New analyzer: Inoitsu email lookup. [\#849](https://github.com/TheHive-Project/Cortex-Analyzers/pull/849) ([jonathan6661](https://github.com/jonathan6661))
- TheHive4: equal signs instead of colons for tags [\#848](https://github.com/TheHive-Project/Cortex-Analyzers/pull/848) ([jan4401](https://github.com/jan4401))
- Added Shuffle workflow execution responder [\#840](https://github.com/TheHive-Project/Cortex-Analyzers/pull/840) ([frikky](https://github.com/frikky))
- Analyzer for Sophos Intelix [\#571](https://github.com/TheHive-Project/Cortex-Analyzers/pull/571) ([stephen-oleary](https://github.com/stephen-oleary))
- use tab for multiple misp instance in template [\#1018](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1018) ([dadokkio](https://github.com/dadokkio))
- CIRCL Hashlookup Analyzer [\#1015](https://github.com/TheHive-Project/Cortex-Analyzers/pull/1015) ([nsmfoo](https://github.com/nsmfoo))
- \[OSCD Sprint \#2\] Final Pull Request / Summary [\#991](https://github.com/TheHive-Project/Cortex-Analyzers/pull/991) ([staf711](https://github.com/staf711))
- Update fileinfo\_analyzer.py [\#985](https://github.com/TheHive-Project/Cortex-Analyzers/pull/985) ([v1p3r0u5](https://github.com/v1p3r0u5))
- Update Cyberprotect Analyzer [\#974](https://github.com/TheHive-Project/Cortex-Analyzers/pull/974) ([TurdusMerulaMerula](https://github.com/TurdusMerulaMerula))
- Update GreyNoise Analyzer [\#970](https://github.com/TheHive-Project/Cortex-Analyzers/pull/970) ([bradchiappetta](https://github.com/bradchiappetta))
- \[FR\] Diario Analyzer [\#967](https://github.com/TheHive-Project/Cortex-Analyzers/pull/967) ([nachorpaez](https://github.com/nachorpaez))
- \[OSCD Initiative\] Develop Responder for Duo Security; fix \#857 [\#964](https://github.com/TheHive-Project/Cortex-Analyzers/pull/964) ([yugoslavskiy](https://github.com/yugoslavskiy))
- Scirius Security Platform Host ID analyzer [\#960](https://github.com/TheHive-Project/Cortex-Analyzers/pull/960) ([regit](https://github.com/regit))
- Analyzers for Valhalla and Thunderstorm [\#943](https://github.com/TheHive-Project/Cortex-Analyzers/pull/943) ([Neo23x0](https://github.com/Neo23x0))
- Analyzer for DNS Lookingglass [\#941](https://github.com/TheHive-Project/Cortex-Analyzers/pull/941) ([LaZyDK](https://github.com/LaZyDK))
- Rename report template folder according to documentation [\#934](https://github.com/TheHive-Project/Cortex-Analyzers/pull/934) ([ch0wm3in](https://github.com/ch0wm3in))
- New hashdd api [\#932](https://github.com/TheHive-Project/Cortex-Analyzers/pull/932) ([dadokkio](https://github.com/dadokkio))
- Add CheckPoint Responder [\#930](https://github.com/TheHive-Project/Cortex-Analyzers/pull/930) ([dadokkio](https://github.com/dadokkio))
- Upgrade OpenCTI analyzer to v4 + add fuzzy search flavor [\#928](https://github.com/TheHive-Project/Cortex-Analyzers/pull/928) ([amr-cossi](https://github.com/amr-cossi))
- Add IVRE Analyzer [\#923](https://github.com/TheHive-Project/Cortex-Analyzers/pull/923) ([p-l-](https://github.com/p-l-))
- Feature/mail incident status [\#921](https://github.com/TheHive-Project/Cortex-Analyzers/pull/921) ([mkcorpc](https://github.com/mkcorpc))
- \[OSCD Initiative\] Add Azure Authentication Token Revokation Responder [\#906](https://github.com/TheHive-Project/Cortex-Analyzers/pull/906) ([districtofpaige](https://github.com/districtofpaige))
- FIX issue \#896 [\#897](https://github.com/TheHive-Project/Cortex-Analyzers/pull/897) ([ipfyx](https://github.com/ipfyx))
- \[Bug\] MineMeld responder domain IOC incorrect type \#892 [\#893](https://github.com/TheHive-Project/Cortex-Analyzers/pull/893) ([colin-stubbs](https://github.com/colin-stubbs))
- \[OSCD Initiative\] add Gmail responder [\#891](https://github.com/TheHive-Project/Cortex-Analyzers/pull/891) ([strassi](https://github.com/strassi))
- \[OSCD Initiative\] Add response for PaloAltoNGFW [\#886](https://github.com/TheHive-Project/Cortex-Analyzers/pull/886) ([Konakin](https://github.com/Konakin))
- \[OSCD Initiative\] Vulners analyzer [\#880](https://github.com/TheHive-Project/Cortex-Analyzers/pull/880) ([uchakin](https://github.com/uchakin))
- \[New Analyzer\] Elasticsearch Analyzer [\#876](https://github.com/TheHive-Project/Cortex-Analyzers/pull/876) ([nmprokop](https://github.com/nmprokop))
- Fix verbiage for error messages [\#845](https://github.com/TheHive-Project/Cortex-Analyzers/pull/845) ([weslambert](https://github.com/weslambert))
- Updated VMRay Analyzer [\#823](https://github.com/TheHive-Project/Cortex-Analyzers/pull/823) ([53A-1](https://github.com/53A-1))
- added check to validate that hash is in subject table [\#806](https://github.com/TheHive-Project/Cortex-Analyzers/pull/806) ([0xmilkmix](https://github.com/0xmilkmix))
- LdapQuery Analyzer [\#589](https://github.com/TheHive-Project/Cortex-Analyzers/pull/589) ([cyberpescadito](https://github.com/cyberpescadito))
- Simple analyzer for GRR [\#568](https://github.com/TheHive-Project/Cortex-Analyzers/pull/568) ([pettai](https://github.com/pettai))

## [2.9.7](https://github.com/TheHive-Project/Cortex-Analyzers/tree/2.9.7) (2021-07-27)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/2.9.6...2.9.7)

## [2.9.6](https://github.com/TheHive-Project/Cortex-Analyzers/tree/2.9.6) (2021-07-27)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/2.9.5...2.9.6)

## [2.9.5](https://github.com/TheHive-Project/Cortex-Analyzers/tree/2.9.5) (2021-07-27)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/2.9.4...2.9.5)

**Closed issues:**

- GET /api/analyzerconfig/nameofbaseconfig returned 404 [\#978](https://github.com/TheHive-Project/Cortex-Analyzers/issues/978)
- \[Bug\] Cortex Responders How to get task log content? [\#975](https://github.com/TheHive-Project/Cortex-Analyzers/issues/975)
- hook [\#972](https://github.com/TheHive-Project/Cortex-Analyzers/issues/972)
- Issue with analyzer developement - Specific problem [\#968](https://github.com/TheHive-Project/Cortex-Analyzers/issues/968)
- Unable to querry date to cortex analyser  [\#965](https://github.com/TheHive-Project/Cortex-Analyzers/issues/965)
- \[Bug\]Cisco Umbrella Responder [\#954](https://github.com/TheHive-Project/Cortex-Analyzers/issues/954)
- \[Bug\] OpenCTI analyser: missing Python module? [\#945](https://github.com/TheHive-Project/Cortex-Analyzers/issues/945)
- Analyzers don't work [\#939](https://github.com/TheHive-Project/Cortex-Analyzers/issues/939)
- \[Bug\] TheHive can't execute Analyser on multi-organization Cortex [\#938](https://github.com/TheHive-Project/Cortex-Analyzers/issues/938)
- \[Bug\] Anyrun\_Sandbox\_Analysis\_1\_0 report-template is not correctly named according to documentation [\#935](https://github.com/TheHive-Project/Cortex-Analyzers/issues/935)
- \[Bug\] FileInfo\_7\_0 error if msg has encrypted zip attachment [\#924](https://github.com/TheHive-Project/Cortex-Analyzers/issues/924)
- IVRE-based analyzer [\#922](https://github.com/TheHive-Project/Cortex-Analyzers/issues/922)
- \[FR\] Responder which sends a mail with a detailed incident status  [\#920](https://github.com/TheHive-Project/Cortex-Analyzers/issues/920)
- \[FR\] Virustotal custom functionality [\#899](https://github.com/TheHive-Project/Cortex-Analyzers/issues/899)
- \[Bug\] mispwarninglist update errors when using database backend [\#890](https://github.com/TheHive-Project/Cortex-Analyzers/issues/890)
- \[OSCD Initiative\] Develop Responder for Duo Security [\#857](https://github.com/TheHive-Project/Cortex-Analyzers/issues/857)
- \[Improvement\] FileInfo should include actual attachments in the report [\#839](https://github.com/TheHive-Project/Cortex-Analyzers/issues/839)
- \[FR\] DNSDB analyzer - more limiter options [\#770](https://github.com/TheHive-Project/Cortex-Analyzers/issues/770)

## [2.9.4](https://github.com/TheHive-Project/Cortex-Analyzers/tree/2.9.4) (2021-02-05)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/2.9.3...2.9.4)

**Closed issues:**

- \[Bug\] Hashdd not working [\#931](https://github.com/TheHive-Project/Cortex-Analyzers/issues/931)
- \[Bug\] Changes to Application.conf  [\#918](https://github.com/TheHive-Project/Cortex-Analyzers/issues/918)
- \[Bug\] Abuse\_Finder analyzer fails [\#914](https://github.com/TheHive-Project/Cortex-Analyzers/issues/914)
- FileInfo\_7\_0 [\#905](https://github.com/TheHive-Project/Cortex-Analyzers/issues/905)
- \[Bug\] Splunk search analyzer - Password is not hidden [\#903](https://github.com/TheHive-Project/Cortex-Analyzers/issues/903)
- \[Bug\] Splunk TypeError jobResult\["resultCount"\] implicit int cast [\#896](https://github.com/TheHive-Project/Cortex-Analyzers/issues/896)
- \[Bug\] Retrieve email headers [\#895](https://github.com/TheHive-Project/Cortex-Analyzers/issues/895)
- \[Bug\] MineMeld responder domain IOC incorrect type [\#892](https://github.com/TheHive-Project/Cortex-Analyzers/issues/892)
- mispwarninglist with postgres initialization not working [\#885](https://github.com/TheHive-Project/Cortex-Analyzers/issues/885)
- LDAP3 Module not found on cortex analyser [\#883](https://github.com/TheHive-Project/Cortex-Analyzers/issues/883)
- Drone: improve process of catalogs generation and package of template [\#882](https://github.com/TheHive-Project/Cortex-Analyzers/issues/882)
- Cortex Analysers problem [\#878](https://github.com/TheHive-Project/Cortex-Analyzers/issues/878)
- \[Bug\] FileInfo/fileinfo\_analyzer.py Missing Library [\#866](https://github.com/TheHive-Project/Cortex-Analyzers/issues/866)
- \[Bug\] OTX analyser no requests module on line 4 [\#818](https://github.com/TheHive-Project/Cortex-Analyzers/issues/818)
- EML\_Parser auto extract URL and Attachment as observable [\#395](https://github.com/TheHive-Project/Cortex-Analyzers/issues/395)

## [2.9.3](https://github.com/TheHive-Project/Cortex-Analyzers/tree/2.9.3) (2020-10-16)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/2.9.2...2.9.3)

## [2.9.2](https://github.com/TheHive-Project/Cortex-Analyzers/tree/2.9.2) (2020-10-15)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/2.9.1...2.9.2)

**Closed issues:**

- \[Bug\] TalosReputation\_1\_0. Failed to query Talos details. Status\_code 503 [\#874](https://github.com/TheHive-Project/Cortex-Analyzers/issues/874)
- \[Bug\] EmlParser\_1\_2 fails to find iocextract library despite it being installed.  [\#871](https://github.com/TheHive-Project/Cortex-Analyzers/issues/871)
- \[Bug\] [\#867](https://github.com/TheHive-Project/Cortex-Analyzers/issues/867)
- \[Bug\] Mailer Responder not working within tasks [\#846](https://github.com/TheHive-Project/Cortex-Analyzers/issues/846)
- \[Bug\] Fix doc [\#838](https://github.com/TheHive-Project/Cortex-Analyzers/issues/838)
- \[Bug\]Robtex api end point are no longer valid? [\#821](https://github.com/TheHive-Project/Cortex-Analyzers/issues/821)
- \[Bug\]Pulsedive analyzer doesn't work [\#788](https://github.com/TheHive-Project/Cortex-Analyzers/issues/788)
- \[Bug\] Msg\_Parser\_2\_0 [\#601](https://github.com/TheHive-Project/Cortex-Analyzers/issues/601)
- Malwareconfig Lookup and Yara Rule Additions [\#174](https://github.com/TheHive-Project/Cortex-Analyzers/issues/174)

## [2.9.1](https://github.com/TheHive-Project/Cortex-Analyzers/tree/2.9.1) (2020-08-13)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/2.9.0...2.9.1)

## [2.9.0](https://github.com/TheHive-Project/Cortex-Analyzers/tree/2.9.0) (2020-08-12)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/2.8.7...2.9.0)

**Closed issues:**

- \[Bug\] Docker images of some responders are not built  [\#834](https://github.com/TheHive-Project/Cortex-Analyzers/issues/834)
- PhishTank\_CheckURL\_2\_1 doesn't work\[Bug\] [\#833](https://github.com/TheHive-Project/Cortex-Analyzers/issues/833)
- \[FR\] Velociraptor Analyzer/Responder [\#579](https://github.com/TheHive-Project/Cortex-Analyzers/issues/579)
- \[Bug\] Mailer\_1\_0 not working [\#835](https://github.com/TheHive-Project/Cortex-Analyzers/issues/835)
- PhishingInitiative\_Scan\_1\_0 doesn't work\[Bug\] [\#832](https://github.com/TheHive-Project/Cortex-Analyzers/issues/832)
- Hashdd\_Detail\_1\_0 doesn't work \[Bug\] [\#831](https://github.com/TheHive-Project/Cortex-Analyzers/issues/831)
- MalwareBazaar\_1\_0 doesn't support types of observables, but writed that it does\[Bug\] [\#830](https://github.com/TheHive-Project/Cortex-Analyzers/issues/830)
- MISPWarninglists analyzer doesn't work \[Bug\] [\#827](https://github.com/TheHive-Project/Cortex-Analyzers/issues/827)
- New Analyzer: ForcepointWebsensePing [\#817](https://github.com/TheHive-Project/Cortex-Analyzers/issues/817)
- \[FR\] add SpamAssassin analyzer [\#810](https://github.com/TheHive-Project/Cortex-Analyzers/issues/810)
- \[PATCH\] Implement some other ONYPHE simple APIs \(but still not the search API\) [\#372](https://github.com/TheHive-Project/Cortex-Analyzers/issues/372)

**Merged pull requests:**

- New version of the Splunk analyzer for Cortex [\#534](https://github.com/TheHive-Project/Cortex-Analyzers/pull/534) ([LetMeR00t](https://github.com/LetMeR00t))
- \[Splunk\] Adding documentation [\#837](https://github.com/TheHive-Project/Cortex-Analyzers/pull/837) ([LetMeR00t](https://github.com/LetMeR00t))
- Add forcepoint websense ping Analyzer [\#836](https://github.com/TheHive-Project/Cortex-Analyzers/pull/836) ([dadokkio](https://github.com/dadokkio))
- New analyzer: NERD [\#816](https://github.com/TheHive-Project/Cortex-Analyzers/pull/816) ([vaclavbartos](https://github.com/vaclavbartos))
- DomainMailSPFDMARC - add templates [\#813](https://github.com/TheHive-Project/Cortex-Analyzers/pull/813) ([dadokkio](https://github.com/dadokkio))
- Feature/spamassassin [\#811](https://github.com/TheHive-Project/Cortex-Analyzers/pull/811) ([dadokkio](https://github.com/dadokkio))
- Initial Velociraptor Responder [\#803](https://github.com/TheHive-Project/Cortex-Analyzers/pull/803) ([weslambert](https://github.com/weslambert))
- feat: Adds SEKOIA analyzers [\#780](https://github.com/TheHive-Project/Cortex-Analyzers/pull/780) ([Darkheir](https://github.com/Darkheir))

## [2.8.7](https://github.com/TheHive-Project/Cortex-Analyzers/tree/2.8.7) (2020-08-03)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/2.8.6...2.8.7)

**Closed issues:**

- Robtex\_IP\_Query\_1\_0 doesn't work \[Bug\] [\#828](https://github.com/TheHive-Project/Cortex-Analyzers/issues/828)

## [2.8.6](https://github.com/TheHive-Project/Cortex-Analyzers/tree/2.8.6) (2020-07-15)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/2.8.5...2.8.6)

**Closed issues:**

- \[Bug\] VirustotalDownloader docker image not available [\#820](https://github.com/TheHive-Project/Cortex-Analyzers/issues/820)

## [2.8.5](https://github.com/TheHive-Project/Cortex-Analyzers/tree/2.8.5) (2020-07-13)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/2.8.4...2.8.5)

**Closed issues:**

- \[FR\] Splunk search analyzer [\#791](https://github.com/TheHive-Project/Cortex-Analyzers/issues/791)

## [2.8.4](https://github.com/TheHive-Project/Cortex-Analyzers/tree/2.8.4) (2020-07-02)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/2.8.3...2.8.4)

## [2.8.3](https://github.com/TheHive-Project/Cortex-Analyzers/tree/2.8.3) (2020-07-02)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/2.8.2...2.8.3)

**Closed issues:**

- \[Bug\] missing simplejson lib in ThreatGrid analyzer [\#812](https://github.com/TheHive-Project/Cortex-Analyzers/issues/812)

## [2.8.2](https://github.com/TheHive-Project/Cortex-Analyzers/tree/2.8.2) (2020-07-02)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/2.8.1...2.8.2)

## [2.8.1](https://github.com/TheHive-Project/Cortex-Analyzers/tree/2.8.1) (2020-07-02)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/2.8.0...2.8.1)

**Closed issues:**

- \[FR\] New Analyzer: LastInfoSec IoC Analysis [\#753](https://github.com/TheHive-Project/Cortex-Analyzers/issues/753)
- \[Bug\] IntezerCommunity Analyser: Permission denied [\#801](https://github.com/TheHive-Project/Cortex-Analyzers/issues/801)

## [2.8.0](https://github.com/TheHive-Project/Cortex-Analyzers/tree/2.8.0) (2020-06-30)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/2.7.0...2.8.0)

**Closed issues:**

- \[FR\] Rename Lis\_GetReport analyzer to LastInfoSec [\#808](https://github.com/TheHive-Project/Cortex-Analyzers/issues/808)
- \[Bug\] JSONDecodeError with dockerized analyzers [\#800](https://github.com/TheHive-Project/Cortex-Analyzers/issues/800)
- EML-Parser Requirements file missing pip requirement [\#792](https://github.com/TheHive-Project/Cortex-Analyzers/issues/792)
- \[Bug\] MineMeld\_1\_0 Obesrvable not reaching destination. [\#773](https://github.com/TheHive-Project/Cortex-Analyzers/issues/773)
- \[Bug\] Abuse\_Finder : pythonwhois dependency tree broken [\#742](https://github.com/TheHive-Project/Cortex-Analyzers/issues/742)
- ELK - Elasticsearch or Kibana analyzer \(contribution survey\) [\#419](https://github.com/TheHive-Project/Cortex-Analyzers/issues/419)
- Remove catalogs [\#789](https://github.com/TheHive-Project/Cortex-Analyzers/issues/789)
- \[Bug\] Wazuh responder not working. [\#778](https://github.com/TheHive-Project/Cortex-Analyzers/issues/778)
- \[Bug\] Minemeld Responder: No module named 'requests' [\#774](https://github.com/TheHive-Project/Cortex-Analyzers/issues/774)
- WOT: Moving from legacy to the new endpoint [\#771](https://github.com/TheHive-Project/Cortex-Analyzers/issues/771)
- New Responder: Virustotal Downloader [\#765](https://github.com/TheHive-Project/Cortex-Analyzers/issues/765)
- ThreatResponse analyzer fails [\#759](https://github.com/TheHive-Project/Cortex-Analyzers/issues/759)
- \[FR\] SendGrid based mail delivery via HTTPS API [\#738](https://github.com/TheHive-Project/Cortex-Analyzers/issues/738)
- \[FR\] Mailer should support TLS/START-TLS and authentication [\#737](https://github.com/TheHive-Project/Cortex-Analyzers/issues/737)
- Use APIv2 in Onyphe analyers [\#736](https://github.com/TheHive-Project/Cortex-Analyzers/issues/736)
- Mailer incorrectly informes about missing receipient address in artifacts for Case object [\#379](https://github.com/TheHive-Project/Cortex-Analyzers/issues/379)

**Merged pull requests:**

- Rename Lis\_GetReport analyzer to LastInfoSec  [\#809](https://github.com/TheHive-Project/Cortex-Analyzers/pull/809) ([remydewa](https://github.com/remydewa))
- \#789 catalogs removed [\#790](https://github.com/TheHive-Project/Cortex-Analyzers/pull/790) ([jeromeleonard](https://github.com/jeromeleonard))
- Documentation initialisation [\#787](https://github.com/TheHive-Project/Cortex-Analyzers/pull/787) ([jeromeleonard](https://github.com/jeromeleonard))
- change wot analyzer to support new api [\#777](https://github.com/TheHive-Project/Cortex-Analyzers/pull/777) ([dadokkio](https://github.com/dadokkio))
- add requests to requirements [\#775](https://github.com/TheHive-Project/Cortex-Analyzers/pull/775) ([dadokkio](https://github.com/dadokkio))
- \#759 module\_type removed in ThreatResponse [\#768](https://github.com/TheHive-Project/Cortex-Analyzers/pull/768) ([dadokkio](https://github.com/dadokkio))
- Add new responder VirustotalDownloader \#765 [\#766](https://github.com/TheHive-Project/Cortex-Analyzers/pull/766) ([NexusFuzzy](https://github.com/NexusFuzzy))
- Add auth to Mailer and support for tasks [\#764](https://github.com/TheHive-Project/Cortex-Analyzers/pull/764) ([dadokkio](https://github.com/dadokkio))
- DomainTools Iris Analyzer Report Updates [\#760](https://github.com/TheHive-Project/Cortex-Analyzers/pull/760) ([ChuckWoodraska](https://github.com/ChuckWoodraska))
- sinkdb: fqdn support [\#756](https://github.com/TheHive-Project/Cortex-Analyzers/pull/756) ([dadokkio](https://github.com/dadokkio))
- new LastInfoSec analyzers for hash and domain [\#754](https://github.com/TheHive-Project/Cortex-Analyzers/pull/754) ([remydewa](https://github.com/remydewa))
- support onyphe api v2 [\#747](https://github.com/TheHive-Project/Cortex-Analyzers/pull/747) ([dadokkio](https://github.com/dadokkio))
- Initial commit for SendGrid responder [\#739](https://github.com/TheHive-Project/Cortex-Analyzers/pull/739) ([colin-stubbs](https://github.com/colin-stubbs))
- Updating to use new API [\#483](https://github.com/TheHive-Project/Cortex-Analyzers/pull/483) ([obikao](https://github.com/obikao))

## [2.7.0](https://github.com/TheHive-Project/Cortex-Analyzers/tree/2.7.0) (2020-05-15)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/2.6.0...2.7.0)

**Closed issues:**

- \[Bug\] MaxMind [\#752](https://github.com/TheHive-Project/Cortex-Analyzers/issues/752)
- json.dump \n and \" [\#743](https://github.com/TheHive-Project/Cortex-Analyzers/issues/743)
- \[Bug\] Yeti Analyzer docker images pip installing pyeti [\#708](https://github.com/TheHive-Project/Cortex-Analyzers/issues/708)
- \[Bug\] FireHOLBlocklists No such file or directory [\#707](https://github.com/TheHive-Project/Cortex-Analyzers/issues/707)
- \[Bug\] Worker cannot be run [\#595](https://github.com/TheHive-Project/Cortex-Analyzers/issues/595)
- New analyzer : Google Vision API  [\#298](https://github.com/TheHive-Project/Cortex-Analyzers/issues/298)
- BlueCoat Malware Analysis Sandbox Analyzer  [\#145](https://github.com/TheHive-Project/Cortex-Analyzers/issues/145)
- \[Bug\] EmailRep [\#750](https://github.com/TheHive-Project/Cortex-Analyzers/issues/750)
- \[Bug\] Shodan Analyzer: Inconsistent Key References [\#748](https://github.com/TheHive-Project/Cortex-Analyzers/issues/748)
- New Analyzer:  ANY.RUN [\#734](https://github.com/TheHive-Project/Cortex-Analyzers/issues/734)
- \[discussion\] Mispwarninglist analyzer speed issue and proposed improvement  [\#731](https://github.com/TheHive-Project/Cortex-Analyzers/issues/731)
- New Analyzer: OpenCTI [\#723](https://github.com/TheHive-Project/Cortex-Analyzers/issues/723)
- New Analyzer: MalwareBazaar [\#722](https://github.com/TheHive-Project/Cortex-Analyzers/issues/722)
- Improvement: extract IOCs from EmlParser [\#710](https://github.com/TheHive-Project/Cortex-Analyzers/issues/710)
- \[Bug\] DNSDB Analyzer Python 3 incompatability [\#613](https://github.com/TheHive-Project/Cortex-Analyzers/issues/613)
- \[FR\] CyberChef Analyzer [\#600](https://github.com/TheHive-Project/Cortex-Analyzers/issues/600)
- \[Bug\] Crt\_sh\_Transparency\_Logs\_1\_0 - No JSON object could be decoded [\#594](https://github.com/TheHive-Project/Cortex-Analyzers/issues/594)
- \[FR\] Yeti Analyzer - SSL error with self signed certificate [\#468](https://github.com/TheHive-Project/Cortex-Analyzers/issues/468)
- Cortex Responder for creating RT \(Request Tracker\) tickets out of TheHive [\#430](https://github.com/TheHive-Project/Cortex-Analyzers/issues/430)
- \[Bug\] TheHive isn't showing error messages from responders [\#429](https://github.com/TheHive-Project/Cortex-Analyzers/issues/429)

**Merged pull requests:**

- added key to emailrep [\#751](https://github.com/TheHive-Project/Cortex-Analyzers/pull/751) ([dadokkio](https://github.com/dadokkio))
- fix infos\_domain key in shodan [\#749](https://github.com/TheHive-Project/Cortex-Analyzers/pull/749) ([dadokkio](https://github.com/dadokkio))
- fix on python3 compatibility for \#696 [\#745](https://github.com/TheHive-Project/Cortex-Analyzers/pull/745) ([dadokkio](https://github.com/dadokkio))
- fix multuple yeti issues [\#740](https://github.com/TheHive-Project/Cortex-Analyzers/pull/740) ([dadokkio](https://github.com/dadokkio))
- add analyzer for any.run sandbox [\#735](https://github.com/TheHive-Project/Cortex-Analyzers/pull/735) ([dadokkio](https://github.com/dadokkio))
- Postgres as backend for mispwarninglist [\#732](https://github.com/TheHive-Project/Cortex-Analyzers/pull/732) ([dadokkio](https://github.com/dadokkio))
- Fix bug emlparser when 'content-type' string in mail is in lower case [\#730](https://github.com/TheHive-Project/Cortex-Analyzers/pull/730) ([TofBaasken](https://github.com/TofBaasken))
- malwarebazaar hash search [\#728](https://github.com/TheHive-Project/Cortex-Analyzers/pull/728) ([dadokkio](https://github.com/dadokkio))
- Add OpenCTI Analyzer v1 [\#725](https://github.com/TheHive-Project/Cortex-Analyzers/pull/725) ([amr-cossi](https://github.com/amr-cossi))
- Add CyberChef analyzer [\#697](https://github.com/TheHive-Project/Cortex-Analyzers/pull/697) ([weslambert](https://github.com/weslambert))
- Add CyberChef Analyzer [\#599](https://github.com/TheHive-Project/Cortex-Analyzers/pull/599) ([weslambert](https://github.com/weslambert))
-  DomainTools Iris - Risky DNS Responder [\#587](https://github.com/TheHive-Project/Cortex-Analyzers/pull/587) ([ChuckWoodraska](https://github.com/ChuckWoodraska))
- Add RT4-CreateTicket [\#543](https://github.com/TheHive-Project/Cortex-Analyzers/pull/543) ([mdavis332](https://github.com/mdavis332))

## [2.6.0](https://github.com/TheHive-Project/Cortex-Analyzers/tree/2.6.0) (2020-03-25)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/2.5.0...2.6.0)

**Closed issues:**

- \[Bug\] Importing Templates of Analyzers in Hive [\#704](https://github.com/TheHive-Project/Cortex-Analyzers/issues/704)
- Responder Cisco AMP for Endpoints [\#593](https://github.com/TheHive-Project/Cortex-Analyzers/issues/593)
- Analyzer Cisco Threat Response  [\#592](https://github.com/TheHive-Project/Cortex-Analyzers/issues/592)
- MISP-Warninglists Analyzer Outdated [\#569](https://github.com/TheHive-Project/Cortex-Analyzers/issues/569)
- \[Bug\] VMRay Returns Error [\#520](https://github.com/TheHive-Project/Cortex-Analyzers/issues/520)
- Invalid requirements in responder FalconCustomIOC requirements.txt [\#509](https://github.com/TheHive-Project/Cortex-Analyzers/issues/509)
- ClamAV New analyzer [\#311](https://github.com/TheHive-Project/Cortex-Analyzers/issues/311)
- New Analyzer: Mnemonic PDNS \(Public & Closed\) [\#255](https://github.com/TheHive-Project/Cortex-Analyzers/issues/255)
- CISCO AMP Sandbox Analyzer [\#146](https://github.com/TheHive-Project/Cortex-Analyzers/issues/146)
- \[Bug\] FileInfo does not run Oletools submodule for a doc [\#705](https://github.com/TheHive-Project/Cortex-Analyzers/issues/705)
- \[Bug\] Investigate Analyzer Broken [\#703](https://github.com/TheHive-Project/Cortex-Analyzers/issues/703)
- \[Bug\] AbuseIPDB analyzer returns error [\#701](https://github.com/TheHive-Project/Cortex-Analyzers/issues/701)
- Analyzers missing cortexutils in requirements.txt [\#695](https://github.com/TheHive-Project/Cortex-Analyzers/issues/695)
- \[Bug\] abuselpdb stop stupport APIv1 [\#618](https://github.com/TheHive-Project/Cortex-Analyzers/issues/618)
- \[Bug\] All Onyphe analyzer return "Invalid output" [\#591](https://github.com/TheHive-Project/Cortex-Analyzers/issues/591)
- \[Bug\] Mailer 1\_0 [\#573](https://github.com/TheHive-Project/Cortex-Analyzers/issues/573)
- Intezer Community analyzer [\#504](https://github.com/TheHive-Project/Cortex-Analyzers/issues/504)
- Analyzer Feature: URLScan.io "Scan" Service [\#405](https://github.com/TheHive-Project/Cortex-Analyzers/issues/405)
- New Analyzer: NSRL check [\#391](https://github.com/TheHive-Project/Cortex-Analyzers/issues/391)

**Merged pull requests:**

- abuseipdb update api to v2 [\#719](https://github.com/TheHive-Project/Cortex-Analyzers/pull/719) ([dadokkio](https://github.com/dadokkio))
- Revert "\[ThreatCrowd \] Fixing Unexpected Error: get\(\) takes exactly 1 argument \(2 given\)" [\#716](https://github.com/TheHive-Project/Cortex-Analyzers/pull/716) ([dadokkio](https://github.com/dadokkio))
- Revert "added IntezerCommunity analyzer" [\#713](https://github.com/TheHive-Project/Cortex-Analyzers/pull/713) ([garanews](https://github.com/garanews))
- cortexutils in all requirements.txt [\#711](https://github.com/TheHive-Project/Cortex-Analyzers/pull/711) ([garanews](https://github.com/garanews))
- fqdn  support for Url haus [\#706](https://github.com/TheHive-Project/Cortex-Analyzers/pull/706) ([garanews](https://github.com/garanews))
- Revert 726 revert 714 dt config clean up [\#727](https://github.com/TheHive-Project/Cortex-Analyzers/pull/727) ([jeromeleonard](https://github.com/jeromeleonard))
- Revert "DomainToolsIris config cleanup" [\#726](https://github.com/TheHive-Project/Cortex-Analyzers/pull/726) ([jeromeleonard](https://github.com/jeromeleonard))
- Revert "Bumped Investigate version" [\#721](https://github.com/TheHive-Project/Cortex-Analyzers/pull/721) ([jeromeleonard](https://github.com/jeromeleonard))
- Bumped Investigate version [\#718](https://github.com/TheHive-Project/Cortex-Analyzers/pull/718) ([garanews](https://github.com/garanews))
- fix some code for python3 compatibility [\#717](https://github.com/TheHive-Project/Cortex-Analyzers/pull/717) ([dadokkio](https://github.com/dadokkio))
- DomainToolsIris config cleanup [\#714](https://github.com/TheHive-Project/Cortex-Analyzers/pull/714) ([ChuckWoodraska](https://github.com/ChuckWoodraska))
- Feature/nsrl [\#712](https://github.com/TheHive-Project/Cortex-Analyzers/pull/712) ([dadokkio](https://github.com/dadokkio))
- Added url scan feature [\#709](https://github.com/TheHive-Project/Cortex-Analyzers/pull/709) ([dadokkio](https://github.com/dadokkio))
-  DomainTools Iris - Malicious Tags Responder [\#588](https://github.com/TheHive-Project/Cortex-Analyzers/pull/588) ([ChuckWoodraska](https://github.com/ChuckWoodraska))
- DomainTools Iris - Investigate Analyzer [\#572](https://github.com/TheHive-Project/Cortex-Analyzers/pull/572) ([ChuckWoodraska](https://github.com/ChuckWoodraska))
- Update UmbrellaBlacklister [\#547](https://github.com/TheHive-Project/Cortex-Analyzers/pull/547) ([arnydo](https://github.com/arnydo))
- Fix - updated cortexutil Extractor return keys [\#538](https://github.com/TheHive-Project/Cortex-Analyzers/pull/538) ([dadokkio](https://github.com/dadokkio))
- Issue \#521 Fix - Talos Analyzer No Longer Works [\#522](https://github.com/TheHive-Project/Cortex-Analyzers/pull/522) ([colin-stubbs](https://github.com/colin-stubbs))
- \[ThreatCrowd \] Fixing Unexpected Error: get\(\) takes exactly 1 argument \(2 given\) [\#518](https://github.com/TheHive-Project/Cortex-Analyzers/pull/518) ([presianbg](https://github.com/presianbg))
- added IntezerCommunity analyzer [\#505](https://github.com/TheHive-Project/Cortex-Analyzers/pull/505) ([mlodic](https://github.com/mlodic))

## [2.5.0](https://github.com/TheHive-Project/Cortex-Analyzers/tree/2.5.0) (2020-02-24)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/2.4.1...2.5.0)

**Closed issues:**

- \[Bug\] Umbrella Investigate report error message 'Unknown Investigate service or invalid data type' [\#698](https://github.com/TheHive-Project/Cortex-Analyzers/issues/698)
- IPVoid IP reputation API  [\#454](https://github.com/TheHive-Project/Cortex-Analyzers/issues/454)
- \[Bug\] Cuckoo Analyzer Fails when it hasn't been executed for many hours [\#437](https://github.com/TheHive-Project/Cortex-Analyzers/issues/437)
- Virusshare analyzer: suggesting another way to retrieve hash file names [\#359](https://github.com/TheHive-Project/Cortex-Analyzers/issues/359)
- Issue with Cuckoo Sanbox Analyzer [\#148](https://github.com/TheHive-Project/Cortex-Analyzers/issues/148)
- Cuckoo analyzer sometimes failes [\#114](https://github.com/TheHive-Project/Cortex-Analyzers/issues/114)

**Merged pull requests:**

- Cisco Threat Response Analyzer [\#598](https://github.com/TheHive-Project/Cortex-Analyzers/pull/598) ([maugertg](https://github.com/maugertg))
- Cisco Threat Grid Analyzer [\#597](https://github.com/TheHive-Project/Cortex-Analyzers/pull/597) ([maugertg](https://github.com/maugertg))
- Cisco AMP for Endpoints Responder [\#596](https://github.com/TheHive-Project/Cortex-Analyzers/pull/596) ([maugertg](https://github.com/maugertg))
- Added IPVoid IP reputation API analyzer  [\#455](https://github.com/TheHive-Project/Cortex-Analyzers/pull/455) ([jdsnape](https://github.com/jdsnape))
- Redmine responder [\#342](https://github.com/TheHive-Project/Cortex-Analyzers/pull/342) ([srilumpa](https://github.com/srilumpa))

## [2.4.1](https://github.com/TheHive-Project/Cortex-Analyzers/tree/2.4.1) (2020-02-11)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/2.4.0...2.4.1)

**Closed issues:**

- \[Bug\] MaxMind\_GeoIP\_3\_0 [\#564](https://github.com/TheHive-Project/Cortex-Analyzers/issues/564)
- Emailrep.io analyzer [\#466](https://github.com/TheHive-Project/Cortex-Analyzers/issues/466)
- IPinfo analyzer [\#462](https://github.com/TheHive-Project/Cortex-Analyzers/issues/462)
- Maltiverse Analyzer [\#440](https://github.com/TheHive-Project/Cortex-Analyzers/issues/440)
- \[FR\] Spamhaus DBL Analyzer [\#436](https://github.com/TheHive-Project/Cortex-Analyzers/issues/436)
- New Analyzer: SoltraEdge [\#264](https://github.com/TheHive-Project/Cortex-Analyzers/issues/264)
- Error when building docker image for MalwareClustering [\#620](https://github.com/TheHive-Project/Cortex-Analyzers/issues/620)
- Abuse Finder not working with docker after force usage of python3 [\#619](https://github.com/TheHive-Project/Cortex-Analyzers/issues/619)
- Rename AUTOFOCUS analyzers to Autofocus [\#616](https://github.com/TheHive-Project/Cortex-Analyzers/issues/616)
- \[Bug\] Permission Denied on Analyzer Execution [\#614](https://github.com/TheHive-Project/Cortex-Analyzers/issues/614)
- \[Bug\] VirusTotal script elif statement ends with semicolon typo [\#610](https://github.com/TheHive-Project/Cortex-Analyzers/issues/610)
-  FileInfo\_7\_0 -- msg-Extract [\#545](https://github.com/TheHive-Project/Cortex-Analyzers/issues/545)

## [2.4.0](https://github.com/TheHive-Project/Cortex-Analyzers/tree/2.4.0) (2020-02-10)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/2.3.0...2.4.0)

**Closed issues:**

- \[Bug\] SSL verification failing for majority of analyzers. [\#605](https://github.com/TheHive-Project/Cortex-Analyzers/issues/605)
- Cisco Umbrella Investigate Analyzer \[FR\] [\#583](https://github.com/TheHive-Project/Cortex-Analyzers/issues/583)
- \[Bug\] JoeSandbox analyzer fails if terms and conditions are not accepted [\#565](https://github.com/TheHive-Project/Cortex-Analyzers/issues/565)
- \[Bug\] Can't Remove an Analyzer [\#528](https://github.com/TheHive-Project/Cortex-Analyzers/issues/528)
- PayloadSecurity analyzer sslverify config conversion bug. [\#185](https://github.com/TheHive-Project/Cortex-Analyzers/issues/185)
- \[Bug\] MISP 2.0 analyzer search crashes the MISP instance [\#602](https://github.com/TheHive-Project/Cortex-Analyzers/issues/602)
- Add Wazuh Responder [\#578](https://github.com/TheHive-Project/Cortex-Analyzers/issues/578)
- \[FR\] Palo Alto Minemeld Responder [\#577](https://github.com/TheHive-Project/Cortex-Analyzers/issues/577)
- \[FR\] Team Cymru Malware Hash Registry Analyzer [\#576](https://github.com/TheHive-Project/Cortex-Analyzers/issues/576)
- OTXQuery Error - No module named requests [\#574](https://github.com/TheHive-Project/Cortex-Analyzers/issues/574)
- \[Bug\] Abuse\_Finder\_2\_0 [\#566](https://github.com/TheHive-Project/Cortex-Analyzers/issues/566)
- New Responder: KnowBe4 \(WIP\) [\#548](https://github.com/TheHive-Project/Cortex-Analyzers/issues/548)
- \[FR\] Analyzer for PaloAltoNetworks Autofocus service [\#472](https://github.com/TheHive-Project/Cortex-Analyzers/issues/472)
- Force python3 in all analyzers [\#361](https://github.com/TheHive-Project/Cortex-Analyzers/issues/361)

**Merged pull requests:**

- fix: python3 compatibility for otxquery analyzer [\#590](https://github.com/TheHive-Project/Cortex-Analyzers/pull/590) ([iwitz](https://github.com/iwitz))
- DomainTools Iris - Pivot Analyzer [\#586](https://github.com/TheHive-Project/Cortex-Analyzers/pull/586) ([ChuckWoodraska](https://github.com/ChuckWoodraska))
- Add Spamhaus DBL analyzer [\#585](https://github.com/TheHive-Project/Cortex-Analyzers/pull/585) ([weslambert](https://github.com/weslambert))
- Add Wazuh responder [\#582](https://github.com/TheHive-Project/Cortex-Analyzers/pull/582) ([weslambert](https://github.com/weslambert))
- Add Palo Alto Minemeld Responder [\#581](https://github.com/TheHive-Project/Cortex-Analyzers/pull/581) ([weslambert](https://github.com/weslambert))
- Add TeamCymruMHR Analyzer [\#580](https://github.com/TheHive-Project/Cortex-Analyzers/pull/580) ([weslambert](https://github.com/weslambert))
- Update EmailRep analyzer [\#575](https://github.com/TheHive-Project/Cortex-Analyzers/pull/575) ([ninoseki](https://github.com/ninoseki))
- fix: OTXQuery Python3 compatibility [\#567](https://github.com/TheHive-Project/Cortex-Analyzers/pull/567) ([iwitz](https://github.com/iwitz))
- Updating GreyNoise analyzer to use v2 API  [\#562](https://github.com/TheHive-Project/Cortex-Analyzers/pull/562) ([shortstack](https://github.com/shortstack))
- fix for Shodan [\#558](https://github.com/TheHive-Project/Cortex-Analyzers/pull/558) ([malwareowl](https://github.com/malwareowl))
- fix for threatcrowd [\#557](https://github.com/TheHive-Project/Cortex-Analyzers/pull/557) ([malwareowl](https://github.com/malwareowl))
- fix for virus total [\#555](https://github.com/TheHive-Project/Cortex-Analyzers/pull/555) ([malwareowl](https://github.com/malwareowl))
- New Responder KnowBe4 [\#549](https://github.com/TheHive-Project/Cortex-Analyzers/pull/549) ([arnydo](https://github.com/arnydo))
- Fix for the Abuse\_Finder and Fortiguard [\#541](https://github.com/TheHive-Project/Cortex-Analyzers/pull/541) ([phpsystems](https://github.com/phpsystems))
- fix some typo [\#537](https://github.com/TheHive-Project/Cortex-Analyzers/pull/537) ([garanews](https://github.com/garanews))
- PassiveTotal Analyzer: Added support for additional data sets [\#497](https://github.com/TheHive-Project/Cortex-Analyzers/pull/497) ([9b](https://github.com/9b))
- Autofocus analyzer v1 [\#473](https://github.com/TheHive-Project/Cortex-Analyzers/pull/473) ([amr-cossi](https://github.com/amr-cossi))
- Abuse\_Finder : Add support to Python3.6 [\#469](https://github.com/TheHive-Project/Cortex-Analyzers/pull/469) ([LetMeR00t](https://github.com/LetMeR00t))
- add Emailrep analyzer [\#467](https://github.com/TheHive-Project/Cortex-Analyzers/pull/467) ([ninoseki](https://github.com/ninoseki))
- Add IPinfo analyzer [\#463](https://github.com/TheHive-Project/Cortex-Analyzers/pull/463) ([ninoseki](https://github.com/ninoseki))
- remove builtin modules from requirements.txt [\#457](https://github.com/TheHive-Project/Cortex-Analyzers/pull/457) ([ag-michael](https://github.com/ag-michael))
- Maltiverse Analyzer [\#448](https://github.com/TheHive-Project/Cortex-Analyzers/pull/448) ([ottimo](https://github.com/ottimo))
- Malware clustering [\#351](https://github.com/TheHive-Project/Cortex-Analyzers/pull/351) ([garanews](https://github.com/garanews))

## [2.3.0](https://github.com/TheHive-Project/Cortex-Analyzers/tree/2.3.0) (2019-11-28)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/2.2.0...2.3.0)

**Closed issues:**

- Old non-existent analysers showing in Cortex \[Bug\] [\#553](https://github.com/TheHive-Project/Cortex-Analyzers/issues/553)
- \[Bug\] Custom responder not working after upgrade to cortex 3 [\#542](https://github.com/TheHive-Project/Cortex-Analyzers/issues/542)
- \[Bug\] ThreatCrowd analyzer not respecting Max TLP value [\#527](https://github.com/TheHive-Project/Cortex-Analyzers/issues/527)
- \[Bug\]Missing baseConfig in two Analyzsers [\#508](https://github.com/TheHive-Project/Cortex-Analyzers/issues/508)
- FileInfo\_5\_0 Cannot parse PDF files [\#495](https://github.com/TheHive-Project/Cortex-Analyzers/issues/495)
- \[Bug\] MISP analyzer does not connect to MISP [\#480](https://github.com/TheHive-Project/Cortex-Analyzers/issues/480)
- MaxMind Analyzer: Use commercial databases with geoipupdate [\#474](https://github.com/TheHive-Project/Cortex-Analyzers/issues/474)
- \[Bug\] Missing module dependencies on responders [\#561](https://github.com/TheHive-Project/Cortex-Analyzers/issues/561)
- \[Bug\] [\#552](https://github.com/TheHive-Project/Cortex-Analyzers/issues/552)
- \[Bug\] Requests module is missing in PhishTank checkurl analyzer docker image [\#551](https://github.com/TheHive-Project/Cortex-Analyzers/issues/551)
- Add mime types of encrypted documents [\#550](https://github.com/TheHive-Project/Cortex-Analyzers/issues/550)
- \[Bug\] Cuckoo Sandbox 2.0.7 [\#544](https://github.com/TheHive-Project/Cortex-Analyzers/issues/544)
- \[Bug\] Docker build fails due to spaces in some responders [\#540](https://github.com/TheHive-Project/Cortex-Analyzers/issues/540)
- Talos Analyzer No Longer Works [\#521](https://github.com/TheHive-Project/Cortex-Analyzers/issues/521)
- \[Bug\] Fortiguard: Category parsing does not handle "-" [\#493](https://github.com/TheHive-Project/Cortex-Analyzers/issues/493)

**Merged pull requests:**

- fix when hash not found [\#485](https://github.com/TheHive-Project/Cortex-Analyzers/pull/485) ([garanews](https://github.com/garanews))
- Umbrella analyzer: query\_limit: error if no data provided [\#479](https://github.com/TheHive-Project/Cortex-Analyzers/pull/479) ([siisar](https://github.com/siisar))
- fixed Talos analyzer [\#546](https://github.com/TheHive-Project/Cortex-Analyzers/pull/546) ([0xmilkmix](https://github.com/0xmilkmix))
- removed python builtins from requirements.txt [\#517](https://github.com/TheHive-Project/Cortex-Analyzers/pull/517) ([ITServ-DE](https://github.com/ITServ-DE))
- Support for Cuckoo 2.0.7 and custom CA [\#514](https://github.com/TheHive-Project/Cortex-Analyzers/pull/514) ([1earch](https://github.com/1earch))
- updated joesandbox analyzer [\#512](https://github.com/TheHive-Project/Cortex-Analyzers/pull/512) ([garanews](https://github.com/garanews))
- Metadefender analyzer [\#510](https://github.com/TheHive-Project/Cortex-Analyzers/pull/510) ([garanews](https://github.com/garanews))
- Fix category parsing forom Fortiguard URLCategory [\#494](https://github.com/TheHive-Project/Cortex-Analyzers/pull/494) ([srilumpa](https://github.com/srilumpa))

## [2.2.0](https://github.com/TheHive-Project/Cortex-Analyzers/tree/2.2.0) (2019-10-01)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/2.1.8...2.2.0)

**Closed issues:**

- Template reports problem with custom analyzers [\#526](https://github.com/TheHive-Project/Cortex-Analyzers/issues/526)
- \[Bug\] VirusTotal\_GetReport does not work anymore [\#519](https://github.com/TheHive-Project/Cortex-Analyzers/issues/519)
- \[Bug\] Cortex Analyzers Invalid output [\#515](https://github.com/TheHive-Project/Cortex-Analyzers/issues/515)
- \[Bug\] FileInfo crashes with some PDF  [\#536](https://github.com/TheHive-Project/Cortex-Analyzers/issues/536)
- \[Bug\] Hybrid Analysis getReport fails with observable with datatype = file [\#535](https://github.com/TheHive-Project/Cortex-Analyzers/issues/535)
- \[FR\] Manage encrypted Office documents in FileInfo [\#533](https://github.com/TheHive-Project/Cortex-Analyzers/issues/533)
- \[FR\] Responder "request for takedown" in Zerofox [\#532](https://github.com/TheHive-Project/Cortex-Analyzers/issues/532)
- \[FR\] Responder "Close Alert" for Zerofox [\#531](https://github.com/TheHive-Project/Cortex-Analyzers/issues/531)
- \[Bug\] HIBP Analyser no longer works [\#524](https://github.com/TheHive-Project/Cortex-Analyzers/issues/524)
- \[FR\] Use HEAD instead of GET in UnshortenLink [\#506](https://github.com/TheHive-Project/Cortex-Analyzers/issues/506)
- \[Misc\] Remove Cymon analyzer [\#489](https://github.com/TheHive-Project/Cortex-Analyzers/issues/489)
- \[Bug\] Umbrella\_Report\_1\_0 analyzer returning Invalid output [\#459](https://github.com/TheHive-Project/Cortex-Analyzers/issues/459)
- Responder QRadarAutoClose [\#441](https://github.com/TheHive-Project/Cortex-Analyzers/issues/441)
- Responder: Block a "domain" observable via BIND RPZ DDNS update [\#435](https://github.com/TheHive-Project/Cortex-Analyzers/issues/435)
- Encoding error in Shodan results [\#322](https://github.com/TheHive-Project/Cortex-Analyzers/issues/322)
- Option to ignore SSL errors from analyzers [\#228](https://github.com/TheHive-Project/Cortex-Analyzers/issues/228)

**Merged pull requests:**

- \[BugFix\] HIBP Analyser no longer works [\#525](https://github.com/TheHive-Project/Cortex-Analyzers/pull/525) ([jonashergenhahn](https://github.com/jonashergenhahn))
- Responder QRadarAutoClose [\#460](https://github.com/TheHive-Project/Cortex-Analyzers/pull/460) ([cyberpescadito](https://github.com/cyberpescadito))
- Add responder DNS-RPZ \(issue \#435\) [\#447](https://github.com/TheHive-Project/Cortex-Analyzers/pull/447) ([mhexp](https://github.com/mhexp))
- New analyser : Google Vision API [\#297](https://github.com/TheHive-Project/Cortex-Analyzers/pull/297) ([0xswitch](https://github.com/0xswitch))

## [2.1.8](https://github.com/TheHive-Project/Cortex-Analyzers/tree/2.1.8) (2019-07-12)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/2.1.7...2.1.8)

**Closed issues:**

- \[Bug\] PassiveTotal SSL Certificate History analyzer always report at least one record, even if there isn't one [\#513](https://github.com/TheHive-Project/Cortex-Analyzers/issues/513)

## [2.1.7](https://github.com/TheHive-Project/Cortex-Analyzers/tree/2.1.7) (2019-07-10)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/2.1.6...2.1.7)

**Closed issues:**

- \[Bug\] FortiGuard cannot parse response content [\#491](https://github.com/TheHive-Project/Cortex-Analyzers/issues/491)
- New analyzer: Talos Reputation [\#426](https://github.com/TheHive-Project/Cortex-Analyzers/issues/426)
- Threatcrowd, TorBlutmagie, TorProject not displayed [\#414](https://github.com/TheHive-Project/Cortex-Analyzers/issues/414)
- OTXQuery\_2\_0 Error when submitting IP address  [\#363](https://github.com/TheHive-Project/Cortex-Analyzers/issues/363)
- Dockerising analyzers [\#246](https://github.com/TheHive-Project/Cortex-Analyzers/issues/246)
- Analyzer Template Check-Up [\#213](https://github.com/TheHive-Project/Cortex-Analyzers/issues/213)

## [2.1.6](https://github.com/TheHive-Project/Cortex-Analyzers/tree/2.1.6) (2019-06-21)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/2.1.5...2.1.6)

**Closed issues:**

- Missing request lib in the docker of  Fortiguard analyzer [\#503](https://github.com/TheHive-Project/Cortex-Analyzers/issues/503)

**Merged pull requests:**

- Use req.text instead of req.content [\#492](https://github.com/TheHive-Project/Cortex-Analyzers/pull/492) ([srilumpa](https://github.com/srilumpa))

## [2.1.5](https://github.com/TheHive-Project/Cortex-Analyzers/tree/2.1.5) (2019-06-20)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/2.1.4...2.1.5)

**Closed issues:**

- Docker for EmlParser is not working, python-magic is missing [\#502](https://github.com/TheHive-Project/Cortex-Analyzers/issues/502)

## [2.1.4](https://github.com/TheHive-Project/Cortex-Analyzers/tree/2.1.4) (2019-06-20)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/2.1.3...2.1.4)

**Closed issues:**

- TalosReputation : not cortexutils in requirements.txt [\#501](https://github.com/TheHive-Project/Cortex-Analyzers/issues/501)

## [2.1.3](https://github.com/TheHive-Project/Cortex-Analyzers/tree/2.1.3) (2019-06-17)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/2.1.2...2.1.3)

**Closed issues:**

- Problem with iocp requirement [\#500](https://github.com/TheHive-Project/Cortex-Analyzers/issues/500)

## [2.1.2](https://github.com/TheHive-Project/Cortex-Analyzers/tree/2.1.2) (2019-06-16)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/2.1.1...2.1.2)

## [2.1.1](https://github.com/TheHive-Project/Cortex-Analyzers/tree/2.1.1) (2019-06-16)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/2.1.0...2.1.1)

## [2.1.0](https://github.com/TheHive-Project/Cortex-Analyzers/tree/2.1.0) (2019-06-09)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/2.0.1...2.1.0)

**Closed issues:**

- \[Bug\] IBM X-Force Analyzer adds an extra slash which prevents it from running correctly [\#487](https://github.com/TheHive-Project/Cortex-Analyzers/issues/487)
- "errorMessage": "Missing dataType field" [\#481](https://github.com/TheHive-Project/Cortex-Analyzers/issues/481)
- Hashdd\_Detail\_1\_0 throwing error [\#461](https://github.com/TheHive-Project/Cortex-Analyzers/issues/461)
- Cuckoo Sandbox Analyzer error [\#458](https://github.com/TheHive-Project/Cortex-Analyzers/issues/458)
-   "errorMessage": "Invalid output\n" on Mail Responder [\#452](https://github.com/TheHive-Project/Cortex-Analyzers/issues/452)
- \[Bug\] EmlParser has incomplete header [\#484](https://github.com/TheHive-Project/Cortex-Analyzers/issues/484)
- \[Bug\] OpenXML files detected as zip but ignored by Oletools. [\#475](https://github.com/TheHive-Project/Cortex-Analyzers/issues/475)
- \[Bug\] Malwares\_GetReport\_1\_0 [\#470](https://github.com/TheHive-Project/Cortex-Analyzers/issues/470)
- FileInfo : extract URL from documents like PDF or Office [\#465](https://github.com/TheHive-Project/Cortex-Analyzers/issues/465)
- Use up to date msg-Extract lib  in FileInfo [\#464](https://github.com/TheHive-Project/Cortex-Analyzers/issues/464)
- \[FR\] Updated crt.sh Analyzer [\#438](https://github.com/TheHive-Project/Cortex-Analyzers/issues/438)

**Merged pull requests:**

- added custom Dns sinkholed ip [\#482](https://github.com/TheHive-Project/Cortex-Analyzers/pull/482) ([garanews](https://github.com/garanews))
- remove extra slash [\#488](https://github.com/TheHive-Project/Cortex-Analyzers/pull/488) ([garanews](https://github.com/garanews))
- EmlParser - Fixed headers and displayTo  [\#486](https://github.com/TheHive-Project/Cortex-Analyzers/pull/486) ([mgabriel-silva](https://github.com/mgabriel-silva))
- yeti api key [\#478](https://github.com/TheHive-Project/Cortex-Analyzers/pull/478) ([siisar](https://github.com/siisar))
- Possibility to use a Yeti apikey. [\#477](https://github.com/TheHive-Project/Cortex-Analyzers/pull/477) ([siisar](https://github.com/siisar))
- Utility to make running an Analyzer locally easier, helpful in development [\#471](https://github.com/TheHive-Project/Cortex-Analyzers/pull/471) ([ndejong](https://github.com/ndejong))
- Use VirusTotal with python3  \(issue \#361\) [\#446](https://github.com/TheHive-Project/Cortex-Analyzers/pull/446) ([Nergie](https://github.com/Nergie))
- Fix emlParser crash [\#439](https://github.com/TheHive-Project/Cortex-Analyzers/pull/439) ([agix](https://github.com/agix))
- DNSSinkhole analyzer [\#434](https://github.com/TheHive-Project/Cortex-Analyzers/pull/434) ([garanews](https://github.com/garanews))
- Crtsh updates [\#432](https://github.com/TheHive-Project/Cortex-Analyzers/pull/432) ([kx499-zz](https://github.com/kx499-zz))
- New analyzer: Talos Reputation [\#427](https://github.com/TheHive-Project/Cortex-Analyzers/pull/427) ([mgabriel-silva](https://github.com/mgabriel-silva))

## [2.0.1](https://github.com/TheHive-Project/Cortex-Analyzers/tree/2.0.1) (2019-04-05)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/2.0.0...2.0.1)

**Closed issues:**

- \[Bug\] Invalid version for stable Docker image [\#453](https://github.com/TheHive-Project/Cortex-Analyzers/issues/453)

## [2.0.0](https://github.com/TheHive-Project/Cortex-Analyzers/tree/2.0.0) (2019-04-05)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/1.16.0...2.0.0)

**Closed issues:**

- \[Help Wanted\] First Analyser [\#449](https://github.com/TheHive-Project/Cortex-Analyzers/issues/449)
- \[FR\] Remove contrib folder [\#451](https://github.com/TheHive-Project/Cortex-Analyzers/issues/451)
- \[FR\] Add support to dockerized analyzers [\#450](https://github.com/TheHive-Project/Cortex-Analyzers/issues/450)

## [1.16.0](https://github.com/TheHive-Project/Cortex-Analyzers/tree/1.16.0) (2019-03-27)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/1.15.3...1.16.0)

**Closed issues:**

- Different analyzer results between manually built instance and trainingVM [\#442](https://github.com/TheHive-Project/Cortex-Analyzers/issues/442)
- \[Bug\] [\#433](https://github.com/TheHive-Project/Cortex-Analyzers/issues/433)
- Crowdstrike Falcon Responder [\#423](https://github.com/TheHive-Project/Cortex-Analyzers/issues/423)
- Backscatter.io Analyzer [\#422](https://github.com/TheHive-Project/Cortex-Analyzers/issues/422)
- AbuseIPDB analyzer creation [\#353](https://github.com/TheHive-Project/Cortex-Analyzers/issues/353)

**Merged pull requests:**

- Add responder QRadarAutoClose\[FR\#441\] [\#443](https://github.com/TheHive-Project/Cortex-Analyzers/pull/443) ([cyberpescadito](https://github.com/cyberpescadito))
- added templates for AbuseIPDB [\#425](https://github.com/TheHive-Project/Cortex-Analyzers/pull/425) ([mlodic](https://github.com/mlodic))
- A responder for the Crowdstrike Falcon custom IOC api [\#421](https://github.com/TheHive-Project/Cortex-Analyzers/pull/421) ([ag-michael](https://github.com/ag-michael))
- New analyzer: Backscatter.io [\#420](https://github.com/TheHive-Project/Cortex-Analyzers/pull/420) ([9b](https://github.com/9b))
- Added AbuseIPDB analyzer [\#400](https://github.com/TheHive-Project/Cortex-Analyzers/pull/400) ([mlodic](https://github.com/mlodic))
- Added SoltraEdge Analyzer [\#268](https://github.com/TheHive-Project/Cortex-Analyzers/pull/268) ([NFCERT](https://github.com/NFCERT))

## [1.15.3](https://github.com/TheHive-Project/Cortex-Analyzers/tree/1.15.3) (2019-02-28)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/1.15.2...1.15.3)

**Closed issues:**

- \[FR\] New URLhaus API [\#431](https://github.com/TheHive-Project/Cortex-Analyzers/issues/431)
- Proofpoint analyzer fails Unexpected Error: Unicode-objects must be encoded before hashing [\#417](https://github.com/TheHive-Project/Cortex-Analyzers/issues/417)

**Merged pull requests:**

- Updating Cuckoo Analyzer/Report Templates [\#418](https://github.com/TheHive-Project/Cortex-Analyzers/pull/418) ([nicpenning](https://github.com/nicpenning))

## [1.15.2](https://github.com/TheHive-Project/Cortex-Analyzers/tree/1.15.2) (2019-02-11)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/1.15.1...1.15.2)

**Closed issues:**

- Analyzer creation : "invalid output" [\#412](https://github.com/TheHive-Project/Cortex-Analyzers/issues/412)
- EmlParser\_1\_1 not parsing .msg files [\#401](https://github.com/TheHive-Project/Cortex-Analyzers/issues/401)
- MISP Analyzer only queries first configured MISP instance [\#378](https://github.com/TheHive-Project/Cortex-Analyzers/issues/378)
- Issue with encoding in mailer responder [\#416](https://github.com/TheHive-Project/Cortex-Analyzers/issues/416)
- Restrict UnshortenLink usage to urls without IPs and/or ports [\#413](https://github.com/TheHive-Project/Cortex-Analyzers/issues/413)
- Crtsh Analyzer: crt.sh result is a nested list [\#410](https://github.com/TheHive-Project/Cortex-Analyzers/issues/410)
- MISP: fix requirements; enum not required for python 3.4+ [\#409](https://github.com/TheHive-Project/Cortex-Analyzers/issues/409)
- FileInfo Manalyze - \[plugin\_btcaddress\] Renamed to plugin\_cryptoaddress. [\#408](https://github.com/TheHive-Project/Cortex-Analyzers/issues/408)
-  Bug: a broken link in the Cymon\_Check\_IP report [\#406](https://github.com/TheHive-Project/Cortex-Analyzers/issues/406)
- Wrong File handling in OTXQuery Analyzer [\#313](https://github.com/TheHive-Project/Cortex-Analyzers/issues/313)

**Merged pull requests:**

- Fix for \#410 removed wrapping of crt.sh result in a list [\#411](https://github.com/TheHive-Project/Cortex-Analyzers/pull/411) ([sprungknoedl](https://github.com/sprungknoedl))
- Fix a broken link in the Cymon\_Check\_IP report [\#407](https://github.com/TheHive-Project/Cortex-Analyzers/pull/407) ([ninoseki](https://github.com/ninoseki))

## [1.15.1](https://github.com/TheHive-Project/Cortex-Analyzers/tree/1.15.1) (2019-01-09)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/1.15.0...1.15.1)

**Closed issues:**

- Wrong command path in HIBP\_Query.json [\#404](https://github.com/TheHive-Project/Cortex-Analyzers/issues/404)
- Malwares Analyzer for Python 3.4+ [\#402](https://github.com/TheHive-Project/Cortex-Analyzers/issues/402)

**Merged pull requests:**

- make code python 3.4 compatible [\#403](https://github.com/TheHive-Project/Cortex-Analyzers/pull/403) ([dadokkio](https://github.com/dadokkio))
- fix the lack of dependency called enum in ubuntu 16.04 [\#398](https://github.com/TheHive-Project/Cortex-Analyzers/pull/398) ([yojo3000](https://github.com/yojo3000))

## [1.15.0](https://github.com/TheHive-Project/Cortex-Analyzers/tree/1.15.0) (2018-12-20)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/1.14.4...1.15.0)

**Closed issues:**

- Analyzer report samples/examples [\#390](https://github.com/TheHive-Project/Cortex-Analyzers/issues/390)
- Improvement: Eml\_Parser Analyzer & Template [\#394](https://github.com/TheHive-Project/Cortex-Analyzers/issues/394)
- New Analyzer: Cisco Umbrella Reporting [\#385](https://github.com/TheHive-Project/Cortex-Analyzers/issues/385)
- Cisco Umbrella Blacklister Responder [\#382](https://github.com/TheHive-Project/Cortex-Analyzers/issues/382)
- New analyzer : Cyberprotect ThreatScore [\#373](https://github.com/TheHive-Project/Cortex-Analyzers/issues/373)
- New Analyzer: SecurityTrails [\#370](https://github.com/TheHive-Project/Cortex-Analyzers/issues/370)
- Fortigard Report Template needs to be updated with new reclassification url [\#345](https://github.com/TheHive-Project/Cortex-Analyzers/issues/345)
- Revamp Shodan analyzer [\#327](https://github.com/TheHive-Project/Cortex-Analyzers/issues/327)
- Update DomainTools analyzer with new flavors [\#320](https://github.com/TheHive-Project/Cortex-Analyzers/issues/320)
- Add support for query parameters in DNSDB [\#318](https://github.com/TheHive-Project/Cortex-Analyzers/issues/318)
- Analyzer - Haveibeenpwned.com Lookup [\#190](https://github.com/TheHive-Project/Cortex-Analyzers/issues/190)

**Merged pull requests:**

- Improvement: Eml\_Parser Analyzer & Template [\#393](https://github.com/TheHive-Project/Cortex-Analyzers/pull/393) ([arnydo](https://github.com/arnydo))
- Analyzer/Umbrella & Templates [\#392](https://github.com/TheHive-Project/Cortex-Analyzers/pull/392) ([arnydo](https://github.com/arnydo))
- Adding Patrowl analyzer [\#386](https://github.com/TheHive-Project/Cortex-Analyzers/pull/386) ([MaKyOtOx](https://github.com/MaKyOtOx))
- Responder/umbrella blacklister [\#383](https://github.com/TheHive-Project/Cortex-Analyzers/pull/383) ([arnydo](https://github.com/arnydo))
- HIBP\_Query - Option to include Unverified Breaches [\#381](https://github.com/TheHive-Project/Cortex-Analyzers/pull/381) ([arnydo](https://github.com/arnydo))
- Improve/mailer [\#376](https://github.com/TheHive-Project/Cortex-Analyzers/pull/376) ([arnydo](https://github.com/arnydo))
- New analyzer : Cyberprotect ThreatScore [\#374](https://github.com/TheHive-Project/Cortex-Analyzers/pull/374) ([remiallain](https://github.com/remiallain))
- feat: add SecurityTrails analyzers [\#371](https://github.com/TheHive-Project/Cortex-Analyzers/pull/371) ([ninoseki](https://github.com/ninoseki))
- Additional features for IBM X-force plug-in [\#368](https://github.com/TheHive-Project/Cortex-Analyzers/pull/368) ([jeffrey-e](https://github.com/jeffrey-e))
- Added HIBP Analyzer with templates [\#367](https://github.com/TheHive-Project/Cortex-Analyzers/pull/367) ([crackytsi](https://github.com/crackytsi))
- Fix Fortiguard reclassification request URL [\#346](https://github.com/TheHive-Project/Cortex-Analyzers/pull/346) ([megan201296](https://github.com/megan201296))
- Revamp Shodan analyzer [\#328](https://github.com/TheHive-Project/Cortex-Analyzers/pull/328) ([amr-cossi](https://github.com/amr-cossi))
- Feature/domain tools more flavors [\#321](https://github.com/TheHive-Project/Cortex-Analyzers/pull/321) ([amr-cossi](https://github.com/amr-cossi))
- Add DNSDB API parameters [\#319](https://github.com/TheHive-Project/Cortex-Analyzers/pull/319) ([amr-cossi](https://github.com/amr-cossi))

## [1.14.4](https://github.com/TheHive-Project/Cortex-Analyzers/tree/1.14.4) (2018-12-05)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/1.14.3...1.14.4)

**Closed issues:**

- New Analyzer: ';--have i been pwned? [\#388](https://github.com/TheHive-Project/Cortex-Analyzers/issues/388)
- Add option to specify SMTP Port for Mailer Responder [\#377](https://github.com/TheHive-Project/Cortex-Analyzers/issues/377)
- Virustotal: update short reports to distinguish Scan from GetReport flavors [\#389](https://github.com/TheHive-Project/Cortex-Analyzers/issues/389)
- msg-extractor library has been updated and brakes FileInfo analyzer [\#384](https://github.com/TheHive-Project/Cortex-Analyzers/issues/384)

## [1.14.3](https://github.com/TheHive-Project/Cortex-Analyzers/tree/1.14.3) (2018-11-28)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/1.14.2...1.14.3)

**Closed issues:**

- CERTatPassiveDNS\_2\_0 Invalid File for WHOIS.sh [\#349](https://github.com/TheHive-Project/Cortex-Analyzers/issues/349)
- eml\_parser Unexpected Error: list index out of range [\#352](https://github.com/TheHive-Project/Cortex-Analyzers/issues/352)

## [1.14.2](https://github.com/TheHive-Project/Cortex-Analyzers/tree/1.14.2) (2018-11-16)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/1.14.1...1.14.2)

**Closed issues:**

- Fix URLHaus long template [\#375](https://github.com/TheHive-Project/Cortex-Analyzers/issues/375)

## [1.14.1](https://github.com/TheHive-Project/Cortex-Analyzers/tree/1.14.1) (2018-11-09)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/1.14.0...1.14.1)

**Closed issues:**

- FileInfo 5.0 Dockerized .exe analysis [\#369](https://github.com/TheHive-Project/Cortex-Analyzers/issues/369)
- Proofpoint analyzer definition missing the configuration objects [\#366](https://github.com/TheHive-Project/Cortex-Analyzers/issues/366)

**Merged pull requests:**

- fix in case GSB value is missing [\#365](https://github.com/TheHive-Project/Cortex-Analyzers/pull/365) ([garanews](https://github.com/garanews))
- fix: "cut: the delimiter must be a single character" [\#364](https://github.com/TheHive-Project/Cortex-Analyzers/pull/364) ([garanews](https://github.com/garanews))
- Fix for Fortiguard to handle FQDNs as well as domains and urls [\#358](https://github.com/TheHive-Project/Cortex-Analyzers/pull/358) ([phpsystems](https://github.com/phpsystems))

## [1.14.0](https://github.com/TheHive-Project/Cortex-Analyzers/tree/1.14.0) (2018-10-26)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/1.13.2...1.14.0)

**Closed issues:**

- Joe Sandbox Analyzer returning error with Joe Sandbox Cloud Pro [\#357](https://github.com/TheHive-Project/Cortex-Analyzers/issues/357)
- Yara analyzer: 'can't open include file' [\#354](https://github.com/TheHive-Project/Cortex-Analyzers/issues/354)
- Cortex Responder - Invalid Output [\#331](https://github.com/TheHive-Project/Cortex-Analyzers/issues/331)
- Add support to responders in cortexutils [\#316](https://github.com/TheHive-Project/Cortex-Analyzers/issues/316)
- Could not get Yeti analyzer worked in cortex [\#307](https://github.com/TheHive-Project/Cortex-Analyzers/issues/307)
- IPv4 address Extractor regex does not match only IPv4 address [\#198](https://github.com/TheHive-Project/Cortex-Analyzers/issues/198)
- MISP WarningLists CIDR notation support [\#197](https://github.com/TheHive-Project/Cortex-Analyzers/issues/197)
- Request for a Cortex Analyzer for Recorded Future [\#102](https://github.com/TheHive-Project/Cortex-Analyzers/issues/102)
- Fixes file not found issue and empty result set in CERT.at passive dns analyzer [\#362](https://github.com/TheHive-Project/Cortex-Analyzers/issues/362)
- Add RTF support in FileInfo [\#360](https://github.com/TheHive-Project/Cortex-Analyzers/issues/360)
- Force python3 for MISP-Analyzer [\#356](https://github.com/TheHive-Project/Cortex-Analyzers/issues/356)
- PassiveTotal\_Passive\_Dns\_2\_0 ordering issue [\#329](https://github.com/TheHive-Project/Cortex-Analyzers/issues/329)
- Add new flavors in Onyphe analyzer [\#324](https://github.com/TheHive-Project/Cortex-Analyzers/issues/324)
- HybridAnalysis analyzer does not properly handle filenames on some cases [\#323](https://github.com/TheHive-Project/Cortex-Analyzers/issues/323)
- New Analyzer: Investigate [\#309](https://github.com/TheHive-Project/Cortex-Analyzers/issues/309)
- New analyzer : Google DNS over HTTPS  [\#306](https://github.com/TheHive-Project/Cortex-Analyzers/issues/306)
- Improve error msg when VT Get Report does not have an entry for [\#248](https://github.com/TheHive-Project/Cortex-Analyzers/issues/248)
- Urlscan Analyzer [\#131](https://github.com/TheHive-Project/Cortex-Analyzers/issues/131)
- Proofpoint Forensics Lookup [\#117](https://github.com/TheHive-Project/Cortex-Analyzers/issues/117)

**Merged pull requests:**

- PassiveTotal\_Passive\_Dns\_2\_0: Improve the ordering of the records [\#330](https://github.com/TheHive-Project/Cortex-Analyzers/pull/330) ([ninoseki](https://github.com/ninoseki))
- ProofPoint Threat Insight Forensics Analyzer [\#123](https://github.com/TheHive-Project/Cortex-Analyzers/pull/123) ([typonino](https://github.com/typonino))
- Fix a typo in URLhaus's long.html [\#348](https://github.com/TheHive-Project/Cortex-Analyzers/pull/348) ([ninoseki](https://github.com/ninoseki))
- Add RecordedFuture Analyzer [\#347](https://github.com/TheHive-Project/Cortex-Analyzers/pull/347) ([jojoob](https://github.com/jojoob))
- Add urlscan.io search analyzer [\#337](https://github.com/TheHive-Project/Cortex-Analyzers/pull/337) ([ninoseki](https://github.com/ninoseki))
- Add Datascan and Inetnum flavors [\#326](https://github.com/TheHive-Project/Cortex-Analyzers/pull/326) ([amr-cossi](https://github.com/amr-cossi))
- New Analyzer: Investigate [\#310](https://github.com/TheHive-Project/Cortex-Analyzers/pull/310) ([yasty](https://github.com/yasty))
- New analyzer : Google DNS over HTTPS [\#305](https://github.com/TheHive-Project/Cortex-Analyzers/pull/305) ([0xswitch](https://github.com/0xswitch))

## [1.13.2](https://github.com/TheHive-Project/Cortex-Analyzers/tree/1.13.2) (2018-10-16)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/1.13.1...1.13.2)

**Closed issues:**

- Cuckoo file submission Analyzer error [\#177](https://github.com/TheHive-Project/Cortex-Analyzers/issues/177)

## [1.13.1](https://github.com/TheHive-Project/Cortex-Analyzers/tree/1.13.1) (2018-09-19)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/1.13.0...1.13.1)

**Closed issues:**

- Wrong datatype in artifact\(\) in DShield analyzer  [\#344](https://github.com/TheHive-Project/Cortex-Analyzers/issues/344)

## [1.13.0](https://github.com/TheHive-Project/Cortex-Analyzers/tree/1.13.0) (2018-09-18)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/1.12.0...1.13.0)

**Closed issues:**

- Cortex Responder - "thehive:log" datatype [\#343](https://github.com/TheHive-Project/Cortex-Analyzers/issues/343)
- DomainTools Analyzer Risk is broken. Gives authentication errors [\#338](https://github.com/TheHive-Project/Cortex-Analyzers/issues/338)
- Cortex-analyzer deb package? [\#336](https://github.com/TheHive-Project/Cortex-Analyzers/issues/336)
- Fix issues with VMRay analyzer [\#332](https://github.com/TheHive-Project/Cortex-Analyzers/issues/332)
- StopForumSpam analyzer [\#205](https://github.com/TheHive-Project/Cortex-Analyzers/issues/205)
- Fireeye iSIGHT Analyzer [\#160](https://github.com/TheHive-Project/Cortex-Analyzers/issues/160)
- Fix code in Domaintools analyzer [\#341](https://github.com/TheHive-Project/Cortex-Analyzers/issues/341)
- Wrong template in C1fApp analyzer short report [\#340](https://github.com/TheHive-Project/Cortex-Analyzers/issues/340)
- Whois History  has no mini report [\#339](https://github.com/TheHive-Project/Cortex-Analyzers/issues/339)
- MISP Analysis failes  [\#335](https://github.com/TheHive-Project/Cortex-Analyzers/issues/335)
- \[URLhaus\] Change of format from URLhaus [\#308](https://github.com/TheHive-Project/Cortex-Analyzers/issues/308)
- New analyzer: Pulsedive [\#303](https://github.com/TheHive-Project/Cortex-Analyzers/issues/303)
- FortiGuard URL: taxonomy is too rigid [\#295](https://github.com/TheHive-Project/Cortex-Analyzers/issues/295)
- New analyzer : Hunter.io [\#293](https://github.com/TheHive-Project/Cortex-Analyzers/issues/293)
- Manalyze analyzer [\#116](https://github.com/TheHive-Project/Cortex-Analyzers/issues/116)

**Merged pull requests:**

- Manalyze submodule for FileInfo analyzer [\#333](https://github.com/TheHive-Project/Cortex-Analyzers/pull/333) ([3c7](https://github.com/3c7))
- add Phishing Initiative Scan analyzer. [\#317](https://github.com/TheHive-Project/Cortex-Analyzers/pull/317) ([sigalpes](https://github.com/sigalpes))
- New analyzer: DShield [\#300](https://github.com/TheHive-Project/Cortex-Analyzers/pull/300) ([xme](https://github.com/xme))
- Fortiguard url taxonomy [\#296](https://github.com/TheHive-Project/Cortex-Analyzers/pull/296) ([srilumpa](https://github.com/srilumpa))
- New analyzer: Hunter.io [\#294](https://github.com/TheHive-Project/Cortex-Analyzers/pull/294) ([remiallain](https://github.com/remiallain))

## [1.12.0](https://github.com/TheHive-Project/Cortex-Analyzers/tree/1.12.0) (2018-07-31)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/1.11.0...1.12.0)

**Closed issues:**

- Analyzer Running Issues : Invalid Output error on Cortex GUI [\#302](https://github.com/TheHive-Project/Cortex-Analyzers/issues/302)

**Merged pull requests:**

- Eml Parser analyzer [\#260](https://github.com/TheHive-Project/Cortex-Analyzers/pull/260) ([ninSmith](https://github.com/ninSmith))

## [1.11.0](https://github.com/TheHive-Project/Cortex-Analyzers/tree/1.11.0) (2018-07-13)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/1.10.4...1.11.0)

**Closed issues:**

- disable [\#301](https://github.com/TheHive-Project/Cortex-Analyzers/issues/301)
- New analyzer: DShield [\#299](https://github.com/TheHive-Project/Cortex-Analyzers/issues/299)
- New Analyzer: hashdd [\#282](https://github.com/TheHive-Project/Cortex-Analyzers/issues/282)
- Analyzer Issue : Abuse\_Finder  [\#277](https://github.com/TheHive-Project/Cortex-Analyzers/issues/277)
- New DomainTools API services requires new analyzer [\#240](https://github.com/TheHive-Project/Cortex-Analyzers/issues/240)
- Malwares analyzer has wrong api URL  [\#292](https://github.com/TheHive-Project/Cortex-Analyzers/issues/292)
- remove double quotes in short reports [\#291](https://github.com/TheHive-Project/Cortex-Analyzers/issues/291)
- MISP analyzer certificate validation and name configuration [\#286](https://github.com/TheHive-Project/Cortex-Analyzers/issues/286)
- FileInfo fixes [\#281](https://github.com/TheHive-Project/Cortex-Analyzers/issues/281)
- Update DomainTools Analyzer to pull Risk and Proximity Score [\#214](https://github.com/TheHive-Project/Cortex-Analyzers/issues/214)
- \[OS3 Hackathon\] Refactor File\_Info Analyzer [\#212](https://github.com/TheHive-Project/Cortex-Analyzers/issues/212)

**Merged pull requests:**

- VirusTotal URL report [\#289](https://github.com/TheHive-Project/Cortex-Analyzers/pull/289) ([srilumpa](https://github.com/srilumpa))
- Feature/urlhaus analyzer [\#285](https://github.com/TheHive-Project/Cortex-Analyzers/pull/285) ([ninoseki](https://github.com/ninoseki))
- Add hashdd analyzer [\#284](https://github.com/TheHive-Project/Cortex-Analyzers/pull/284) ([iosonogio](https://github.com/iosonogio))
- Add URLHaus analyzer [\#271](https://github.com/TheHive-Project/Cortex-Analyzers/pull/271) ([3c7](https://github.com/3c7))

## [1.10.4](https://github.com/TheHive-Project/Cortex-Analyzers/tree/1.10.4) (2018-06-23)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/1.10.3...1.10.4)

**Closed issues:**

- IBM X-Force and Abuse finder problems found in shorts and long report [\#290](https://github.com/TheHive-Project/Cortex-Analyzers/issues/290)

## [1.10.3](https://github.com/TheHive-Project/Cortex-Analyzers/tree/1.10.3) (2018-06-18)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/1.10.2...1.10.3)

**Closed issues:**

- Ofuscating an IOC signature before analyzing on VT  [\#288](https://github.com/TheHive-Project/Cortex-Analyzers/issues/288)
- New analyzer : Threatcrowd [\#243](https://github.com/TheHive-Project/Cortex-Analyzers/issues/243)
- IBM X-Force Exchange Analyzer [\#144](https://github.com/TheHive-Project/Cortex-Analyzers/issues/144)
- Msg\_Parser analyser show for all files [\#136](https://github.com/TheHive-Project/Cortex-Analyzers/issues/136)
- API Keys to be submitted through Cortex for Analyzers [\#7](https://github.com/TheHive-Project/Cortex-Analyzers/issues/7)
- ibm xforce analyzer "show-all" buttons don't work [\#287](https://github.com/TheHive-Project/Cortex-Analyzers/issues/287)

## [1.10.2](https://github.com/TheHive-Project/Cortex-Analyzers/tree/1.10.2) (2018-06-08)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/1.10.1...1.10.2)

**Closed issues:**

- Yara config for multi pathes is not parsing correctly in platform [\#274](https://github.com/TheHive-Project/Cortex-Analyzers/issues/274)
- Install analyzers in Red Hat Enterprise 7 [\#257](https://github.com/TheHive-Project/Cortex-Analyzers/issues/257)
- File encoding issue in Threatcrowd json file [\#283](https://github.com/TheHive-Project/Cortex-Analyzers/issues/283)
- IBMXForce template name [\#280](https://github.com/TheHive-Project/Cortex-Analyzers/issues/280)
- Allow to set self signed certificates in VMRay analyzer [\#279](https://github.com/TheHive-Project/Cortex-Analyzers/issues/279)
- IBMXforce Analyzer forces TLP1 [\#278](https://github.com/TheHive-Project/Cortex-Analyzers/issues/278)
- Greynoise minireport does not give any info when there is no record in report [\#275](https://github.com/TheHive-Project/Cortex-Analyzers/issues/275)
- encoding problem in ThreatCrowd [\#273](https://github.com/TheHive-Project/Cortex-Analyzers/issues/273)

## [1.10.1](https://github.com/TheHive-Project/Cortex-Analyzers/tree/1.10.1) (2018-06-06)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/1.10.0...1.10.1)

**Closed issues:**

- Wrong name for Staxx report template [\#272](https://github.com/TheHive-Project/Cortex-Analyzers/issues/272)

## [1.10.0](https://github.com/TheHive-Project/Cortex-Analyzers/tree/1.10.0) (2018-06-06)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/1.9.7...1.10.0)

**Closed issues:**

- Phishtank checkURL fails [\#261](https://github.com/TheHive-Project/Cortex-Analyzers/issues/261)
- New analyzer: malwares.com [\#251](https://github.com/TheHive-Project/Cortex-Analyzers/issues/251)
- DomainTools authentication appears to be broken [\#206](https://github.com/TheHive-Project/Cortex-Analyzers/issues/206)
- Release 1.10.0 [\#270](https://github.com/TheHive-Project/Cortex-Analyzers/issues/270)
- Create GreyNoise analyzer template [\#269](https://github.com/TheHive-Project/Cortex-Analyzers/issues/269)
- No short report in Hybrid-Analysis when there is no result [\#267](https://github.com/TheHive-Project/Cortex-Analyzers/issues/267)
- Payloadsecurity [\#262](https://github.com/TheHive-Project/Cortex-Analyzers/issues/262)
- Bug in EmergingThreats\_MalwareInfo analyzer [\#258](https://github.com/TheHive-Project/Cortex-Analyzers/issues/258)
- Error in permalink in Cymon long report template [\#238](https://github.com/TheHive-Project/Cortex-Analyzers/issues/238)
- Add ip dataType to CERT.at Passive DNS analyzer [\#237](https://github.com/TheHive-Project/Cortex-Analyzers/issues/237)
- Grey Noise analyzer [\#231](https://github.com/TheHive-Project/Cortex-Analyzers/issues/231)
- URLhaus analyzer [\#226](https://github.com/TheHive-Project/Cortex-Analyzers/issues/226)
- cybercrime-tracker.net analyzer [\#220](https://github.com/TheHive-Project/Cortex-Analyzers/issues/220)
- Anomali Staxx Analyzer [\#180](https://github.com/TheHive-Project/Cortex-Analyzers/issues/180)

**Merged pull requests:**

- Added the executable flag to cuckoosandbox\_analyzer.py [\#266](https://github.com/TheHive-Project/Cortex-Analyzers/pull/266) ([Jack28](https://github.com/Jack28))
- Download only new hash files [\#242](https://github.com/TheHive-Project/Cortex-Analyzers/pull/242) ([ktneely](https://github.com/ktneely))
- Add URLhaus analyzer [\#227](https://github.com/TheHive-Project/Cortex-Analyzers/pull/227) ([ninoseki](https://github.com/ninoseki))
- Develop branch, add Staxx Analyzer [\#263](https://github.com/TheHive-Project/Cortex-Analyzers/pull/263) ([syloktools](https://github.com/syloktools))
- Improve EmergingThreats analyzers [\#259](https://github.com/TheHive-Project/Cortex-Analyzers/pull/259) ([ant1](https://github.com/ant1))
- Created Mnemonic PDNS public and closed analyzers [\#256](https://github.com/TheHive-Project/Cortex-Analyzers/pull/256) ([NFCERT](https://github.com/NFCERT))
- New analyzer: malwares.com [\#252](https://github.com/TheHive-Project/Cortex-Analyzers/pull/252) ([garanews](https://github.com/garanews))
- add UnshortenLink analyzer [\#247](https://github.com/TheHive-Project/Cortex-Analyzers/pull/247) ([sigalpes](https://github.com/sigalpes))
- add threatcrowd analyzer [\#244](https://github.com/TheHive-Project/Cortex-Analyzers/pull/244) ([remiallain](https://github.com/remiallain))
- JoeSandbox analyzers: use a sane analysis timeout [\#239](https://github.com/TheHive-Project/Cortex-Analyzers/pull/239) ([ant1](https://github.com/ant1))
- GreyNoise analyzer [\#236](https://github.com/TheHive-Project/Cortex-Analyzers/pull/236) ([danielbrowne](https://github.com/danielbrowne))
- cybercrime-tracker.net analyzer [\#222](https://github.com/TheHive-Project/Cortex-Analyzers/pull/222) ([ph34tur3](https://github.com/ph34tur3))
- MISP WarningLists - Handling IP address lookup in CIDR IP ranges [\#200](https://github.com/TheHive-Project/Cortex-Analyzers/pull/200) ([srilumpa](https://github.com/srilumpa))
- created IBMXForce analyzer [\#187](https://github.com/TheHive-Project/Cortex-Analyzers/pull/187) ([garanews](https://github.com/garanews))

## [1.9.7](https://github.com/TheHive-Project/Cortex-Analyzers/tree/1.9.7) (2018-05-29)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/1.9.6...1.9.7)

**Closed issues:**

- extend templates with external libraries [\#250](https://github.com/TheHive-Project/Cortex-Analyzers/issues/250)
- Update analyzers configuration for Cortex2 [\#172](https://github.com/TheHive-Project/Cortex-Analyzers/issues/172)
- Bluecoat Analyzer [\#85](https://github.com/TheHive-Project/Cortex-Analyzers/issues/85)
- Yara no longer processing rules after cortex 2.0 update [\#245](https://github.com/TheHive-Project/Cortex-Analyzers/issues/245)

## [1.9.6](https://github.com/TheHive-Project/Cortex-Analyzers/tree/1.9.6) (2018-04-25)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/1.9.5...1.9.6)

**Closed issues:**

- Yeti pyton lib fails to install for python\_version \> 2.7 [\#241](https://github.com/TheHive-Project/Cortex-Analyzers/issues/241)

## [1.9.5](https://github.com/TheHive-Project/Cortex-Analyzers/tree/1.9.5) (2018-04-18)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/1.9.4...1.9.5)

**Closed issues:**

- VirusTotal Analyzer requirements missing from docker image [\#230](https://github.com/TheHive-Project/Cortex-Analyzers/issues/230)
- Remove emerging threat wrong template files [\#233](https://github.com/TheHive-Project/Cortex-Analyzers/issues/233)
- Censys analyzer : no uid given but the parameter is set [\#232](https://github.com/TheHive-Project/Cortex-Analyzers/issues/232)

## [1.9.4](https://github.com/TheHive-Project/Cortex-Analyzers/tree/1.9.4) (2018-04-13)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/1.9.3...1.9.4)

**Closed issues:**

- CIRCLPassiveSSL\_2\_0 requires colons or dashes in hashes [\#229](https://github.com/TheHive-Project/Cortex-Analyzers/issues/229)
- Hybrid Analysis returns success when filename query didn't work [\#223](https://github.com/TheHive-Project/Cortex-Analyzers/issues/223)

**Merged pull requests:**

- Fix JSB Url Analysis template [\#207](https://github.com/TheHive-Project/Cortex-Analyzers/pull/207) ([ant1](https://github.com/ant1))

## [1.9.3](https://github.com/TheHive-Project/Cortex-Analyzers/tree/1.9.3) (2018-04-09)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/1.9.2...1.9.3)

**Closed issues:**

- Feature Request: haveibeenpwned.com [\#189](https://github.com/TheHive-Project/Cortex-Analyzers/issues/189)
- Fix the default config of Cymon\_Check\_IP analyzer [\#225](https://github.com/TheHive-Project/Cortex-Analyzers/issues/225)
- Restrict abuse\_finder and file\_info dependencies to Python 2.7 [\#224](https://github.com/TheHive-Project/Cortex-Analyzers/issues/224)
- MISPWarningLists Analyzer searches for hashes case sensitive [\#221](https://github.com/TheHive-Project/Cortex-Analyzers/issues/221)
- Bluecoat Categorization failes [\#216](https://github.com/TheHive-Project/Cortex-Analyzers/issues/216)
- View All in template long not working [\#208](https://github.com/TheHive-Project/Cortex-Analyzers/issues/208)
- Cuckoo Analyzer changes the name of the file [\#188](https://github.com/TheHive-Project/Cortex-Analyzers/issues/188)

## [1.9.2](https://github.com/TheHive-Project/Cortex-Analyzers/tree/1.9.2) (2018-04-04)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/1.9.1...1.9.2)

**Closed issues:**

- Hybrid Analysis analyzer successful even if rate limit reached [\#215](https://github.com/TheHive-Project/Cortex-Analyzers/issues/215)
- Supper the new auto extract config name [\#219](https://github.com/TheHive-Project/Cortex-Analyzers/issues/219)
- Data field missing on file submission [\#218](https://github.com/TheHive-Project/Cortex-Analyzers/issues/218)
- OTXQuery\_2\_0 failes with Cortex2 [\#217](https://github.com/TheHive-Project/Cortex-Analyzers/issues/217)

## [1.9.1](https://github.com/TheHive-Project/Cortex-Analyzers/tree/1.9.1) (2018-03-30)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/1.9.0...1.9.1)

## [1.9.0](https://github.com/TheHive-Project/Cortex-Analyzers/tree/1.9.0) (2018-03-29)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/1.8.3...1.9.0)

**Closed issues:**

- Fortiguard analyzer : use HTTPS to request fortiguard service [\#201](https://github.com/TheHive-Project/Cortex-Analyzers/issues/201)
- DomainTools\_ReverseIP should accept fqdn and/or domain as datatype [\#193](https://github.com/TheHive-Project/Cortex-Analyzers/issues/193)
- Manage domain datatype in Name\_history service of DNSDB analyzer [\#183](https://github.com/TheHive-Project/Cortex-Analyzers/issues/183)
- Manage fqdn datatype in domain\_name service of DNSDB analyzer [\#182](https://github.com/TheHive-Project/Cortex-Analyzers/issues/182)
- Improve Phishtank maliciousness results  [\#181](https://github.com/TheHive-Project/Cortex-Analyzers/issues/181)
- IP type for CIRCL Passive DNS and others [\#99](https://github.com/TheHive-Project/Cortex-Analyzers/issues/99)

**Merged pull requests:**

- Fixes some problems with automatic artifact extraction [\#184](https://github.com/TheHive-Project/Cortex-Analyzers/pull/184) ([3c7](https://github.com/3c7))
- WIP: PEP8 all the things [\#165](https://github.com/TheHive-Project/Cortex-Analyzers/pull/165) ([3c7](https://github.com/3c7))
- added Malpedia Analyzer [\#168](https://github.com/TheHive-Project/Cortex-Analyzers/pull/168) ([garanews](https://github.com/garanews))
- Addedd cymon cortex analyzers [\#133](https://github.com/TheHive-Project/Cortex-Analyzers/pull/133) ([ST2Labs](https://github.com/ST2Labs))

## [1.8.3](https://github.com/TheHive-Project/Cortex-Analyzers/tree/1.8.3) (2018-03-23)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/1.8.2...1.8.3)

**Closed issues:**

- Abuse\_Finder\_2\_0 - Invalid analyzer output format [\#211](https://github.com/TheHive-Project/Cortex-Analyzers/issues/211)
- Bug in Abuse\_Finder Analyzer [\#161](https://github.com/TheHive-Project/Cortex-Analyzers/issues/161)

## [1.8.2](https://github.com/TheHive-Project/Cortex-Analyzers/tree/1.8.2) (2018-03-21)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/1.8.1...1.8.2)

**Closed issues:**

- Cortex-Analyzer - MISP-plugin no "ssl-verify = False" option [\#210](https://github.com/TheHive-Project/Cortex-Analyzers/issues/210)
- Cortex-Analyzer - MISP-plugin without proxy support/recognition [\#209](https://github.com/TheHive-Project/Cortex-Analyzers/issues/209)
- Bug: FortiGuard URLCategory Failure [\#203](https://github.com/TheHive-Project/Cortex-Analyzers/issues/203)
- MISP WarningLists long report does not display results [\#195](https://github.com/TheHive-Project/Cortex-Analyzers/issues/195)
- error in MISP/requirements.txt [\#179](https://github.com/TheHive-Project/Cortex-Analyzers/issues/179)
- Cuckoo Permission Denied [\#178](https://github.com/TheHive-Project/Cortex-Analyzers/issues/178)
- MISP Analyzer Tag and Sightings pull [\#175](https://github.com/TheHive-Project/Cortex-Analyzers/issues/175)
- Onyphe\_Ports\_1\_0 return bad data in JSON object [\#169](https://github.com/TheHive-Project/Cortex-Analyzers/issues/169)
- Joe Sandbox Analyzer returning error [\#156](https://github.com/TheHive-Project/Cortex-Analyzers/issues/156)

**Merged pull requests:**

- use https for request [\#204](https://github.com/TheHive-Project/Cortex-Analyzers/pull/204) ([ecapuano](https://github.com/ecapuano))
- MISP WarningLists reports [\#196](https://github.com/TheHive-Project/Cortex-Analyzers/pull/196) ([srilumpa](https://github.com/srilumpa))

## [1.8.1](https://github.com/TheHive-Project/Cortex-Analyzers/tree/1.8.1) (2018-02-05)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/1.8.0...1.8.1)

**Closed issues:**

- Bluecoat analyzer fails if domain contains subdomain [\#173](https://github.com/TheHive-Project/Cortex-Analyzers/issues/173)
- Bug in Onyphe\_Threats\_1 analyzer [\#170](https://github.com/TheHive-Project/Cortex-Analyzers/issues/170)
- Malpedia \(yara\) Analyzer [\#166](https://github.com/TheHive-Project/Cortex-Analyzers/issues/166)
- Updating VMRay Analyzer to accept files as dataType [\#157](https://github.com/TheHive-Project/Cortex-Analyzers/issues/157)

## [1.8.0](https://github.com/TheHive-Project/Cortex-Analyzers/tree/1.8.0) (2018-01-11)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/1.7.1...1.8.0)

**Closed issues:**

- MISP analyzer certpath option doesn't accept bool value [\#164](https://github.com/TheHive-Project/Cortex-Analyzers/issues/164)
- VirusShare downloader bash script bug [\#149](https://github.com/TheHive-Project/Cortex-Analyzers/issues/149)
- Censys.io analyzer [\#135](https://github.com/TheHive-Project/Cortex-Analyzers/issues/135)
- VirusTotal ignores Environment Proxies [\#130](https://github.com/TheHive-Project/Cortex-Analyzers/issues/130)
- TLP checks [\#96](https://github.com/TheHive-Project/Cortex-Analyzers/issues/96)
- C1fApp Analyzer [\#64](https://github.com/TheHive-Project/Cortex-Analyzers/issues/64)
- URLQuery Analyzer [\#18](https://github.com/TheHive-Project/Cortex-Analyzers/issues/18)
- Cuckoo Analysis Fails [\#162](https://github.com/TheHive-Project/Cortex-Analyzers/issues/162)
- MISP Warninglists analyzer [\#124](https://github.com/TheHive-Project/Cortex-Analyzers/issues/124)
- PayloadSecurity Sandbox [\#121](https://github.com/TheHive-Project/Cortex-Analyzers/issues/121)
- SinkDB Analyzer [\#112](https://github.com/TheHive-Project/Cortex-Analyzers/issues/112)
- C1fApp OSINT analyzer [\#103](https://github.com/TheHive-Project/Cortex-Analyzers/issues/103)
- TOR Exit Nodes IPs Analyzer [\#45](https://github.com/TheHive-Project/Cortex-Analyzers/issues/45)

**Merged pull requests:**

- Fixed requirements parsing MsgParser/requirements.txt [\#159](https://github.com/TheHive-Project/Cortex-Analyzers/pull/159) ([peasead](https://github.com/peasead))
- Censys.io analyzer [\#153](https://github.com/TheHive-Project/Cortex-Analyzers/pull/153) ([3c7](https://github.com/3c7))
- Fix getting filenames in analyzers [\#140](https://github.com/TheHive-Project/Cortex-Analyzers/pull/140) ([ant1](https://github.com/ant1))
- C1fApp Initial version [\#119](https://github.com/TheHive-Project/Cortex-Analyzers/pull/119) ([etz69](https://github.com/etz69))
- Feature/bluecoat [\#84](https://github.com/TheHive-Project/Cortex-Analyzers/pull/84) ([0xswitch](https://github.com/0xswitch))
- fix snort alerts [\#163](https://github.com/TheHive-Project/Cortex-Analyzers/pull/163) ([garanews](https://github.com/garanews))
- Fix mode when creating FireHOL ipset directory [\#158](https://github.com/TheHive-Project/Cortex-Analyzers/pull/158) ([srilumpa](https://github.com/srilumpa))
- Fixes \#149, removes download\_hashes.py [\#155](https://github.com/TheHive-Project/Cortex-Analyzers/pull/155) ([3c7](https://github.com/3c7))
- Add Onyphe analyzers [\#152](https://github.com/TheHive-Project/Cortex-Analyzers/pull/152) ([Pierre-Baudry](https://github.com/Pierre-Baudry))
- Joe Sandbox API version 2 support [\#141](https://github.com/TheHive-Project/Cortex-Analyzers/pull/141) ([ant1](https://github.com/ant1))
- Tor blutmagie [\#139](https://github.com/TheHive-Project/Cortex-Analyzers/pull/139) ([srilumpa](https://github.com/srilumpa))
- Tor project analyzer [\#138](https://github.com/TheHive-Project/Cortex-Analyzers/pull/138) ([srilumpa](https://github.com/srilumpa))
- Added SinkDB analyzer [\#134](https://github.com/TheHive-Project/Cortex-Analyzers/pull/134) ([3c7](https://github.com/3c7))
- Added MISP warning lists analyzer [\#129](https://github.com/TheHive-Project/Cortex-Analyzers/pull/129) ([3c7](https://github.com/3c7))
- PayloadSecurity Analyzer [\#122](https://github.com/TheHive-Project/Cortex-Analyzers/pull/122) ([typonino](https://github.com/typonino))
- Robtex API Analyzer [\#105](https://github.com/TheHive-Project/Cortex-Analyzers/pull/105) ([3c7](https://github.com/3c7))

## [1.7.1](https://github.com/TheHive-Project/Cortex-Analyzers/tree/1.7.1) (2017-12-06)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/1.7.0...1.7.1)

**Closed issues:**

- Issue with Shodan Analyzer [\#150](https://github.com/TheHive-Project/Cortex-Analyzers/issues/150)
- Analyzers using online query fails to use system proxy settings [\#143](https://github.com/TheHive-Project/Cortex-Analyzers/issues/143)
- Hippocampe Analyzer Fails [\#137](https://github.com/TheHive-Project/Cortex-Analyzers/issues/137)

**Merged pull requests:**

- Rename hybridanalysis\_analyzer.py to HybridAnalysis\_analyzer.py [\#151](https://github.com/TheHive-Project/Cortex-Analyzers/pull/151) ([treed593](https://github.com/treed593))

## [1.7.0](https://github.com/TheHive-Project/Cortex-Analyzers/tree/1.7.0) (2017-11-08)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/1.6.5...1.7.0)

**Closed issues:**

- PhishTank analyzer doesn't work [\#126](https://github.com/TheHive-Project/Cortex-Analyzers/issues/126)
- Cuckoo Analyzer requires final slash [\#113](https://github.com/TheHive-Project/Cortex-Analyzers/issues/113)
- Missing olefile in MsgParser requirements [\#101](https://github.com/TheHive-Project/Cortex-Analyzers/issues/101)
- VirusTotal URL Scan Bug [\#93](https://github.com/TheHive-Project/Cortex-Analyzers/issues/93)

**Merged pull requests:**

- add Analyzers Shodan [\#125](https://github.com/TheHive-Project/Cortex-Analyzers/pull/125) ([sebdraven](https://github.com/sebdraven))
- Updated VT Links in Long Report [\#111](https://github.com/TheHive-Project/Cortex-Analyzers/pull/111) ([saadkadhi](https://github.com/saadkadhi))
- Adding netaddr to requirements for nessus analyzer [\#83](https://github.com/TheHive-Project/Cortex-Analyzers/pull/83) ([drewstinnett](https://github.com/drewstinnett))
- Fix PhishTank analyzer [\#128](https://github.com/TheHive-Project/Cortex-Analyzers/pull/128) ([ilyaglow](https://github.com/ilyaglow))
- Fixed: hide empty panel from template [\#108](https://github.com/TheHive-Project/Cortex-Analyzers/pull/108) ([dadokkio](https://github.com/dadokkio))
- support both cuckoo versions [\#100](https://github.com/TheHive-Project/Cortex-Analyzers/pull/100) ([garanews](https://github.com/garanews))
- Fixes MISP Analyzer name bug [\#95](https://github.com/TheHive-Project/Cortex-Analyzers/pull/95) ([3c7](https://github.com/3c7))
- Added VxStream Sandbox \(Hybrid Analysis\) Analyzer [\#73](https://github.com/TheHive-Project/Cortex-Analyzers/pull/73) ([yugoslavskiy](https://github.com/yugoslavskiy))

## [1.6.5](https://github.com/TheHive-Project/Cortex-Analyzers/tree/1.6.5) (2017-11-05)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/1.6.4...1.6.5)

## [1.6.4](https://github.com/TheHive-Project/Cortex-Analyzers/tree/1.6.4) (2017-11-04)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/1.6.3...1.6.4)

**Closed issues:**

- Virusshare short report enhancements if SHA1 hash passed [\#115](https://github.com/TheHive-Project/Cortex-Analyzers/issues/115)
- name parameter for the MISP analyzer does behave as expected [\#94](https://github.com/TheHive-Project/Cortex-Analyzers/issues/94)
- MISP\_2\_0 analyzer does not seems compatible with python 2.7 [\#90](https://github.com/TheHive-Project/Cortex-Analyzers/issues/90)
- ET Intelligence Analyzer [\#79](https://github.com/TheHive-Project/Cortex-Analyzers/issues/79)
- Use naming conventions for analyzer config properties [\#33](https://github.com/TheHive-Project/Cortex-Analyzers/issues/33)
- Hybrid Analysis Analyzer [\#26](https://github.com/TheHive-Project/Cortex-Analyzers/issues/26)

**Merged pull requests:**

- fixed line break in WOT requirements.txt [\#132](https://github.com/TheHive-Project/Cortex-Analyzers/pull/132) ([peasead](https://github.com/peasead))
- Revert "Updated VT links in Long report" [\#110](https://github.com/TheHive-Project/Cortex-Analyzers/pull/110) ([saadkadhi](https://github.com/saadkadhi))
- Updated VT links in Long report [\#98](https://github.com/TheHive-Project/Cortex-Analyzers/pull/98) ([mthlvt](https://github.com/mthlvt))

## [1.6.3](https://github.com/TheHive-Project/Cortex-Analyzers/tree/1.6.3) (2017-09-10)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/1.6.2...1.6.3)

**Closed issues:**

- GoogleSafebrowsing Analyzer Fails with AttributeErrors [\#92](https://github.com/TheHive-Project/Cortex-Analyzers/issues/92)

**Merged pull requests:**

- MISP Analyzer: forgot to add same procedure if using just one MISP-Server [\#91](https://github.com/TheHive-Project/Cortex-Analyzers/pull/91) ([3c7](https://github.com/3c7))

## [1.6.2](https://github.com/TheHive-Project/Cortex-Analyzers/tree/1.6.2) (2017-09-04)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/1.6.1...1.6.2)

**Closed issues:**

- Invalid Yeti templates folder name [\#89](https://github.com/TheHive-Project/Cortex-Analyzers/issues/89)

**Merged pull requests:**

- Updates to Virusshare analyzer [\#80](https://github.com/TheHive-Project/Cortex-Analyzers/pull/80) ([colinvanniekerk](https://github.com/colinvanniekerk))

## [1.6.1](https://github.com/TheHive-Project/Cortex-Analyzers/tree/1.6.1) (2017-09-04)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/1.6.0...1.6.1)

**Closed issues:**

- MISPClient.\_\_init\_\_, ssl parameter default to True but later used as filename [\#87](https://github.com/TheHive-Project/Cortex-Analyzers/issues/87)

**Merged pull requests:**

- Fixes bug in MISP client [\#88](https://github.com/TheHive-Project/Cortex-Analyzers/pull/88) ([3c7](https://github.com/3c7))
- added WOT analyzer & fixed cuckoo templates issue [\#77](https://github.com/TheHive-Project/Cortex-Analyzers/pull/77) ([garanews](https://github.com/garanews))
- Cuckoo Sandbox Analyzer [\#50](https://github.com/TheHive-Project/Cortex-Analyzers/pull/50) ([garanews](https://github.com/garanews))

## [1.6.0](https://github.com/TheHive-Project/Cortex-Analyzers/tree/1.6.0) (2017-07-27)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/1.5.1...1.6.0)

**Closed issues:**

- WOT analyzer [\#82](https://github.com/TheHive-Project/Cortex-Analyzers/issues/82)
- Add Analyzer for Yeti Platform [\#68](https://github.com/TheHive-Project/Cortex-Analyzers/issues/68)
- Cuckoo Sandbox Analyzer [\#23](https://github.com/TheHive-Project/Cortex-Analyzers/issues/23)

## [1.5.1](https://github.com/TheHive-Project/Cortex-Analyzers/tree/1.5.1) (2017-07-13)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/1.5.0...1.5.1)

**Closed issues:**

- Yara analyzer doesn't recognize 'sha1' field name from Yara-rules [\#62](https://github.com/TheHive-Project/Cortex-Analyzers/issues/62)
- Virustotal Scan returning incorrect taxonomy on URL scan [\#74](https://github.com/TheHive-Project/Cortex-Analyzers/issues/74)

## [1.5.0](https://github.com/TheHive-Project/Cortex-Analyzers/tree/1.5.0) (2017-07-05)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/1.4.4...1.5.0)

**Closed issues:**

- AlienVault OTX API change [\#70](https://github.com/TheHive-Project/Cortex-Analyzers/issues/70)
- Missing newlines in requirements.txt [\#60](https://github.com/TheHive-Project/Cortex-Analyzers/issues/60)
- Add missing check\_tlp config to GoogleSafeBrowsing analyzer [\#71](https://github.com/TheHive-Project/Cortex-Analyzers/issues/71)
- Fix the URL configuration of Hippocampe analyzer [\#69](https://github.com/TheHive-Project/Cortex-Analyzers/issues/69)
- Build a taxonomy in cortexutils  [\#66](https://github.com/TheHive-Project/Cortex-Analyzers/issues/66)
- Joe Sandbox 19: New Information in Reports [\#65](https://github.com/TheHive-Project/Cortex-Analyzers/issues/65)
- Review summary\(\) and short reports for https://github.com/CERT-BDF/TheHive/issues/131 [\#56](https://github.com/TheHive-Project/Cortex-Analyzers/issues/56)
- Abuse\_Finder analyzer analyzes "email" instead of "mail" [\#52](https://github.com/TheHive-Project/Cortex-Analyzers/issues/52)
- CERT.at PassiveDNS Analyzer [\#13](https://github.com/TheHive-Project/Cortex-Analyzers/issues/13)

**Merged pull requests:**

- Fixed mistake in blocklist script, added error on missing config [\#67](https://github.com/TheHive-Project/Cortex-Analyzers/pull/67) ([3c7](https://github.com/3c7))
- There were no carriage returns so it would break if you wanted to mass install the analyzer requirements [\#61](https://github.com/TheHive-Project/Cortex-Analyzers/pull/61) ([Popsiclestick](https://github.com/Popsiclestick))

## [1.4.4](https://github.com/TheHive-Project/Cortex-Analyzers/tree/1.4.4) (2017-06-15)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/1.4.3...1.4.4)

**Closed issues:**

- Inconsistance between long and short reports in MISP analyzer [\#59](https://github.com/TheHive-Project/Cortex-Analyzers/issues/59)

## [1.4.3](https://github.com/TheHive-Project/Cortex-Analyzers/tree/1.4.3) (2017-06-15)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/1.4.2...1.4.3)

**Closed issues:**

- How Can I contribute with? [\#53](https://github.com/TheHive-Project/Cortex-Analyzers/issues/53)
- cortexutils fails to generate error reports when the analyzer has no config [\#57](https://github.com/TheHive-Project/Cortex-Analyzers/issues/57)
- Encoding problem in cortexutils [\#54](https://github.com/TheHive-Project/Cortex-Analyzers/issues/54)

## [1.4.2](https://github.com/TheHive-Project/Cortex-Analyzers/tree/1.4.2) (2017-05-24)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/1.4.1...1.4.2)

## [1.4.1](https://github.com/TheHive-Project/Cortex-Analyzers/tree/1.4.1) (2017-05-23)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/1.4.0...1.4.1)

## [1.4.0](https://github.com/TheHive-Project/Cortex-Analyzers/tree/1.4.0) (2017-05-22)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/1.3.1...1.4.0)

**Closed issues:**

- Joe Sandbox Analyser Issue [\#44](https://github.com/TheHive-Project/Cortex-Analyzers/issues/44)
- Fortiguard API Changed [\#37](https://github.com/TheHive-Project/Cortex-Analyzers/issues/37)
- FireHOL blocklists analyzer [\#31](https://github.com/TheHive-Project/Cortex-Analyzers/issues/31)
- VMRay Analyzer [\#16](https://github.com/TheHive-Project/Cortex-Analyzers/issues/16)

**Merged pull requests:**

- corrected for change to fortiguard portal [\#51](https://github.com/TheHive-Project/Cortex-Analyzers/pull/51) ([ecapuano](https://github.com/ecapuano))

## [1.3.1](https://github.com/TheHive-Project/Cortex-Analyzers/tree/1.3.1) (2017-05-12)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/1.3.0...1.3.1)

## [1.3.0](https://github.com/TheHive-Project/Cortex-Analyzers/tree/1.3.0) (2017-05-08)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/1.2.0...1.3.0)

**Closed issues:**

- Report template for JoeSandbox\_Url\_Analysis [\#46](https://github.com/TheHive-Project/Cortex-Analyzers/issues/46)
- File\_Info analyzer has problems examining pe files [\#38](https://github.com/TheHive-Project/Cortex-Analyzers/issues/38)
- Update the polling interval in VT scan analyzer [\#42](https://github.com/TheHive-Project/Cortex-Analyzers/issues/42)
- Make cortexutils compatible with python 2 and 3 [\#35](https://github.com/TheHive-Project/Cortex-Analyzers/issues/35)
- Unify short template reports to use appropriate taxonomy [\#34](https://github.com/TheHive-Project/Cortex-Analyzers/issues/34)
- Add author and url attributes to analyzer descriptior files [\#32](https://github.com/TheHive-Project/Cortex-Analyzers/issues/32)
- Virusshare.com analyzer [\#30](https://github.com/TheHive-Project/Cortex-Analyzers/issues/30)
- YARA Analyzer [\#19](https://github.com/TheHive-Project/Cortex-Analyzers/issues/19)
- Google Safe Browsing Analyzer [\#17](https://github.com/TheHive-Project/Cortex-Analyzers/issues/17)
- CIRCL.lu PassiveSSL Analyzer [\#12](https://github.com/TheHive-Project/Cortex-Analyzers/issues/12)
- CIRCL.lu PassiveDNS Analyzer [\#11](https://github.com/TheHive-Project/Cortex-Analyzers/issues/11)
- Cut python 2 dependency by replacing ioc-parser in cortexutils.analyzer [\#4](https://github.com/TheHive-Project/Cortex-Analyzers/issues/4)
- Nessus Analyzer [\#1](https://github.com/TheHive-Project/Cortex-Analyzers/issues/1)

**Merged pull requests:**

- Automatic ioc extraction using RegEx [\#40](https://github.com/TheHive-Project/Cortex-Analyzers/pull/40) ([3c7](https://github.com/3c7))
- Added rate limit message for VirusTotal analyzer [\#39](https://github.com/TheHive-Project/Cortex-Analyzers/pull/39) ([3c7](https://github.com/3c7))
- Use StringIO.StringIO\(\) with python2 [\#36](https://github.com/TheHive-Project/Cortex-Analyzers/pull/36) ([3c7](https://github.com/3c7))

## [1.2.0](https://github.com/TheHive-Project/Cortex-Analyzers/tree/1.2.0) (2017-03-31)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/1.1.0...1.2.0)

**Closed issues:**

- OTXQuery : improve error handling [\#22](https://github.com/TheHive-Project/Cortex-Analyzers/issues/22)
- Analyzer Caching [\#6](https://github.com/TheHive-Project/Cortex-Analyzers/issues/6)
- Joe Sandbox Analyzer [\#27](https://github.com/TheHive-Project/Cortex-Analyzers/issues/27)
- MISP Analyzer [\#14](https://github.com/TheHive-Project/Cortex-Analyzers/issues/14)

**Merged pull requests:**

- Nessus Analyzer [\#20](https://github.com/TheHive-Project/Cortex-Analyzers/pull/20) ([guillomovitch](https://github.com/guillomovitch))

## [1.1.0](https://github.com/TheHive-Project/Cortex-Analyzers/tree/1.1.0) (2017-03-07)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/1.0.0...1.1.0)

**Closed issues:**

- OTX Query error when processing a file in Cortex  [\#21](https://github.com/TheHive-Project/Cortex-Analyzers/issues/21)
- Python \< 2.7 crashes on version check [\#10](https://github.com/TheHive-Project/Cortex-Analyzers/issues/10)
- VirusTotal GetReport can't get report for files from Cortex [\#9](https://github.com/TheHive-Project/Cortex-Analyzers/issues/9)
- Normalize analyzer's JSON configuration file [\#8](https://github.com/TheHive-Project/Cortex-Analyzers/issues/8)
- Analyzer Rate Limiting [\#5](https://github.com/TheHive-Project/Cortex-Analyzers/issues/5)
- Working on analyzers: CIRCL.lu PassiveSSL/DNS, CERT.AT PassiveDNS, MISP, IntelMQ, VMRay, Google Safebrowsing, URLQuery, yara [\#3](https://github.com/TheHive-Project/Cortex-Analyzers/issues/3)

## [1.0.0](https://github.com/TheHive-Project/Cortex-Analyzers/tree/1.0.0) (2017-02-17)

[Full Changelog](https://github.com/TheHive-Project/Cortex-Analyzers/compare/bafbe44f28b3f8d8dddd9bac3f16f2b0416f740c...1.0.0)

**Closed issues:**

-  "VirusTotal\_Scan" analyzer is not checking for TLP [\#2](https://github.com/TheHive-Project/Cortex-Analyzers/issues/2)



\* *This Changelog was automatically generated by [github_changelog_generator](https://github.com/github-changelog-generator/github-changelog-generator)*

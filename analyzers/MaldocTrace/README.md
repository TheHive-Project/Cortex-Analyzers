### MaldocTrace

Analyze a malicious document or script with [MaldocTrace](https://github.com/debugactiveprocess/MaldocTrace), an open source (Apache-2.0) tool that emulates VBA, Excel 4.0, VBScript and JScript on a simulated host and reports the command the file would finally run.

It reads Office documents (OLE, OOXML, RTF), OneNote, PDF, shortcuts, script files (VBS, JS, HTA, WSF), emails and ZIP/7z archives, and analyzes the files found inside too. The analysis is local: the file is never executed and no network request is made, so it needs no account and fits any TLP.

#### Requirements

None: the `maldoctrace` Python package carries the static binary for the platform.

#### Configuration

- `timeout`: time limit of the emulation, in seconds (default 120).
- `passwords`: passwords to try on encrypted documents and archives. Common ones, such as `infected` and Excel's default password, are always tried.
- `max_artifacts`: largest number of indicators returned as observables (default 100).

#### Results

- The short report shows the verdict with a score from 0 to 100, and the number of commands recovered.
- The long report shows the reasons of the verdict, the commands, the static findings, the decoded payloads, the malware configuration when the last stage is a known one, the files found inside and the indicators, with the ATT&CK techniques.
- URLs, domains, IP addresses, hashes, registry keys and user agents are returned as observables.

`unknown` means that the analysis could not tell (an unknown password, a time limit): it never means safe.

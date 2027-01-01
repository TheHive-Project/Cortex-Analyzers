# Dralvia analyzer

Phishing assessment of a single `url` observable using the
[Dralvia](https://dralvia.tech) API (`POST /api/tenant/v1/scan`, as
documented by the official [dralvia-sdk](https://github.com/Dralvia/dralvia-sdk)).

The short report shows the verdict (`Safe` / `Caution` / `Avoid`), the
0-100 score and the number of flags. The long report lists the flags
with their severities and any redirect/final-URL evidence the API
returns.

## Data sent to a third party

This is an **active check**. Every run sends the selected URL to
Dralvia over TLS, and Dralvia may visit the URL to assess it. Nothing
else from the case is sent. By default the analyzer does not run above
TLP:AMBER (`max_tlp: 2`) or PAP:GREEN (`max_pap: 1`); tighten or relax
those in the analyzer settings if your policy differs.

## Configuration

A Dralvia workspace API key is required (`key`); a free account works.
Create one on the API Keys page of the Dralvia console.

## Incomplete checks never look clean

If the service times out, the workspace quota is exhausted
(`usage_limit`), the key is rejected or lacks permission, or the scan
itself does not finish (`score_unavailable`), the job fails with that
reason. There is no verdict in those cases and the analyzer does not
invent one.

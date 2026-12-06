# How results are scored

Every tool result becomes a **finding** about an **entity** (for example the
account `mozilla @ dailymotion.com`). The engine combines all findings about one
entity into a score and a status. The code is in `src/lynxgaze/engine/scoring.py`.

## Base confidence per finding

These are judgment calls, not measured rates. They will be calibrated against a
labelled set of recorded results; until then, treat the score as a ranking aid.

| Adapter | Finding | Confidence |
|---|---|---|
| Sherlock | "Claimed" | 0.45 |
| Maigret | "Claimed" | 0.50 |
| Maigret | "Claimed" and profile fields extracted from the page | 0.70 |
| Maigret | result from a search-type check (`is_similar`) | 0.15 |
| WhatsMyName | "found" (frozen detections) | 0.40 |
| Holehe | "email used" (false positives seen on a reserved address) | 0.35 |
| phoneinfo | valid number (offline numbering plan) / invalid | 0.90 / 0.30 |
| Amass | name resolved by Amass's DNS checks / seen only in a source | 0.80 / 0.50 |
| theHarvester | hostname, by number of its sources (1 → 0.4, +0.1 each, max 0.7); URL, ASN | 0.40–0.70; 0.40 |
| theHarvester | IP reported for the domain (often reverse-IP data, shared hosting) | 0.30 |
| dnsrecords, rdap | live DNS answer; registry data | 0.95 |
| Shodan, Censys | open ports and services seen by the scanner | 0.85 |
| VirusTotal | reputation data for the seed | 0.90 |
| TinEye | page showing a copy of the image | 0.80 |
| ExifTool | metadata embedded in the image file | 0.90 |

Methodologies (for the same-method discount): `username-probe` (Sherlock,
Maigret, WhatsMyName), `resolved-enumeration` (Amass), `passive-aggregation`
(theHarvester), `dns`, `rdap`, `internet-scan` (Shodan, Censys), `reputation`
(VirusTotal), `reverse-image-search` (TinEye), `file-metadata` (ExifTool),
`email-registration-probe`,
`numbering-plan`.
| any | absent / inconclusive | 0.00 |

## Combining findings

1. Each adapter contributes only its strongest positive finding for the entity.
2. Adapters that use the same method are not independent. Sherlock and Maigret
   both probe websites for a username, so within a method the strongest adapter
   counts fully and each further adapter counts at 50%.
3. Scores combine as `1 - Π(1 - confidence × weight)`.
4. If an adapter explicitly reports the account as absent while another reports
   it present, the score is halved and the status is `contested`.

Example: Sherlock (0.45) and Maigret (0.50) both find an account:
`1 - (1 - 0.50) × (1 - 0.45 × 0.5) = 0.61`, status `corroborated`.

## Statuses

| Status | Meaning |
|---|---|
| `unverified` | One adapter reported it. Always the case for a single-source username hit. |
| `corroborated` | Two or more adapters reported it with an exact check. |
| `contested` | Adapters disagree. |
| `analyst_confirmed` | Set only by a person (not automated). |

## Blocked requests are not absence

Sites often block automated requests (HTTP 401, 403, 407, 429 or 5xx). Some
username checkers then report the account as "not found". In the recorded
Sherlock run in `tests/fixtures`, 75 of 265 "not found" results came with such a
status; GitHub, for example, answered 403 for an account that exists. Lynx Gaze
records these as **inconclusive**, so a block can never contest a real account.

## Runs that mostly failed

If at least 80% of a Sherlock run's site checks are inconclusive (connection
errors, blocking), the run is reported as `partial`: Sherlock exits normally in
that case, but its results say almost nothing, and the scan should not look
complete. Seen in practice when a proxy became unreachable mid-session.

## What a score does not mean

A high score means "this handle is probably registered on this site". It does
not mean the same person owns the handle everywhere, and it says nothing about
who that person is.

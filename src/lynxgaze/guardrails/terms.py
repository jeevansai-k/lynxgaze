"""Terms of use shown before first use. Changing the text requires a new version."""

from __future__ import annotations

import hashlib

TERMS_VERSION = "2026-12-05"

TERMS_TEXT = """\
LYNX GAZE - AUTHORIZED USE ONLY

Lynx Gaze collects publicly available information with third-party open-source
tools. By continuing you confirm that:

 1. You have a lawful purpose and, where needed, written authorization for every
    target you scan (for example your organization's own assets, a signed
    engagement scope, or your own accounts).
 2. You will not use Lynx Gaze to stalk, harass, dox, intimidate or covertly
    monitor any person, or to build profiles of private individuals without a
    lawful basis.
 3. You will comply with the laws that apply to you and to the people whose data
    you process, which may include India's Digital Personal Data Protection Act
    2023 and Information Technology Act 2000, the EU/UK GDPR, and computer
    misuse laws. You alone are responsible for lawful use.
 4. Results are leads, not facts. A username on two sites is not proof that the
    same person owns both. Single-source results are marked "unverified".
 5. Every query you make is written to a tamper-evident audit log, and results
    are deleted after the configured retention period.

Lynx Gaze does not bypass authentication, does not use leaked credentials or
breach data, and does not access private accounts. This is not legal advice.
"""

TERMS_SHA256 = hashlib.sha256(TERMS_TEXT.encode("utf-8")).hexdigest()

# Ethics and lawful use

Lynx Gaze is built for security teams, investigators, journalists and researchers
who have a lawful reason to look at publicly available information. The controls
below are part of the product, not optional extras.

## What Lynx Gaze will not do

* Bypass authentication, CAPTCHAs, paywalls or bot protection (Maigret's
  `--cloudflare-bypass` is never passed).
* Use leaked credentials, breach dumps, combo lists or infostealer logs
  (theHarvester's credential and stealer sources are blocked in code, M4).
* Trigger password-reset or account-recovery flows (Holehe always runs with
  `--no-password-recovery`), or keep the partial recovery emails and phone
  numbers some sites reveal.
* Collect or store whether someone has an account on an adult, dating, health,
  religious or political platform. These reveal special-category data (GDPR
  Art. 9), and the tools are often wrong: Holehe reported a reserved address that
  nobody owns as registered on two adult sites. Tools are told to skip these
  platforms where they can, and every remaining result is filtered out before
  anything is stored, including raw tool output. The list is built in and can
  only be extended (`withheld_platforms`).
* Send traffic to a target's hosts. Domain and IP scans are passive: Amass runs
  without `-active` and with `-rigid` (it stays inside the domain), theHarvester
  only uses passive sources that need no key and return no personal data (no
  breach, people or employee-email sources; no brute force, takeover checks,
  screenshots or probing), and DNS/RDAP queries concern the seed itself.
  Discovered hosts are recorded, never contacted.
* Keep domain or network contact details. RDAP registrant, admin, technical and
  abuse contact cards are dropped before storage; only the registrar or the
  network's organization is kept.
* Upload images or submit URLs to third parties without an explicit choice.
  TinEye uploads the image, so it is off by default even with a key.
  VirusTotal is used for lookups only; nothing is submitted, because
  submissions are shared with VirusTotal's community.
* Reveal where a photo was taken, or link photos to one camera, by default.
  ExifTool's GPS coordinates and device serial numbers are withheld unless an
  operator enables them in the configuration; only their presence is noted.
* Look up who owns a phone number. Phone seeds get offline numbering-plan facts
  only.
* Access private accounts or non-public systems.
* Turn a person's name into username guesses, run face recognition, track
  location, or re-scan people on a schedule.
* Automatically follow leads from a person-centric seed (username, email, phone,
  name, image). Each follow-up is a deliberate, audited action. Only domain
  and IP scans can follow up, when the operator opts in, one level deep, and
  only on hosts inside the same authorized scope.

## Built-in controls

* **Terms acceptance** before first use (`lynx init`, or once per dashboard
  user), versioned and audited.
* **Accountability**: dashboard users log in, and every scan, cancellation,
  deletion, report download and raw-output view is logged under their name.
  Analysts see only their own scans.
* **Purpose and legal basis** recorded for every scan.
* **Scope**: domain, IP and URL seeds must match a configured, unexpired scope
  (an organization's own assets or a signed engagement) unless the operator
  explicitly switches to permissive mode, which is flagged.
* **Audit log**: every scan, export, deletion and settings change is appended to
  a hash-chained log. `lynx audit verify` detects edits and deletions.
* **Retention**: results are deleted after `retention_days` (default 30),
  automatically before each scan or with `lynx purge`, and the personal data in
  the matching audit events is erased while the hash chain stays verifiable.
* **Erasure**: `lynx forget VALUE` deletes everything stored about a value,
  including every scan that found or mentioned it.
* **Unverified by default**: a username found by one tool is a lead, not a fact,
  and the same handle on two sites is never presented as the same person.

## Law

You are responsible for lawful use. Depending on where you and the people whose
data you process are, this may include India's Digital Personal Data Protection
Act 2023 and Information Technology Act 2000, the EU and UK GDPR, and computer
misuse laws. Note, for example, that the DPDP Act's exemption for publicly
available data covers data made public by the person themselves, not data made
public by others. This document is not legal advice; ask counsel for your case.

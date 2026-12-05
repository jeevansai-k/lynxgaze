"""Special-category data policy.

Knowing that someone has an account on an adult, dating, health, religious or
political platform reveals data that the GDPR (Art. 9) and similar laws treat as
special-category: sex life or sexual orientation, health, religious beliefs,
political opinions. Username and email checkers are also often wrong (Holehe
reported a reserved address that nobody owns as registered on two adult sites),
so such results could falsely expose a person.

Lynx Gaze therefore never collects or stores results for these platforms:

* tools that can skip them at the source are told to (Maigret ``--exclude-tags``,
  WhatsMyName categories);
* every adapter filters remaining results by platform before anything is stored,
  including the raw output kept as evidence.

The built-in lists cannot be switched off. The config option
``withheld_platforms`` adds more platforms.
"""

from __future__ import annotations

from collections.abc import Iterable

#: Maigret site tags whose sites are never checked.
SENSITIVE_MAIGRET_TAGS = frozenset(
    {"porn", "erotic", "webcam", "dating", "medicine", "psychology", "religion"}
)

#: WhatsMyName categories whose sites are never checked.
SENSITIVE_WMN_CATEGORIES = frozenset({"xx NSFW xx", "dating", "health", "political"})

#: Registrable domains whose results are never stored, from any tool.
SENSITIVE_PLATFORMS = frozenset(
    {
        # adult content (Holehe modules/porn, common in username site lists)
        "pornhub.com",
        "redtube.com",
        "xnxx.com",
        "xvideos.com",
        "xhamster.com",
        "youporn.com",
        "onlyfans.com",
        "chaturbate.com",
        "livejasmin.com",
        "babeshows.co.uk",
        # dating
        "tinder.com",
        "okcupid.com",
        "match.com",
        "badoo.com",
        "grindr.com",
        # health and emotional support (Holehe modules/medical)
        "7cups.com",
        "caringbridge.org",
        "patientslikeme.com",
    }
)


class SensitivePolicy:
    def __init__(self, extra_platforms: Iterable[str] = ()) -> None:
        self.platforms = SENSITIVE_PLATFORMS | {p.strip().lower() for p in extra_platforms if p}

    def withholds(self, platform: str) -> bool:
        platform = platform.lower().rstrip(".")
        return any(platform == p or platform.endswith("." + p) for p in self.platforms)

    def mentions_withheld(self, text: str) -> bool:
        """True if a line of tool output names a withheld platform."""
        lowered = text.lower()
        return any(p in lowered for p in self.platforms)

    def filter_lines(self, text: str) -> tuple[str, int]:
        """Drop output lines that name a withheld platform. Returns (text, dropped)."""
        kept, dropped = [], 0
        for line in text.splitlines(keepends=True):
            if self.mentions_withheld(line):
                dropped += 1
            else:
                kept.append(line)
        return "".join(kept), dropped

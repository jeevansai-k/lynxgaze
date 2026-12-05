"""Offline phone number facts from the numbering plan (libphonenumber, Apache-2.0).

No network access and no third-party lookup: the region, line type, original
carrier and time zones come from Google's libphonenumber metadata as packaged
in the ``phonenumbers`` library pinned in ``uv.lock``. Numbers can be ported
between carriers, so the carrier is the one the number range was allocated to,
not necessarily the current one.

Lynx Gaze deliberately does not do reverse lookups (who owns a number), caller
ID or carrier API queries.
"""

from __future__ import annotations

import json
from typing import Any, ClassVar

import phonenumbers
from phonenumbers import carrier, geocoder, timezone

from lynxgaze.adapters.base import Adapter, RunContext
from lynxgaze.domain import (
    AdapterResult,
    EntityType,
    Finding,
    FindingKind,
    HealthReport,
    HealthState,
    Polarity,
    RunStatus,
    Seed,
    SeedType,
)

VALID_CONFIDENCE = 0.9
INVALID_CONFIDENCE = 0.3
_TYPES = {v: k.lower() for k, v in vars(phonenumbers.PhoneNumberType).items() if k.isupper()}


def describe(e164: str) -> dict[str, Any]:
    number = phonenumbers.parse(e164, None)
    fmt = phonenumbers.PhoneNumberFormat
    return {
        "e164": phonenumbers.format_number(number, fmt.E164),
        "international": phonenumbers.format_number(number, fmt.INTERNATIONAL),
        "country_code": number.country_code,
        "region_code": phonenumbers.region_code_for_number(number),
        "region": geocoder.description_for_number(number, "en") or None,
        "number_type": _TYPES.get(phonenumbers.number_type(number), "unknown"),
        "valid": phonenumbers.is_valid_number(number),
        "possible": phonenumbers.is_possible_number(number),
        "original_carrier": carrier.name_for_number(number, "en") or None,
        "time_zones": [tz for tz in timezone.time_zones_for_number(number) if tz != "Etc/Unknown"],
    }


class PhoneInfoAdapter(Adapter):
    name: ClassVar[str] = "phoneinfo"
    description: ClassVar[str] = "Region, line type and original carrier, offline (libphonenumber)"
    seed_types = frozenset({SeedType.PHONE})
    methodology: ClassVar[str] = "numbering-plan"

    async def run(self, seed: Seed, ctx: RunContext) -> AdapterResult:
        try:
            info = describe(seed.value)
        except phonenumbers.NumberParseException as exc:
            return AdapterResult(status=RunStatus.FAILED, error=f"cannot parse number: {exc}")
        payload = {"source": f"phonenumbers {phonenumbers.__version__}", **info}
        artifact = ctx.store(
            json.dumps(payload, indent=2, sort_keys=True).encode("utf-8"),
            "phone_info.json",
            "application/json",
        )
        finding = Finding(
            adapter=self.name,
            kind=FindingKind.PHONE_NUMBER_INFO,
            polarity=Polarity.POSITIVE,
            entity_type=EntityType.PHONE,
            entity_key=info["e164"],
            entity_display=info["international"],
            confidence=VALID_CONFIDENCE if info["valid"] else INVALID_CONFIDENCE,
            attributes=info,
            artifact_sha256=artifact.sha256,
            artifact_locator="json:$",
        )
        return AdapterResult(
            status=RunStatus.OK,
            findings=[finding],
            artifacts=list(ctx.stored),
            stats={"valid": int(info["valid"])},
            tool_version=phonenumbers.__version__,
        )

    async def health(self) -> HealthReport:
        return HealthReport(
            adapter=self.name, state=HealthState.HEALTHY, tool_version=phonenumbers.__version__
        )

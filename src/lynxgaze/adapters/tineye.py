"""TinEye reverse image search (paid API), optional and **off by default**.

``POST https://api.tineye.com/rest/search/`` with the image as multipart field
``image_upload`` and the ``x-api-key`` header (pytineye client). TinEye finds
copies of an image (cropped, resized, edited); it is not face recognition.

This adapter sends the image to a third party, so it stays disabled even when a
key is set: an operator must enable it in the config. Matches on withheld
(sensitive) platforms are dropped before anything is stored. Kept per match:
domain, score, the page URLs that show the image, and crawl dates.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any, ClassVar

from lynxgaze.adapters.api import ApiAdapter, ApiError
from lynxgaze.adapters.base import RunContext
from lynxgaze.classify import detect_image
from lynxgaze.domain import (
    AdapterResult,
    EntityType,
    Finding,
    FindingKind,
    Polarity,
    RunStatus,
    Seed,
    SeedType,
)
from lynxgaze.engine.budget import BudgetExceededError
from lynxgaze.engine.normalize import canonical_url, platform_of
from lynxgaze.guardrails.sensitive import SensitivePolicy

API = "https://api.tineye.com/rest/search/"
MAX_IMAGE_BYTES = 20 * 1024 * 1024
MATCH_CONFIDENCE = 0.8


def reduce_matches(
    doc: dict[str, Any], policy: SensitivePolicy
) -> tuple[list[dict[str, Any]], int]:
    """Keep the useful fields of each match; drop matches on withheld platforms."""
    kept, withheld = [], 0
    for match in (doc.get("results") or {}).get("matches") or []:
        domain = str(match.get("domain") or "")
        if policy.withholds(platform_of(f"https://{domain}")):
            withheld += 1
            continue
        kept.append(
            {
                "domain": domain,
                "score": match.get("score"),
                "backlinks": [
                    {"backlink": b.get("backlink"), "crawl_date": b.get("crawl_date")}
                    for b in match.get("backlinks") or []
                    if isinstance(b, dict)
                    and str(b.get("backlink") or "").startswith(("http://", "https://"))
                ],
            }
        )
    return kept, withheld


def match_findings(
    matches: list[dict[str, Any]], sha: str | None, policy: SensitivePolicy
) -> list[Finding]:
    findings = []
    for index, match in enumerate(matches):
        for backlink in match["backlinks"]:
            page = canonical_url(backlink["backlink"])
            if policy.withholds(platform_of(page)):
                continue
            findings.append(
                Finding(
                    adapter=TinEyeAdapter.name,
                    kind=FindingKind.IMAGE_MATCH,
                    polarity=Polarity.POSITIVE,
                    entity_type=EntityType.URL,
                    entity_key=page,
                    entity_display=page,
                    confidence=MATCH_CONFIDENCE,
                    attributes={
                        "domain": match["domain"],
                        "score": match["score"],
                        "crawl_date": backlink["crawl_date"],
                    },
                    artifact_sha256=sha,
                    artifact_locator=f"json:matches[{index}]",
                )
            )
    return findings


class TinEyeAdapter(ApiAdapter):
    name: ClassVar[str] = "tineye"
    description: ClassVar[str] = (
        "Where copies of an image appear online (TinEye; uploads the image)"
    )
    seed_types = frozenset({SeedType.IMAGE})
    methodology: ClassVar[str] = "reverse-image-search"
    required_secrets: ClassVar[tuple[str, ...]] = ("TINEYE_API_KEY",)
    api_version: ClassVar[str] = "rest"

    async def run(self, seed: Seed, ctx: RunContext) -> AdapterResult:
        key = self.secret()
        if not key:
            return AdapterResult(
                status=RunStatus.SKIPPED, error="LYNX_SECRET_TINEYE_API_KEY not set"
            )
        path = Path(seed.value)
        media_type = detect_image(path)
        if media_type is None:
            return AdapterResult(status=RunStatus.FAILED, error="not a supported image")
        size = await asyncio.to_thread(lambda: path.stat().st_size)
        if size > MAX_IMAGE_BYTES:
            return AdapterResult(status=RunStatus.FAILED, error="image larger than 20 MiB")
        image = await asyncio.to_thread(path.read_bytes)
        form = {
            "offset": "0",
            "limit": str(int(self.options.get("limit", 50))),
            "sort": "score",
            "order": "desc",
        }
        try:
            async with self.client({"x-api-key": key}) as client:
                response = await self.request(
                    ctx,
                    client,
                    "POST",
                    API,
                    data=form,
                    files={"image_upload": (path.name, image, media_type)},
                )
            self.check_status(response, what="TinEye")
            doc = response.json()
            if doc.get("code") not in (None, 200):
                raise ApiError(f"TinEye: {doc.get('code')} {doc.get('messages')}")
        except (ApiError, BudgetExceededError, ValueError) as exc:
            return self.error_result(exc, ctx)
        matches, withheld = reduce_matches(doc, ctx.policy)
        artifact = ctx.store(
            json.dumps({"matches": matches}, indent=2, sort_keys=True).encode(),
            "tineye.json",
            "application/json",
        )
        findings = match_findings(matches, artifact.sha256, ctx.policy)
        return AdapterResult(
            status=RunStatus.OK,
            findings=findings,
            artifacts=list(ctx.stored),
            stats={"matches": len(matches), "pages": len(findings), "withheld_sensitive": withheld},
        )

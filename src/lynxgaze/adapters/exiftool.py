"""ExifTool adapter: metadata embedded in an image file (offline).

Runs the pinned ExifTool (``tools/perl.lock``) on the image:
``exiftool -json -G1 -a -n -- <file>``. ExifTool reads the file and nothing
else; the installed wrapper also loads ``LynxNoNet`` first, which makes Perl's
``socket`` and ``connect`` fail, so no network connection can be opened.
Files over ``max_file_mb`` and files that are not a supported image are
refused before ExifTool runs.

Only an allowlist of tags is kept: what the file is, the camera and software
that made it, its dates, the authorship and rights statements, its own
description, and editing history. File-system tags (they would reveal server
paths) are never kept. Location (GPS) and device identifiers (serial numbers,
owner names) can locate or track a person, so by default only their presence is
recorded; ``include_gps`` and ``include_serial_numbers`` keep the values. The
raw ExifTool output is not stored, only this reduced copy.

Metadata is easy to edit or strip: it is evidence about a file, not proof of
where, when or by whom a picture was taken.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any, ClassVar

from lynxgaze.adapters.base import RunContext, SubprocessAdapter, redact_command
from lynxgaze.adapters.infra import relation
from lynxgaze.classify import detect_image
from lynxgaze.domain import (
    AdapterResult,
    EntityType,
    Finding,
    FindingKind,
    Polarity,
    RelationshipType,
    RunStatus,
    Seed,
    SeedType,
)
from lynxgaze.engine.normalize import canonical_url, image_key

METADATA_CONFIDENCE = 0.9
MAX_VALUE_CHARS = 1000
MAX_LIST_ITEMS = 50
MAX_URLS = 20

#: Tags kept, whatever their group (EXIF, XMP, IPTC, PNG, ...).
KEPT_TAGS = frozenset(
    {
        # what the file is
        "FileType", "MIMEType", "ImageWidth", "ImageHeight", "ImageSize", "Megapixels",
        "Orientation",
        # how it was made
        "Make", "Model", "LensMake", "LensModel", "Software", "CreatorTool",
        "ProcessingSoftware",
        # when, by the device's or editor's clock
        "DateTimeOriginal", "CreateDate", "ModifyDate", "MetadataDate", "OffsetTime",
        "OffsetTimeOriginal", "SubSecDateTimeOriginal", "DateCreated", "DigitalCreationDate",
        # who claims it, and on what terms
        "Artist", "Creator", "Author", "By-line", "Credit", "Copyright", "CopyrightNotice",
        "Rights", "Source", "WebStatement", "UsageTerms", "Marked",
        # what its maker says it shows
        "ImageDescription", "Description", "Caption-Abstract", "Title", "ObjectName",
        "Headline", "Comment", "UserComment", "Keywords", "Subject",
        # editing history
        "DocumentID", "OriginalDocumentID", "InstanceID", "HistoryAction",
        "HistorySoftwareAgent", "HistoryWhen", "HistoryChanged",
    }
)  # fmt: skip
#: Tags that identify a device or its owner.
DEVICE_TAGS = frozenset(
    {
        "SerialNumber", "BodySerialNumber", "CameraSerialNumber", "InternalSerialNumber",
        "LensSerialNumber", "OwnerName", "CameraOwnerName", "HostComputer", "ImageUniqueID",
    }
)  # fmt: skip


def _tag(key: str) -> str:
    return key.split(":", 1)[-1]


def _clip(value: Any) -> Any:
    if isinstance(value, str):
        return value[:MAX_VALUE_CHARS]
    if isinstance(value, list):
        return [_clip(v) for v in value[:MAX_LIST_ITEMS]]
    return value


def reduce_metadata(
    doc: dict[str, Any], *, include_gps: bool, include_serial_numbers: bool
) -> tuple[dict[str, Any], dict[str, Any]]:
    """(kept tags, facts about the rest). Keys stay ``Group:Tag``."""
    kept: dict[str, Any] = {}
    gps = device = 0
    for key, value in doc.items():
        group, _, tag = key.partition(":")
        if group in ("System", "ExifTool") or key == "SourceFile":
            continue  # file-system details and ExifTool's own status
        if tag.startswith("GPS"):
            gps += 1
            if include_gps:
                kept[key] = _clip(value)
        elif tag in DEVICE_TAGS:
            device += 1
            if include_serial_numbers:
                kept[key] = _clip(value)
        elif tag in KEPT_TAGS:
            kept[key] = _clip(value)
    withheld = []
    if gps and not include_gps:
        withheld.append("gps")
    if device and not include_serial_numbers:
        withheld.append("device_identifiers")
    facts = {
        "gps_present": gps > 0,
        "device_identifiers_present": device > 0,
        "withheld": withheld,
        "warnings": [str(doc[k])[:300] for k in ("ExifTool:Warning",) if k in doc],
    }
    return dict(sorted(kept.items())), facts


def metadata_urls(kept: dict[str, Any]) -> list[str]:
    urls: list[str] = []
    for value in kept.values():
        for item in value if isinstance(value, list) else [value]:
            if isinstance(item, str) and item.startswith(("http://", "https://")):
                url = canonical_url(item.strip())
                if url not in urls:
                    urls.append(url)
    return urls[:MAX_URLS]


class ExifToolAdapter(SubprocessAdapter):
    name: ClassVar[str] = "exiftool"
    description: ClassVar[str] = (
        "Camera, software, dates and authorship embedded in an image (ExifTool, offline)"
    )
    seed_types = frozenset({SeedType.IMAGE})
    methodology: ClassVar[str] = "file-metadata"
    pinned_version: ClassVar[str | None] = "13.65"
    binary_name: ClassVar[str] = "exiftool"
    version_args: ClassVar[tuple[str, ...]] = ("-ver",)

    @staticmethod
    def parse_version(output: str) -> str | None:
        text = output.strip().splitlines()
        return text[0].strip() if text and text[0].strip().replace(".", "").isdigit() else None

    def _check_file(self, path: Path) -> tuple[str | None, str]:
        """(reason to refuse, or None; the image's entity key)."""
        limit_mb = float(self.options.get("max_file_mb", 50))
        try:
            size = path.stat().st_size
        except OSError:
            return "the image file is no longer available", ""
        if size > limit_mb * 1024 * 1024:
            return f"image larger than {limit_mb:g} MB", ""
        if detect_image(path) is None:
            return "not a supported image (jpeg, png, gif, tiff, webp)", ""
        return None, image_key(path)

    async def run(self, seed: Seed, ctx: RunContext) -> AdapterResult:
        binary = self.binary()
        if binary is None:
            return self.failed(None, "'exiftool' not installed", ctx, RunStatus.SKIPPED)
        path = Path(seed.value)
        problem, key = await asyncio.to_thread(self._check_file, path)
        if problem:
            return self.failed(None, problem, ctx)

        argv = [binary, "-json", "-G1", "-a", "-n", "--", str(path)]
        proc = await ctx.sandbox.run(argv, workdir=ctx.workdir, timeout=ctx.timeout)
        try:
            docs = json.loads(proc.stdout.decode("utf-8", errors="replace") or "[]")
            doc = docs[0] if isinstance(docs, list) and docs and isinstance(docs[0], dict) else None
        except ValueError:
            doc = None
        if doc is None:
            return self.failed(
                proc, f"ExifTool gave no readable output: {proc.stderr_tail(300)}", ctx
            )
        if "ExifTool:Error" in doc:
            return self.failed(proc, f"ExifTool: {str(doc['ExifTool:Error'])[:300]}", ctx)

        kept, facts = reduce_metadata(
            doc,
            include_gps=bool(self.options.get("include_gps", False)),
            include_serial_numbers=bool(self.options.get("include_serial_numbers", False)),
        )
        artifact = ctx.store(
            json.dumps({"metadata": kept, **facts}, indent=2, sort_keys=True).encode(),
            "exiftool.json",
            "application/json",
        )
        urls = metadata_urls(kept)
        finding = Finding(
            adapter=self.name,
            kind=FindingKind.IMAGE_METADATA,
            polarity=Polarity.POSITIVE,
            entity_type=EntityType.IMAGE,
            entity_key=key,
            entity_display=path.name,
            confidence=METADATA_CONFIDENCE,
            attributes={
                "metadata": kept,
                **facts,
                "relations": [relation(RelationshipType.HAS_URL, EntityType.URL, u) for u in urls],
            },
            artifact_sha256=artifact.sha256,
            artifact_locator="json:metadata",
        )
        status = RunStatus.OK if proc.exit_code == 0 else RunStatus.PARTIAL
        return AdapterResult(
            status=status,
            findings=[finding],
            artifacts=list(ctx.stored),
            command=redact_command([*argv[:-1], "<image>"]),
            exit_code=proc.exit_code,
            stats={
                "tags_kept": len(kept),
                "tags_total": len(doc),
                "gps_withheld": int("gps" in facts["withheld"]),
                "device_ids_withheld": int("device_identifiers" in facts["withheld"]),
            },
        )

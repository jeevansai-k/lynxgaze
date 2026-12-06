"""ExifTool adapter: allowlisted image metadata, withheld location and device ids (M7)."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest
from sqlalchemy import select

from lynxgaze.adapters.base import RunContext
from lynxgaze.adapters.exiftool import ExifToolAdapter, reduce_metadata
from lynxgaze.classify import normalize
from lynxgaze.config import AdapterSettings, SandboxSettings, Settings
from lynxgaze.context import AppContext
from lynxgaze.domain import EntityType, FindingKind, LegalBasis, RunStatus, SeedType
from lynxgaze.engine.normalize import image_key
from lynxgaze.engine.orchestrator import Orchestrator, ScanRequest
from lynxgaze.guardrails import consent
from lynxgaze.sandbox import Sandbox
from lynxgaze.storage.artifacts import ArtifactStore
from lynxgaze.storage.models import Entity, RelationshipRow

from ..fakes import EXIFTOOL_JSON, TAGGED_JPEG, fake_exiftool

ROOT = Path(__file__).resolve().parents[2]
RECORDED = json.loads(EXIFTOOL_JSON.read_text())[0]


def test_only_allowlisted_tags_are_kept() -> None:
    kept, facts = reduce_metadata(RECORDED, include_gps=False, include_serial_numbers=False)
    assert kept["IFD0:Make"] == "Canon" and kept["IFD0:Model"] == "Canon EOS R6"
    assert kept["IFD0:Software"] == "Adobe Photoshop 25.0"
    assert kept["ExifIFD:DateTimeOriginal"] == "2026:03:14 09:26:53"
    assert kept["XMP-xmpRights:WebStatement"] == "https://news.example.com/licence"
    assert not any(k.startswith(("System:", "ExifTool:")) for k in kept)  # no server paths
    assert not any("GPS" in k or "Serial" in k or "Owner" in k for k in kept)
    assert facts["gps_present"] and facts["device_identifiers_present"]
    assert facts["withheld"] == ["gps", "device_identifiers"]
    opted_in, facts = reduce_metadata(RECORDED, include_gps=True, include_serial_numbers=True)
    assert opted_in["Composite:GPSLatitude"] == 51.5007
    assert opted_in["ExifIFD:SerialNumber"] == "012345678901"
    assert facts["withheld"] == []


def _ctx(tmp_path: Path, sandbox: Sandbox) -> RunContext:
    return RunContext(
        sandbox=sandbox,
        artifacts=ArtifactStore(tmp_path / "artifacts"),
        workdir=tmp_path / "work",
        timeout=30,
    )


@pytest.fixture
def sandbox(tools_bin: Path) -> Sandbox:
    return Sandbox(SandboxSettings(tools_bin_dirs=[str(tools_bin)]))


def _image(tmp_path: Path) -> Path:
    target = tmp_path / "upload.jpg"
    shutil.copy(TAGGED_JPEG, target)
    return target


async def test_adapter_stores_only_the_reduced_metadata(
    tmp_path: Path, tools_bin: Path, sandbox: Sandbox
) -> None:
    fake_exiftool(tools_bin)
    (tmp_path / "work").mkdir()
    image = _image(tmp_path)
    adapter = ExifToolAdapter(AdapterSettings(), sandbox)
    assert (await adapter.health()).tool_version == "13.65"
    ctx = _ctx(tmp_path, sandbox)
    result = await adapter.run(normalize(str(image), SeedType.IMAGE), ctx)
    assert result.status is RunStatus.OK, result.error
    (finding,) = result.findings
    assert finding.kind is FindingKind.IMAGE_METADATA
    assert finding.entity_type is EntityType.IMAGE
    assert finding.entity_key == image_key(image) and finding.entity_key.startswith("sha256:")
    assert finding.attributes["metadata"]["IFD0:Artist"] == "Jane Example"
    assert finding.attributes["relations"] == [
        {
            "type": "has_url",
            "entity_type": "url",
            "key": "https://news.example.com/licence",
            "display": "https://news.example.com/licence",
        }
    ]
    stored = b"".join(ctx.artifacts.get(a.sha256) for a in ctx.stored)
    for leaked in (b"51.5007", b"012345678901", b"0000c1", b"/data/uploads", b"OwnerName"):
        assert leaked not in stored
    assert result.command[-1] == "<image>"  # the local path is not stored either


async def test_large_and_non_image_files_are_refused_before_exiftool_runs(
    tmp_path: Path, tools_bin: Path, sandbox: Sandbox
) -> None:
    fake_exiftool(tools_bin)
    (tmp_path / "work").mkdir()
    image = _image(tmp_path)
    small = ExifToolAdapter(AdapterSettings(options={"max_file_mb": 0.001}), sandbox)
    too_big = await small.run(normalize(str(image), SeedType.IMAGE), _ctx(tmp_path, sandbox))
    assert too_big.status is RunStatus.FAILED and "larger than" in (too_big.error or "")
    seed = normalize(str(image), SeedType.IMAGE)
    image.write_bytes(b"MZ not an image")  # replaced after classification
    not_image = await ExifToolAdapter(AdapterSettings(), sandbox).run(seed, _ctx(tmp_path, sandbox))
    assert not_image.status is RunStatus.FAILED and "not a supported image" in (
        not_image.error or ""
    )
    calls = (
        (tools_bin / "exiftool-calls.log").read_text()
        if (tools_bin / "exiftool-calls.log").exists()
        else ""
    )
    assert "-json" not in calls


@pytest.mark.parametrize("mode", ["error", "garbage"])
async def test_exiftool_errors_fail_the_run(
    tmp_path: Path, tools_bin: Path, sandbox: Sandbox, mode: str
) -> None:
    fake_exiftool(tools_bin, mode)
    (tmp_path / "work").mkdir()
    result = await ExifToolAdapter(AdapterSettings(), sandbox).run(
        normalize(str(_image(tmp_path)), SeedType.IMAGE), _ctx(tmp_path, sandbox)
    )
    assert result.status is RunStatus.FAILED and result.findings == []


async def test_image_scan_keys_the_image_by_content(
    offline_settings: Settings, tools_bin: Path, tmp_path: Path
) -> None:
    fake_exiftool(tools_bin)
    offline_settings.adapters["exiftool"].binary = str(tools_bin / "exiftool")
    ctx = AppContext.create(offline_settings)
    try:
        consent.accept(ctx.db, ctx.operator)
        image = _image(tmp_path)
        outcome = await Orchestrator(ctx).scan(
            ScanRequest(
                normalize(str(image), SeedType.IMAGE),
                "provenance check of a published photo",
                LegalBasis.RESEARCH_JOURNALISM,
            )
        )
        tools = {t.adapter: t.status for t in outcome.tools}
        assert tools == {"exiftool": RunStatus.OK}  # TinEye is off by default
        with ctx.db.session() as s:
            entities = {(e.type, e.key, e.display) for e in s.scalars(select(Entity))}
            rels = set(s.scalars(select(RelationshipRow.type)))
        assert ("image", image_key(image), "upload.jpg") in entities
        assert not any(str(tmp_path) in key for _t, key, _d in entities)
        assert "has_url" in rels
    finally:
        ctx.close()


def test_lynxnonet_blocks_sockets() -> None:
    perl = shutil.which("perl")
    if perl is None:
        pytest.skip("perl not installed")
    code = (
        "use IO::Socket::INET; my $s = IO::Socket::INET->new(PeerAddr => '127.0.0.1:9', "
        "Timeout => 2); print defined $s ? 'CONNECTED' : 'refused';"
    )
    blocked = subprocess.run(
        [perl, f"-I{ROOT / 'tools' / 'perl'}", "-MLynxNoNet", "-e", code],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert "LynxNoNet: network access is disabled" in blocked.stdout + blocked.stderr
    assert "CONNECTED" not in blocked.stdout


def test_real_exiftool_when_installed(tmp_path: Path) -> None:
    """Runs the installed wrapper (scripts/install-tools.sh) on the fixture image."""
    wrapper = next((p for p in (Path("/opt/lynx-tools/bin/exiftool"),) if p.is_file()), None) or (
        Path(found) if (found := shutil.which("exiftool")) else None
    )
    if wrapper is None:
        pytest.skip("ExifTool is not installed")
    out = subprocess.run(
        [str(wrapper), "-json", "-G1", "-a", "-n", "--", str(TAGGED_JPEG)],
        capture_output=True,
        text=True,
        timeout=60,
        check=True,
    )
    doc = json.loads(out.stdout)[0]
    kept, facts = reduce_metadata(doc, include_gps=False, include_serial_numbers=False)
    assert kept["IFD0:Model"] == "Canon EOS R6" and facts["gps_present"]

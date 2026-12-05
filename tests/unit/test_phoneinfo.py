from __future__ import annotations

from lynxgaze.adapters.phoneinfo import describe
from lynxgaze.classify import normalize
from lynxgaze.context import AppContext
from lynxgaze.domain import AssessmentStatus, LegalBasis, ScanStatus, SeedType
from lynxgaze.engine.orchestrator import Orchestrator, ScanRequest
from lynxgaze.guardrails import consent
from lynxgaze.reports.model import build_report
from lynxgaze.storage import repo


def test_describe_uses_only_the_numbering_plan() -> None:
    info = describe("+919876543210")
    assert info["region_code"] == "IN"
    assert info["number_type"] == "mobile"
    assert info["valid"] is True
    assert info["time_zones"] == ["Asia/Calcutta"]
    invalid = describe("+15555550100")
    assert invalid["valid"] is False and invalid["region_code"] is None


async def test_phone_scan_end_to_end(app_ctx: AppContext) -> None:
    consent.accept(app_ctx.db, app_ctx.operator)
    orch = Orchestrator(app_ctx)
    outcome = await orch.scan(
        ScanRequest(
            normalize("+44 20 7946 0000", SeedType.PHONE), "phone metadata test", LegalBasis.OTHER
        )
    )
    assert outcome.status is ScanStatus.COMPLETED
    assert [t.adapter for t in outcome.tools] == ["phoneinfo"]
    with app_ctx.db.session() as s:
        scan = repo.get_scan(s, outcome.scan_id)
        assert scan is not None
        report = build_report(s, scan)
    (entity,) = [e for e in report.entities if e.status]
    assert entity.type == "phone" and entity.key == "+442079460000"
    assert entity.status == AssessmentStatus.UNVERIFIED.value  # one source, even if offline
    (finding,) = report.findings
    assert finding.attributes["region"] == "London"

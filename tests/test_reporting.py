import csv
import datetime as dt
import io
import json

import pytest
from sqlalchemy import text

from app import inspection as ins
from app import reporting as rp
from app import services as svc
from app.domain import audit
from app.models import AuditRecord, IncidentTransition, Report
from tests.agent_helpers import add_ev, scenario
from tests.conftest import TS
from tests.report_helpers import rich


def sections(r):
    return {s["title"]: s for s in r.content["sections"]}


def all_text(r):
    return json.dumps(r.content).lower()


def test_all_six_types_from_recorded_data(session, world):
    inc, ids = rich(session, world)
    an = world["analyst"]
    reps = {t: rp.generate_report(session, an, inc.id, t) for t in rp.TYPES}
    for t, r in reps.items():
        m = r.content["meta"]
        assert r.status == "draft" and r.version == 1 and r.synthetic is True and m["incident_id"] == str(inc.id)
        assert m["generated_by"] == str(an.id) and m["generated_at"] and m["version"] == 1 and m["report_type"] == t
        assert all(i["basis"] in rp.BASES for s in r.content["sections"] for i in s["items"]), t
        assert r.source_refs["evidence"] and len(r.source_refs["findings"]) == 2
    ex, te, fo, pir, mg, rg = (reps[t] for t in rp.TYPES)
    assert any("user:jdoe" in i["text"] for i in sections(ex)["Systems affected"]["items"])
    assert any("SIMULATED" in i["text"] for i in sections(ex)["Containment status"]["items"])
    assert sections(ex)["Data exposure assessment"]["data"]["status"] == "suspected"
    assert any("Handoff awaiting acknowledgement" in i["text"] for i in sections(ex)["Decisions required"]["items"])
    assert any("203.0.113.66" in i["text"] for i in sections(te)["Indicators of compromise"]["items"])
    assert any("T1078" in i["text"] for i in sections(te)["Attack techniques (evidence-supported only)"]["items"])
    assert any("initial_access" in i["text"] for i in sections(te)["Attack chain (latest analysis)"]["items"])
    inv = sections(fo)["Evidence inventory and provenance"]["items"]
    assert len(inv) == len(fo.source_refs["evidence"]) and all("integrity VERIFIED" in i["text"] and "SYNTHETIC" in i["text"] for i in inv)
    assert any("dns-resolver" in i["text"] for i in sections(fo)["Limitations"]["items"])
    assert any("worked well" in s["title"].lower() and s["items"][0]["basis"] == "fact" for s in pir.content["sections"] if s["title"] == "What worked well")
    assert any("stolen session token" in i["text"] for i in sections(pir)["Why it happened"]["items"])
    verif = " ".join(i["text"] for i in sections(mg)["Verification status"]["items"])
    assert "VERIFIED" in verif and "NOT VERIFIED" in verif
    assert sections(mg)["Accepted risks"]["items"][0]["text"].startswith("Risk accepted until")
    assert any("OVERDUE" in i["text"] for i in sections(mg)["Escalations and overdue work"]["items"])
    assert sections(rg)["Platform determination status"]["data"] == {"determination": "not_made_by_platform", "notification_sent": False,
                                                                       "review_required_by": "legal, privacy and compliance personnel"}


def test_empty_incident_lists_gaps_instead_of_inventing(session, world):
    inc = svc.create_incident(session, world["analyst"], "Bare synthetic incident", "identity", synthetic=True)
    for t in rp.TYPES:
        r = rp.generate_report(session, world["analyst"], inc.id, t)
        assert r.missing_information or t == "management_action"
        assert not any(i["basis"] in ("fact", "corroborated") and "jdoe" in i["text"] for s in r.content["sections"] for i in s["items"])
    ex = rp.generate_report(session, world["analyst"], inc.id, "executive")
    assert "business impact is not recorded in the platform" in ex.missing_information
    assert [i["basis"] for i in sections(ex)["Systems affected"]["items"]] == ["unknown"]
    assert "data exposure determination not recorded" in ex.missing_information
    fo = rp.generate_report(session, world["analyst"], inc.id, "forensic")
    assert "0 of 0 evidence records" in sections(fo)["Integrity summary"]["items"][0]["text"]
    pir = rp.generate_report(session, world["analyst"], inc.id, "pir")
    assert "no root cause analysis exists" in pir.missing_information and "no recorded assessment of detection" in pir.missing_information


def test_exposure_is_never_overstated(session, world):
    cmd, an = world["incident_commander"], world["analyst"]
    wording = {}
    for status in (None, "suspected", "confirmed", "unsubstantiated"):
        inc, ids = scenario(session, world)
        if status:
            i = ins.create_inspection(session, cmd, inc.id, "data_protection", an.id, ["data_access_exfiltration"])
            ins.set_data_exposure(session, cmd, i.id, status, [ids["aws"]])
        ex = rp.generate_report(session, an, inc.id, "executive")
        rg = rp.generate_report(session, an, inc.id, "regulatory_impact")
        wording[status] = (sections(ex)["Data exposure assessment"]["items"][0], rg)
    none_item, none_rg = wording[None]
    assert none_item["text"] == "No data exposure determination has been recorded." and none_item["basis"] == "unknown"
    assert "confirmed per" not in all_text(none_rg) and "no data exposure is established" in all_text(none_rg)
    assert "SUSPECTED, not confirmed" in wording["suspected"][0]["text"] and wording["suspected"][0]["basis"] == "hypothesis"
    assert "CONFIRMED per data-protection inspection" in wording["confirmed"][0]["text"] and wording["confirmed"][0]["refs"]
    assert "not a guarantee of absence" in wording["unsubstantiated"][0]["text"]
    assert "potential reporting obligations may apply" in all_text(wording["confirmed"][1])
    assert "potential reporting obligations may apply" in all_text(wording["suspected"][1])
    assert "potential reporting obligations may apply" not in all_text(wording["unsubstantiated"][1])


def test_forensic_report_detects_tampered_evidence(session, world):
    inc, ids = scenario(session, world)
    session.execute(text("UPDATE evidence SET raw_canonical='{\"k\":\"evil\"}' WHERE id=:i"), {"i": ids["okta"].hex})
    session.commit()
    fo = rp.generate_report(session, world["analyst"], inc.id, "forensic")
    integ = sections(fo)["Integrity summary"]
    assert integ["data"]["mismatched_evidence_ids"] == [str(ids["okta"])] and integ["items"][0]["basis"] == "contradictory"
    assert sum("integrity MISMATCH" in i["text"] for i in sections(fo)["Evidence inventory and provenance"]["items"]) == 1


def test_workflow_versions_and_immutability(session, world):
    inc, _ = scenario(session, world)
    an, cmd, adm = world["analyst"], world["incident_commander"], world["security_admin"]
    r = rp.generate_report(session, an, inc.id, "technical")
    rp.add_note(session, an, r.id, "Findings", "analyst assumption about scope", "assumption")
    again = rp.generate_report(session, cmd, inc.id, "technical")  # draft is refreshed in place, notes preserved
    assert again.id == r.id and again.version == 1 and len(again.content["notes"]) == 1
    with pytest.raises(svc.Forbidden):
        rp.review_report(session, an, r.id)
    with pytest.raises(svc.Forbidden):
        rp.review_report(session, world["agent"], r.id)
    with pytest.raises(svc.Conflict):
        rp.approve_report(session, adm, r.id)
    rp.review_report(session, cmd, r.id)
    with pytest.raises(svc.Conflict):
        rp.add_note(session, an, r.id, "x", "late edit", "assumption")
    with pytest.raises(svc.Forbidden):
        rp.approve_report(session, world["agent"], r.id)
    approved = rp.approve_report(session, adm, r.id)
    snapshot = json.dumps(approved.content, sort_keys=True)
    v2 = rp.generate_report(session, an, inc.id, "technical")
    assert v2.version == 2 and v2.status == "draft" and v2.supersedes_id == r.id and v2.id != r.id
    assert json.dumps(session.get(Report, r.id).content, sort_keys=True) == snapshot and session.get(Report, r.id).status == "approved"
    assert [x.version for x in rp.list_reports(session, an, inc.id)] == [1, 2]
    assert session.query(AuditRecord).filter(AuditRecord.action.in_(["report.generated", "report.regenerated", "report.reviewed", "report.approved"])).count() == 5
    assert audit.verify_chain(session, world["org"].id)["ok"]


def test_regulatory_reports_need_compliance_approval(session, world):
    inc, _ = scenario(session, world)
    an, cmd, adm, co = world["analyst"], world["incident_commander"], world["security_admin"], world["compliance_legal"]
    r = rp.generate_report(session, an, inc.id, "regulatory_impact")
    rp.review_report(session, co, r.id)  # compliance may review
    with pytest.raises(svc.Forbidden):
        rp.approve_report(session, adm, r.id)
    with pytest.raises(svc.Forbidden):
        rp.approve_report(session, cmd, r.id)
    assert rp.approve_report(session, co, r.id).approved_by == co.id
    t = rp.generate_report(session, an, inc.id, "technical")
    rp.review_report(session, cmd, t.id)
    with pytest.raises(svc.Forbidden):
        rp.approve_report(session, co, t.id)  # compliance cannot approve non-regulatory reports
    authored = rp.generate_report(session, cmd, inc.id, "executive")
    with pytest.raises(svc.Forbidden):
        rp.review_report(session, cmd, authored.id)  # author cannot review
    rp.review_report(session, an, authored.id)
    with pytest.raises(svc.Forbidden):
        rp.approve_report(session, cmd, authored.id)  # author cannot approve


def test_notes_require_basis_and_evidence(session, world):
    inc, ids = scenario(session, world)
    an = world["analyst"]
    r = rp.generate_report(session, an, inc.id, "technical")
    for args in (("S", "t", "certain"), ("S", "  ", "assumption"), ("S", "claim", "fact")):
        with pytest.raises(svc.Invalid):
            rp.add_note(session, an, r.id, *args)
    with pytest.raises(svc.Invalid):
        rp.add_note(session, an, r.id, "S", "claim", "fact", [__import__("uuid").uuid4()])
    rp.add_note(session, an, r.id, "S", "token reuse observed", "fact", [ids["okta"]])
    rp.add_note(session, an, r.id, "S", "likely contractor laptop", "assumption")
    md = rp.export_markdown(session, an, r.id)
    assert "[assumption] (S) likely contractor laptop" in md and "[fact] (S) token reuse observed" in md


def test_exports_markdown_json_csv_pdf(session, world):
    inc, ids = rich(session, world)
    an, cmd, adm = world["analyst"], world["incident_commander"], world["security_admin"]
    r = rp.generate_report(session, an, inc.id, "executive")
    md = rp.export_markdown(session, an, r.id)
    for needle in (str(inc.id), "Report version:** 1", "DRAFT (NOT APPROVED)", "Generated:**", str(an.id), "## Missing information",
                   "## Revision trail", "[fact]", "SYNTHETIC / SIMULATED", "business impact is not recorded"):
        assert needle in md, needle
    rp.review_report(session, cmd, r.id)
    rp.approve_report(session, adm, r.id)
    assert "APPROVED" in rp.export_markdown(session, an, r.id) and "(NOT APPROVED)" not in rp.export_markdown(session, an, r.id)
    j = rp.export_json(session, an, r.id)
    assert j["status"] == "approved" and j["incident_id"] == str(inc.id) and j["revision_trail"][0]["approved_by"] == str(adm.id)
    assert j["content"] == r.content and j["missing_information"] == r.missing_information and j["source_refs"]["evidence"]
    pdf = rp.export_pdf(session, an, r.id)
    from pypdf import PdfReader
    text_out = " ".join(p.extract_text() for p in PdfReader(io.BytesIO(pdf)).pages)
    assert pdf.startswith(b"%PDF") and str(inc.id)[:8] in text_out and "APPROVED" in text_out and "Missing information" in text_out
    rows = list(csv.DictReader(io.StringIO(rp.action_register_csv(session, an, inc.id))))
    assert len(rows) == 3 and set(rp.REGISTER_COLUMNS) == set(rows[0])
    assert {r_["status"] for r_ in rows} == {"verified", "risk_accepted", "assigned"} and any(r_["owner_id"] and r_["due_at"] for r_ in rows)
    with pytest.raises(svc.NotFound):
        rp.action_register_csv(session, world["other_admin"], inc.id)


def test_response_metrics_come_from_recorded_timestamps(session, world):
    inc, _ = scenario(session, world)
    org, cmd = world["org"].id, world["incident_commander"]
    for to, at in (("declared", TS + dt.timedelta(hours=1)), ("containing", TS + dt.timedelta(hours=3)), ("closed", TS + dt.timedelta(hours=4))):
        session.add(IncidentTransition(org_id=org, incident_id=inc.id, from_stage="x", to_stage=to, actor_id=cmd.id, at=at))
    session.commit()
    pir = rp.generate_report(session, world["analyst"], inc.id, "pir")
    m = sections(pir)["Where delays occurred (computed from recorded timestamps)"]["data"]
    assert m["detection_to_declaration_s"] == 3600 and m["declaration_to_containment_s"] == 7200
    assert m["containment_to_closure_s"] == 3600 and m["synthetic"] is True and m["approval_latency_avg_s"] is None


def test_no_send_capability_and_permissions(session, world):
    assert not [n for n in dir(rp) if callable(getattr(rp, n)) and ("send" in n.lower() or "notify" in n.lower())]
    inc, _ = scenario(session, world)
    with pytest.raises(svc.Forbidden):
        rp.generate_report(session, world["viewer"], inc.id, "executive")
    with pytest.raises(svc.Invalid):
        rp.generate_report(session, world["analyst"], inc.id, "press_release")
    r = rp.generate_report(session, world["agent"], inc.id, "executive")  # agents may draft
    assert r.author_role == "agent"
    assert rp.get_report(session, world["viewer"], r.id).id == r.id  # viewers may read
    o = world["other_admin"]
    for call in (lambda: rp.get_report(session, o, r.id), lambda: rp.generate_report(session, o, inc.id, "executive"),
                 lambda: rp.list_reports(session, o, inc.id)):
        with pytest.raises(svc.NotFound):
            call()

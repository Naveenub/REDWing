import csv
import io

import datetime as dt

from tests.conftest import TS
from tests.report_helpers import rich
from tests.test_api import H

SOON = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=60)).isoformat()


def test_api_report_lifecycle_exports_and_analytics(client, world, session):
    an, cmd, adm, co, vw = world["analyst"], world["incident_commander"], world["security_admin"], world["compliance_legal"], world["viewer"]
    inc, ids = rich(session, world)
    iid = str(inc.id)
    assert client.post(f"/incidents/{iid}/reports", headers=H(vw), json={"type": "executive"}).status_code == 403
    assert client.post(f"/incidents/{iid}/reports", headers=H(an), json={"type": "press_release"}).status_code == 422
    r = client.post(f"/incidents/{iid}/reports", headers=H(an), json={"type": "executive"})
    assert r.status_code == 201 and r.json()["status"] == "draft" and r.json()["synthetic"] is True
    rid = r.json()["id"]
    assert client.get(f"/reports/{rid}", headers=H(vw)).status_code == 200
    assert client.post(f"/reports/{rid}/notes", headers=H(an), json={"section": "S", "text": "assumed contractor device", "basis": "assumption"}).status_code == 200
    assert client.post(f"/reports/{rid}/notes", headers=H(an), json={"section": "S", "text": "claim", "basis": "fact"}).status_code == 422
    assert client.post(f"/reports/{rid}/review", headers=H(an), json={}).status_code == 403
    assert client.post(f"/reports/{rid}/review", headers=H(cmd)).json()["status"] == "reviewed"
    assert client.post(f"/reports/{rid}/approve", headers=H(co)).status_code == 403
    assert client.post(f"/reports/{rid}/approve", headers=H(adm)).json()["status"] == "approved"
    md = client.get(f"/reports/{rid}/export?format=md", headers=H(an))
    assert md.status_code == 200 and md.headers["content-type"].startswith("text/markdown") and "APPROVED" in md.text and iid in md.text
    assert "[assumption] (S) assumed contractor device" in md.text
    js = client.get(f"/reports/{rid}/export?format=json", headers=H(an)).json()
    assert js["status"] == "approved" and js["revision_trail"][0]["version"] == 1
    pdf = client.get(f"/reports/{rid}/export?format=pdf", headers=H(an))
    assert pdf.headers["content-type"] == "application/pdf" and pdf.content.startswith(b"%PDF")
    assert client.get(f"/reports/{rid}/export?format=docx", headers=H(an)).status_code == 422
    reg = client.post(f"/incidents/{iid}/reports", headers=H(an), json={"type": "regulatory_impact"}).json()["id"]
    client.post(f"/reports/{reg}/review", headers=H(cmd))
    assert client.post(f"/reports/{reg}/approve", headers=H(adm)).status_code == 403
    assert client.post(f"/reports/{reg}/approve", headers=H(co)).json()["approved_by"] == str(co.id)
    listed = client.get(f"/incidents/{iid}/reports", headers=H(an)).json()
    assert {x["type"] for x in listed} == {"executive", "regulatory_impact"} and all("content" not in x for x in listed)
    rows = list(csv.DictReader(io.StringIO(client.get(f"/remediation/register.csv?incident_id={iid}", headers=H(an)).text)))
    assert len(rows) == 3

    ls = client.post(f"/incidents/{iid}/lessons", headers=H(an), json={"aspect": "tooling", "verdict": "needs_improvement", "observation": "no DNS logs"})
    assert ls.status_code == 201
    sug = client.get(f"/incidents/{iid}/improvements/suggestions", headers=H(an)).json()
    assert sug and all(s["source_refs"] for s in sug)
    pick = sug[0]
    made = client.post(f"/incidents/{iid}/improvements", headers=H(cmd), json={
        "type": pick["type"], "title": pick["title"], "description": pick["description"], "owner_id": str(an.id), "priority": 3,
        "target_date": SOON, "theme": pick["theme"], "source_refs": pick["source_refs"], "lesson_id": ls.json()["id"]})
    assert made.status_code == 201, made.text
    assert client.post(f"/incidents/{iid}/improvements", headers=H(an), json={**pick, "owner_id": str(an.id), "priority": 3, "target_date": SOON}).status_code == 403
    assert client.post(f"/improvements/{made.json()['id']}/status", headers=H(an), json={"status": "in_progress"}).json()["status"] == "in_progress"
    assert client.get("/improvements/recurring", headers=H(an)).json() == []
    a = client.get("/analytics/post-incident", headers=H(an)).json()
    assert a["incidents"]["total"] == 1 and a["data_classification"]["synthetic_only"] is True and a["improvements"]["total"] == 2
    assert client.get("/analytics/post-incident", headers=H(vw)).status_code == 403
    other = H(world["other_admin"])
    assert client.get(f"/reports/{rid}", headers=other).status_code == 404
    assert client.get(f"/incidents/{iid}/reports", headers=other).status_code == 404
    assert client.get("/audit/verify", headers=H(cmd)).json()["ok"] is True

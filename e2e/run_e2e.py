"""End-to-end run: real API (fresh SQLite + migrations + seed) + built Next.js app + headless Chromium.
Usage: python e2e/run_e2e.py   (frontend must be built: cd frontend && npm ci && npm run build)
Env: FRONTEND_DIR (default ../frontend), SHOTS (screenshot dir, optional)"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

ROOT = Path(__file__).resolve().parents[1]
FRONT = Path(os.environ.get("FRONTEND_DIR", ROOT / "frontend")).resolve()
SHOTS = Path(os.environ["SHOTS"]) if os.environ.get("SHOTS") else None
API, WEB = "http://127.0.0.1:8000", "http://127.0.0.1:3100"
procs: list[subprocess.Popen] = []
FAILED: list[str] = []  # API responses >= 400 seen by the browser; printed when a run fails


def wait(url: str, secs: int = 60):
    end = time.time() + secs
    while time.time() < end:
        try:
            urllib.request.urlopen(url, timeout=2)
            return
        except Exception:
            time.sleep(0.5)
    raise RuntimeError(f"{url} did not come up")


def api_get(path: str, uid: str):
    req = urllib.request.Request(API + path, headers={"X-User-Id": uid})
    return json.load(urllib.request.urlopen(req))


def start_servers(tmp: Path) -> dict:
    env = {**os.environ, "IC_DATABASE_URL": f"sqlite+pysqlite:///{tmp}/e2e.db", "PYTHONPATH": str(ROOT)}
    subprocess.check_call([sys.executable, "-m", "alembic", "upgrade", "head"], cwd=ROOT, env=env, stderr=subprocess.DEVNULL)
    subprocess.check_call([sys.executable, str(ROOT / "e2e" / "seed_demo.py"), str(tmp / "ids.json")], cwd=ROOT, env=env)
    procs.append(subprocess.Popen([sys.executable, "-m", "uvicorn", "app.api.main:app", "--port", "8000"], cwd=ROOT, env=env,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
    wait(API + "/healthz")
    standalone = FRONT / ".next" / "standalone"
    for src, dst in ((FRONT / ".next" / "static", standalone / ".next" / "static"), (FRONT / "public", standalone / "public")):
        if src.exists() and not dst.exists():
            shutil.copytree(src, dst)
    procs.append(subprocess.Popen(["node", "server.js"], cwd=standalone, env={**os.environ, "PORT": "3100", "HOSTNAME": "127.0.0.1"},
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
    wait(WEB + "/login")
    return json.load(open(tmp / "ids.json"))


def alert(page):
    return page.locator('[role="alert"]:not(#__next-route-announcer__)')


def signin(page, uid: str):
    page.goto(WEB + "/login")
    page.get_by_label("User id (UUID)").fill(uid)
    page.get_by_role("button", name="Sign in").click()
    expect(page.get_by_test_id("whoami")).to_be_visible()


def signout(page):
    page.get_by_role("button", name="Sign out").click()
    expect(page.get_by_role("heading", name="REDWing sign-in")).to_be_visible()


def axe(page, label: str):
    page.add_script_tag(path=str(FRONT / "node_modules" / "axe-core" / "axe.min.js"))
    res = page.evaluate("axe.run(document, { runOnly: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'] })")
    bad = [(v["id"], v["impact"], [n["target"] for n in v["nodes"]][:3]) for v in res["violations"]]
    assert not bad, f"accessibility violations on {label}: {bad}"
    print(f"  a11y ok: {label} ({len(res['passes'])} rules passed)")


def shot(page, name: str):
    if SHOTS:
        SHOTS.mkdir(parents=True, exist_ok=True)
        page.screenshot(path=str(SHOTS / f"{name}.png"), full_page=True)


def main():
    tmp = Path(tempfile.mkdtemp())
    try:
        ids = start_servers(tmp)
        iid = ids["incident_id"]
        with sync_playwright() as p:
            browser = p.chromium.launch()
            page = browser.new_page(viewport={"width": 1280, "height": 900})
            errors = []
            page.on("pageerror", lambda e: errors.append(str(e)))
            page.on("response", lambda r: FAILED.append(f"{r.status} {r.request.method} {r.url}") if r.status >= 400 and "/api/" in r.url else None)

            page.goto(WEB + "/")
            expect(page).to_have_url(WEB + "/login")
            print("ok: signed-out visitors are sent to /login")
            axe(page, "login")

            page.get_by_label("User id (UUID)").fill("00000000-0000-0000-0000-000000000000")
            page.get_by_role("button", name="Sign in").click()
            expect(alert(page)).to_contain_text("Sign-in failed")
            print("ok: unknown user id is rejected by the API")

            signin(page, ids["incident_commander"])
            expect(page.get_by_test_id("whoami")).to_contain_text("incident_commander@acme.test")
            expect(page.get_by_role("heading", name="Command Center")).to_be_visible()
            expect(page.get_by_test_id("sev-count-1")).to_have_text("1")
            expect(page.get_by_role("link", name="Synthetic: suspected admin account takeover")).to_be_visible()
            expect(page.get_by_text("Figures include SYNTHETIC incidents")).to_be_visible()
            expect(page.get_by_role("cell", name="revoke sessions")).to_be_visible()  # pending approval row
            print("ok: Command Center shows real seeded state (1 SEV-1, pending approval, synthetic label)")
            shot(page, "command-center")
            axe(page, "command center")

            page.get_by_role("link", name="Synthetic: suspected admin account takeover").click()
            expect(page.get_by_test_id("commander")).to_have_text("incident_commander@acme.test")
            expect(page.get_by_role("button", name="Move to containment planned")).to_be_enabled()
            shot(page, "incident-overview")
            axe(page, "incident overview")
            page.get_by_role("tab", name="Evidence").click()
            page.get_by_role("button", name="Verify integrity").click()
            expect(page.get_by_role("status").filter(has_text="All 2 evidence records match")).to_be_visible()
            page.get_by_role("tab", name="Timeline").click()
            expect(page.get_by_role("cell", name="Stage change").first).to_be_visible()
            page.get_by_role("tab", name="Findings").click()
            expect(page.get_by_text("jdoe active from two independent sources")).to_be_visible()
            print("ok: evidence integrity check, timeline and findings come from the API")
            page.get_by_role("tab", name="Containment").click()
            expect(page.get_by_text("0/1")).to_be_visible()
            shot(page, "containment")
            axe(page, "containment tab")
            signout(page)

            signin(page, ids["viewer"])
            page.goto(f"{WEB}/incidents/{iid}")
            page.get_by_role("tab", name="Containment").click()
            expect(page.get_by_text("revoke sessions").first).to_be_visible()
            assert page.get_by_role("button", name="Approve").count() == 0
            assert page.get_by_role("button", name="Execute (dry run)").count() == 0
            print("ok: viewer sees actions but has no approve/execute controls")
            signout(page)

            signin(page, ids["approver"])
            page.goto(f"{WEB}/incidents/{iid}")
            page.get_by_role("tab", name="Containment").click()
            page.get_by_role("button", name="Approve").click()
            expect(page.get_by_role("status").filter(has_text="Approval recorded.")).to_be_visible()
            expect(page.get_by_text("1/1")).to_be_visible()
            assert page.get_by_role("button", name="Execute (dry run)").count() == 0  # approver cannot execute
            print("ok: approver approves; cannot execute")
            signout(page)

            signin(page, ids["incident_commander"])
            page.goto(f"{WEB}/incidents/{iid}")
            page.get_by_role("tab", name="Containment").click()
            page.get_by_role("button", name="Execute (dry run)").click()
            expect(page.get_by_role("status").filter(has_text="Executed (simulated dry run).")).to_be_visible()
            expect(page.get_by_text("Simulated dry run; no external change")).to_be_visible()
            acts = api_get(f"/incidents/{iid}/actions", ids["incident_commander"])
            assert acts[0]["status"] == "executed" and acts[0]["execution_result"]["simulated"] is True
            assert api_get("/audit/verify", ids["incident_commander"])["ok"] is True
            print("ok: execution persisted as a simulated dry run; audit chain verifies")
            signout(page)

            signin(page, ids["commander2"])
            page.goto(f"{WEB}/incidents/{iid}")
            page.get_by_role("tab", name="Handoffs").click()
            page.get_by_role("button", name="Acknowledge and take command").click()
            expect(page.get_by_role("status").filter(has_text="Handoff acknowledged")).to_be_visible()
            expect(page.get_by_test_id("commander")).to_have_text("commander2@acme.test")
            assert api_get(f"/incidents/{iid}", ids["commander2"])["commander_id"] == ids["commander2"]
            print("ok: handoff acknowledged by the incoming commander transfers command")
            signout(page)

            signin(page, ids["incident_commander"])
            page.goto(f"{WEB}/incidents/{iid}")
            expect(page.get_by_test_id("commander")).to_have_text("commander2@acme.test")
            expect(page.get_by_role("button", name="Move to containment planned")).to_be_disabled()
            page.get_by_role("tab", name="Overview").click()
            print("ok: former commander can no longer advance the incident")
            page.get_by_role("tab", name="Post-incident").click()
            expect(page.get_by_text("No inspections yet")).to_be_visible()
            page.get_by_role("tab", name="Reports").click()
            page.get_by_role("button", name="Generate").click()
            expect(page.get_by_role("status").filter(has_text="Report generated.")).to_be_visible()
            expect(page.get_by_role("cell", name="executive")).to_be_visible()
            with page.expect_download() as dl:
                page.get_by_role("button", name="MD").click()
            body = Path(dl.value.path()).read_text()
            assert "Incident ID" in body and "DRAFT (NOT APPROVED)" in body and "SYNTHETIC" in body
            print("ok: report generated from records and downloaded with auth (Markdown)")
            page.goto(WEB + "/detection")
            expect(page.get_by_role("heading", name="Detection engineering")).to_be_visible()
            table = page.get_by_role("table", name="Detection coverage by domain")
            expect(table.get_by_role("row")).to_have_count(9)  # header + 8 domains
            expect(page.get_by_text("okta (degraded)").first).to_be_visible()
            axe(page, "detection coverage")
            page.get_by_role("tab", name="Rules").click()
            row = page.get_by_role("row", name="e2e-admin-signin")
            expect(row).to_contain_text("unvalidated")
            row.get_by_role("button", name="Details").click()
            page.get_by_role("button", name="Run tests").click()
            expect(page.get_by_role("status").filter(has_text="Tests executed.")).to_be_visible()
            expect(page.get_by_role("heading", name="e2e-admin-signin: v1 (validated)")).to_be_visible()
            axe(page, "detection rules")
            cov = api_get("/detection/coverage", ids["incident_commander"])
            assert [g["technique"] for g in cov["gaps"]] == ["T1078"] and "okta (degraded)" in cov["gaps"][0]["reasons"][0]
            page.get_by_role("tab", name="Telemetry").click()
            page.get_by_label("Status of okta").select_option("active")
            expect(page.get_by_role("status").filter(has_text="okta marked active.")).to_be_visible()
            page.get_by_role("tab", name="Coverage matrix").click()
            expect(page.get_by_text("No gaps against recorded targets")).to_be_visible()
            cov = api_get("/detection/coverage", ids["incident_commander"])
            ident = next(m for m in cov["matrix"] if m["domain"] == "identity")
            assert cov["gaps"] == [] and ident["effective_techniques"] == ["T1078"]
            print("ok: rule validated by executed synthetic tests; coverage becomes effective only after telemetry is marked active")
            shot(page, "detection")            
            signout(page)
            signin(page, ids["security_admin"])
            page.goto(WEB + "/integrations")
            expect(page.get_by_text("No real security system is connected")).to_be_visible()
            axe(page, "integrations")
            page.get_by_label("Name", exact=True).fill("e2e-defender")
            page.get_by_label("Adapter", exact=True).select_option("defender_endpoint_alerts")
            assert page.locator("option[value=live]").is_disabled()  # no live path for this adapter
            page.get_by_role("button", name="Create connector").click()
            expect(page.get_by_role("status").filter(has_text="Connector created.")).to_be_visible()
            row = page.get_by_role("row", name="e2e-defender")
            expect(row).to_contain_text("never run")
            row.get_by_role("button", name="Sync now").click()
            expect(page.get_by_role("status").filter(has_text="Sync completed for e2e-defender: 2 page(s), 5 fetched, 3 ingested, 1 duplicate(s), 1 malformed event(s)")).to_be_visible()
            expect(page.get_by_role("row", name="e2e-defender")).to_contain_text("healthy")
            row.get_by_role("button", name="Self-test").click()
            expect(page.get_by_role("status").filter(has_text="Self-test passed")).to_be_visible()
            shot(page, "integrations")
            page.get_by_role("tab", name="Telemetry events").click()
            alert_row = page.get_by_role("row", name="Suspicious credential dumping activity")
            expect(alert_row).to_contain_text("T1003")
            axe(page, "integrations telemetry events")
            alert_row.get_by_role("button", name="Create incident").click()
            link = page.get_by_role("link", name="defender: Suspicious credential dumping activity")
            expect(link).to_be_visible()
            link.click()
            expect(page.get_by_role("heading", name="defender: Suspicious credential dumping activity")).to_be_visible()
            expect(page.get_by_text("Severity not assessed").first).to_be_visible()
            page.get_by_role("tab", name="Evidence").click()
            expect(page.get_by_text("defender/da637000000000000001_1")).to_be_visible()
            page.get_by_role("button", name="Verify integrity").click()
            expect(page.get_by_role("status").filter(has_text="All 1 evidence records match")).to_be_visible()
            made = [i for i in api_get("/incidents", ids["incident_commander"]) if i["title"].startswith("defender:")]
            assert len(made) == 1 and made[0]["severity"] is None and made[0]["stage"] == "alert_received" and made[0]["synthetic"] is True
            events = api_get("/telemetry/events", ids["incident_commander"])
            assert len([e for e in events if e["source_system"] == "defender"]) == 3 and all(e["synthetic"] for e in events)
            print("ok: connector created, synced from synthetic fixtures, alert turned into an incident whose evidence verifies")
            signout(page)
            signin(page, ids["viewer"])
            page.goto(WEB + "/integrations")
            expect(page.get_by_role("row", name="e2e-defender")).to_contain_text("healthy")
            assert page.get_by_role("button", name="Sync now").count() == 0
            page.get_by_role("tab", name="Telemetry events").click()
            expect(page.get_by_text("Your role cannot read raw telemetry")).to_be_visible()
            print("ok: viewer sees connector health but not raw telemetry or sync controls")
            signout(page)
            signin(page, ids["incident_commander"])
            page.goto(WEB + "/analytics")
            expect(page.get_by_role("heading", name="Post-incident analytics")).to_be_visible()
            axe(page, "analytics")
            page.goto(WEB + "/playbooks")
            expect(page.get_by_text("Not implemented in this release")).to_be_visible()
            page.goto(f"{WEB}/incidents/00000000-0000-0000-0000-000000000000")
            expect(alert(page)).to_contain_text("Incident not found")
            print("ok: analytics, planned pages and unknown incident behave honestly")
            page.set_viewport_size({"width": 390, "height": 800})
            page.goto(WEB + "/")
            expect(page.get_by_role("heading", name="Command Center")).to_be_visible()
            overflow = page.evaluate("document.documentElement.scrollWidth > document.documentElement.clientWidth  1")
            assert not overflow, "page scrolls sideways on a phone-sized viewport"
            shot(page, "command-center-mobile")
            print("ok: no horizontal page scroll at 390px")
            assert not errors, errors
            browser.close()
        print("E2E PASSED")
    except Exception:
        print("API responses with status >= 400 seen by the browser:", *FAILED, sep="\n  ")
        raise
    finally:
        for pr in procs:
            pr.terminate()
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()

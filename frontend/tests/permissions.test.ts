import { describe, expect, it } from "vitest";
import perms from "@/lib/permissions.generated.json";
import { analystStages, can, closureChecks, knownPermissions, nextStages } from "@/lib/permissions";
import { mayAdvance } from "@/features/tabs/shared";
import type { Incident, Me } from "@/lib/types";

const inc = (over: Partial<Incident> = {}): Incident => ({ id: "i", title: "t", category: "c", severity: 1, severity_rationale: {}, stage: "triage", commander_id: "u-cmd", closure_checklist: {}, synthetic: true, ...over });
const me = (role: Me["role"], id = "x"): Me => ({ id, email: "e", role, org_id: "o" });

describe("permissions mirror the backend", () => {
  it("is generated from the server table and non-empty", () => {
    expect(knownPermissions.length).toBeGreaterThan(40);
    expect(perms.roles).toContain("compliance_legal");
  });
  it("never lets agents approve, execute, verify closure or advance anything", () => {
    for (const p of ["action.approve", "action.execute", "remediation.close", "inspection.complete", "report.approve", "decision.record", "task.create"])
      expect(can("agent", p)).toBe(false);
  });
  it("keeps regulatory approval with compliance only", () => {
    expect(can("compliance_legal", "report.approve_regulatory")).toBe(true);
    for (const r of ["security_admin", "incident_commander", "approver", "analyst"] as const) expect(can(r, "report.approve_regulatory")).toBe(false);
  });
  it("denies unknown permissions and missing roles", () => {
    expect(can("security_admin", "nonexistent.permission")).toBe(false);
    expect(can(undefined, "incident.read")).toBe(false);
  });
});

describe("lifecycle mirror", () => {
  it("offers only legal next stages", () => {
    expect(nextStages("triage").sort()).toEqual(["declared", "dismissed"]);
    expect(nextStages("closed")).toEqual(["reopened"]);
    expect(nextStages("dismissed")).toEqual([]);
    expect(nextStages("not_a_stage")).toEqual([]);
  });
  it("knows the ten closure checks", () => expect(closureChecks).toHaveLength(10));
  it("gates advancing like the server", () => {
    expect(mayAdvance(me("agent"), inc(), "triage", analystStages)).toBe(false);
    expect(mayAdvance(me("analyst"), inc({ stage: "alert_received" }), "triage", analystStages)).toBe(true);
    expect(mayAdvance(me("analyst"), inc(), "declared", analystStages)).toBe(false);
    expect(mayAdvance(me("incident_commander", "u-other"), inc(), "declared", analystStages)).toBe(false);
    expect(mayAdvance(me("incident_commander", "u-cmd"), inc(), "declared", analystStages)).toBe(true);
    expect(mayAdvance(me("security_admin"), inc(), "declared", analystStages)).toBe(true);
  });
});

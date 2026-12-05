import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { Containment } from "@/features/tabs/Containment";
import type { Incident } from "@/lib/types";
import { json, renderAs } from "./helpers";

const incident = { id: "i1", title: "t", category: "c", severity: 1, severity_rationale: {}, stage: "containment_planned", commander_id: "u-cmd", closure_checklist: {}, synthetic: true } as Incident;
const mk = (over: object) => ({ id: "a1", incident_id: "i1", kind: "revoke_sessions", level: 2, status: "pending_approval", params: { user: "jdoe" }, rationale: "", requested_by: "u-analyst",
  expires_at: null, executed_at: null, execution_result: {}, required_approvals: 1, approvals: [], ...over });
const props = { iid: "i1", incident, reloadIncident: () => {} };

describe("Containment tab", () => {
  it("lets an approver approve, and posts the comment", async () => {
    const user = userEvent.setup();
    const { calls } = renderAs("approver", "u-approver", <Containment {...props} />, {
      "GET /incidents/i1/actions": [mk({})], "POST /actions/a1/approval": { ok: 1 } });
    await user.type(await screen.findByLabelText("Comment for approval or rejection"), "reviewed");
    await user.click(screen.getByRole("button", { name: "Approve" }));
    await waitFor(() => expect(calls.some((c) => c.key === "POST /actions/a1/approval")).toBe(true));
    expect(calls.find((c) => c.key === "POST /actions/a1/approval")!.body).toEqual({ approve: true, comment: "reviewed" });
  });

  it("disables approving your own request", async () => {
    renderAs("incident_commander", "u-cmd", <Containment {...props} />, { "GET /incidents/i1/actions": [mk({ requested_by: "u-cmd" })] });
    expect(await screen.findByRole("button", { name: "Approve" })).toBeDisabled();
  });

  it("shows no approval or execution controls to roles without the permission", async () => {
    renderAs("viewer", "u-viewer", <Containment {...props} />, { "GET /incidents/i1/actions": [mk({}), mk({ id: "a2", status: "approved" })] });
    await screen.findAllByText(/revoke sessions/);
    expect(screen.queryByRole("button", { name: "Approve" })).toBeNull();
    expect(screen.queryByRole("button", { name: /Execute/ })).toBeNull();
    expect(screen.queryByText("Request an action")).toBeNull();
  });

  it("offers execution only for approved actions and labels it a dry run", async () => {
    renderAs("incident_commander", "u-cmd", <Containment {...props} />, { "GET /incidents/i1/actions": [
      mk({ id: "a2", status: "approved", approvals: [{ approver_id: "u-approver", approved: true, comment: "", at: "" }] }),
      mk({ id: "a3", status: "executed", execution_result: { simulated: true } })] });
    expect(await screen.findByRole("button", { name: "Execute (dry run)" })).toBeEnabled();
    expect(screen.getByText("Simulated dry run; no external change")).toBeInTheDocument();
  });

  it("shows the server's refusal verbatim instead of pretending success", async () => {
    const user = userEvent.setup();
    renderAs("approver", "u-approver", <Containment {...props} />, {
      "GET /incidents/i1/actions": [mk({})],
      "POST /actions/a1/approval": () => json({ detail: "approval window expired; request a new action" }, 409) });
    await user.click(await screen.findByRole("button", { name: "Approve" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("409: approval window expired; request a new action");
    expect(screen.queryByText("Approval recorded.")).toBeNull();
  });

  it("explains dual authorization for level 3", async () => {
    renderAs("approver", "u-approver", <Containment {...props} />, { "GET /incidents/i1/actions": [mk({ level: 3, required_approvals: 2, approvals: [{ approver_id: "u-cmd", approved: true, comment: "", at: "" }] })] });
    expect(await screen.findByText("1/2")).toBeInTheDocument();
  });
});

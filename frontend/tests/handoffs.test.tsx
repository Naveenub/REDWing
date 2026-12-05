import { screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { Handoffs } from "@/features/tabs/Coordination";
import type { Incident } from "@/lib/types";
import { renderAs } from "./helpers";

const incident = { id: "i1", title: "t", category: "c", severity: 1, severity_rationale: {}, stage: "investigating", commander_id: "u-cmd", closure_checklist: {}, synthetic: true } as Incident;
const props = { iid: "i1", incident, reloadIncident: () => {} };
const pending = { id: "h1abcdef", status: "pending", from: "u-cmd", to: "u-cmd2", note: "end of shift",
  snapshot: { stage: "investigating", severity: 1, confirmed_findings: [1], unresolved_hypotheses: [1, 2], open_tasks: [1], pending_approvals: [], active_workstreams: [1], not_recorded: ["outstanding_risks", "escalation_contacts"] } };

describe("Handoffs", () => {
  it("lets only the named incoming commander acknowledge", async () => {
    renderAs("incident_commander", "u-cmd2", <Handoffs {...props} />, { "GET /incidents/i1/handoffs": [pending] });
    expect(await screen.findByRole("button", { name: /Acknowledge and take command/ })).toBeEnabled();
    expect(screen.queryByRole("button", { name: "Initiate handoff" })).toBeNull();  // a handoff is already pending
  });

  it("does not let the outgoing commander acknowledge their own handoff, but allows cancel", async () => {
    renderAs("incident_commander", "u-cmd", <Handoffs {...props} />, { "GET /incidents/i1/handoffs": [pending] });
    await screen.findByText(/end of shift/);
    expect(screen.queryByRole("button", { name: /Acknowledge/ })).toBeNull();
    expect(screen.getByRole("button", { name: "Cancel" })).toBeInTheDocument();
  });

  it("is honest about what the snapshot does not record", async () => {
    renderAs("viewer", "u-viewer", <Handoffs {...props} />, { "GET /incidents/i1/handoffs": [pending] });
    expect(await screen.findByText(/Not recorded by the platform: outstanding risks, escalation contacts/)).toBeInTheDocument();
    expect(screen.getByText(/1 confirmed\/corroborated findings, 2 unresolved hypotheses/)).toBeInTheDocument();
  });

  it("offers initiation to the current commander when nothing is pending", async () => {
    renderAs("incident_commander", "u-cmd", <Handoffs {...props} />, { "GET /incidents/i1/handoffs": [] });
    expect(await screen.findByRole("button", { name: "Initiate handoff" })).toBeInTheDocument();
    expect(screen.getByRole("option", { name: "cmd2@acme.test" })).toBeInTheDocument();
    expect(screen.queryByRole("option", { name: "cmd@acme.test" })).toBeNull();  // cannot hand off to yourself
  });
});

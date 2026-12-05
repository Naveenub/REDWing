import { screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { CommandCenter } from "@/features/CommandCenter";
import { json, renderAs } from "./helpers";

vi.mock("next/link", () => ({ default: ({ href, children, ...r }: { href: string; children: React.ReactNode }) => <a href={href} {...r}>{children}</a> }));

const inc = (id: string, severity: number | null, stage: string, commander: string | null = "u-cmd") => ({
  id, title: `Incident ${id}`, category: "identity", severity, severity_rationale: {}, stage, commander_id: commander, closure_checklist: {}, synthetic: true,
});
const empty = { critical: [], high: [], medium: [], low: [], overdue: [], blocked: [], unowned: [] };
const action = { id: "a1", incident_id: "i1", kind: "revoke_sessions", level: 2, status: "pending_approval", params: {}, rationale: "", requested_by: "u-analyst", expires_at: null, executed_at: null, execution_result: {}, required_approvals: 1, approvals: [] };

describe("Command Center", () => {
  it("aggregates only active incidents and shows real counts", async () => {
    renderAs("incident_commander", "u-cmd", <CommandCenter />, {
      "GET /incidents": [inc("i1", 1, "investigating"), inc("i2", 3, "containing", null), inc("i3", 1, "closed"), inc("i4", null, "triage")],
      "GET /actions?status=pending_approval": [action],
      "GET /remediation/roadmap": { ...empty, critical: [{ id: "r1", incident_id: "i1", title: "Rotate keys", priority: 1, status: "assigned", owner_id: "u-analyst", due_at: null, overdue: true }] },
      "GET /analytics/post-incident": () => json({ detail: "role lacks analytics.read" }, 403),
    });
    await waitFor(() => expect(screen.getByTestId("sev-count-1")).toHaveTextContent("1"));  // closed SEV-1 excluded
    expect(screen.getByTestId("sev-count-3")).toHaveTextContent("1");
    expect(screen.getByText("Severity not assessed:")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Incident i1" })).toHaveAttribute("href", "/incidents/i1");
    expect(screen.queryByRole("link", { name: "Incident i3" })).toBeNull();
    expect(await screen.findByText("Rotate keys")).toBeInTheDocument();
    expect(screen.getByText(/OVERDUE/)).toBeInTheDocument();
    expect(await screen.findByText(/not available to the incident commander role/)).toBeInTheDocument();
  });

  it("labels synthetic data when analytics says so", async () => {
    renderAs("analyst", "u-analyst", <CommandCenter />, {
      "GET /incidents": [inc("i1", 2, "investigating")], "GET /actions?status=pending_approval": [], "GET /remediation/roadmap": empty,
      "GET /analytics/post-incident": {
        incidents: { total: 1, closed: 0, reopened_events: 0, reopened_incidents: 0 }, inspections: {},
        corrective_actions: { by_priority: {}, by_status: {}, overdue: 0, blocked: 0, verified_or_closed: 0, implemented_unverified: 0, completion_rate: null, avg_seconds_to_verified: null },
        data_classification: { synthetic_incidents: 1, total_incidents: 1, includes_synthetic: true, synthetic_only: true },
      },
    });
    expect(await screen.findByText(/include SYNTHETIC incidents/)).toBeInTheDocument();
    expect(await screen.findByText("n/a")).toBeInTheDocument();  // completion rate with no data is not invented
  });

  it("shows a retryable error when the API fails", async () => {
    renderAs("analyst", "u-analyst", <CommandCenter />, { "GET /incidents": () => json({ detail: "database unavailable" }, 500),
      "GET /actions?status=pending_approval": [], "GET /remediation/roadmap": empty, "GET /analytics/post-incident": () => json({}, 403) });
    expect(await screen.findByRole("alert")).toHaveTextContent("500: database unavailable");
    expect(screen.getByRole("button", { name: "Retry" })).toBeInTheDocument();
  });
});

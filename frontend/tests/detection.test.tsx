import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { DetectionDashboard } from "@/features/DetectionDashboard";
import { json, renderAs } from "./helpers";

const fb = (over = {}) => ({ counts: {}, decided: 0, insufficient_data: true, false_positive_rate: null, precision: null, note: "fewer than 10 decided alerts; no rate is claimed", ...over });
const rule = (over = {}) => ({ id: "r1", name: "admin-signin", format: "sigma", domain: "identity", status: "active", version: 2, title: "t", level: "high", mitre: ["T1078"],
  telemetry_sources: ["okta"], engine_support: "supported", validation: { status: "validated", reason: "2 synthetic tests passed" }, tests: { positive: 1, negative: 1 },
  last_run: null, feedback: fb(), ...over });
const detail = (over = {}) => ({ ...rule(), tests: [{ id: "t1", name: "outside corp", kind: "positive", event: { a: 1 } }],
  versions: [{ version: 1, sha256: "x", engine_support: "supported", change_note: "", created_at: "", content: "" }, { version: 2, sha256: "y", engine_support: "supported", change_note: "rename", created_at: "", content: "" }],
  runs: [{ id: "run1", version: 2, passed: false, ran_at: "", regressions: [{ name: "outside corp", previous_version: 1 }], results: [{ name: "outside corp", kind: "positive", passed: false, error: null }] }], ...over });
const cov = {
  note: "Effective coverage needs a validated rule AND every declared telemetry source marked active.",
  matrix: ["identity", "endpoint", "cloud", "network", "kubernetes", "data_protection", "application_security", "cicd"].map((d) => ({
    domain: d, rules: d === "identity" ? 1 : 0, validated: 0, failed_or_stale: 0, unvalidated_or_incomplete: d === "identity" ? 1 : 0, untestable: 0,
    telemetry: { active: 0, degraded: d === "identity" ? 1 : 0, absent: 0 }, declared_techniques: d === "identity" ? ["T1078"] : [], effective_techniques: [], gaps: d === "identity" ? 1 : 0 })),
  gaps: [{ domain: "identity", technique: "T1078", origin: "target+observed", priority: 1, incidents: ["i1"], effective: false, reasons: ["admin-signin: unvalidated (tests have not been run); required telemetry not active: okta (degraded)"], rule_ids: ["r1"] }],
  covered: [],
};
const base = { "GET /detection/coverage": cov, "GET /detection/rules": [rule()], "GET /detection/telemetry": [], "GET /detection/recommendations": [] };

describe("Detection engineering", () => {
  it("shows the eight-domain matrix and why a technique is not effectively covered", async () => {
    renderAs("viewer", "u-viewer", <DetectionDashboard />, base);
    const table = await screen.findByRole("table", { name: "Detection coverage by domain" });
    expect(within(table).getAllByRole("row")).toHaveLength(9);  // header + 8 domains
    expect(within(table).getByRole("row", { name: /identity/ })).toHaveTextContent("0 / 1 / 0");
    expect(screen.getByText(/required telemetry not active: okta \(degraded\)/)).toBeInTheDocument();
    expect(screen.getByText(/Effective coverage needs a validated rule AND every declared telemetry source/)).toBeInTheDocument();
    expect(screen.getByText(/target and observed \(1 incident\)/)).toBeInTheDocument();
  });

  it("never states an alert-quality rate without enough decided alerts, and flags untestable rules", async () => {
    const user = userEvent.setup();
    renderAs("analyst", "u-analyst", <DetectionDashboard />, { ...base, "GET /detection/rules": [
      rule({ feedback: fb({ decided: 4 }) }),
      rule({ id: "r2", name: "yara-rule", format: "yara", validation: { status: "untestable", reason: "no local test engine for this format" }, feedback: fb({ decided: 14, insufficient_data: false, false_positive_rate: 0.5 }) })] });
    await user.click(await screen.findByRole("tab", { name: "Rules" }));
    expect(await screen.findByText("insufficient data (4 decided)")).toBeInTheDocument();
    expect(screen.getByText("FP rate 50% over 14")).toBeInTheDocument();
    const row = screen.getByRole("row", { name: /yara-rule/ });
    expect(within(row).getByText("untestable")).toHaveAttribute("title", "no local test engine for this format");
    expect(within(row).queryByText("validated")).toBeNull();
  });

  it("hides authoring controls from roles that cannot author", async () => {
    const user = userEvent.setup();
    renderAs("viewer", "u-viewer", <DetectionDashboard />, { ...base, "GET /detection/rules/r1": detail() });
    await user.click(await screen.findByRole("tab", { name: "Rules" }));
    await screen.findByText("admin-signin");
    expect(screen.queryByText("Create a rule (draft)")).toBeNull();
    await user.click(screen.getByRole("button", { name: "Details" }));
    expect(await screen.findByText(/REGRESSION/)).toBeInTheDocument();  // read access works
    expect(screen.queryByRole("button", { name: "Run tests" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Suggest synthetic tests" })).toBeNull();
  });

  it("lets an analyst create a rule and surfaces a server rejection verbatim", async () => {
    const user = userEvent.setup();
    const { calls } = renderAs("analyst", "u-analyst", <DetectionDashboard />, { ...base,
      "POST /detection/rules": () => json({ detail: "invalid Sigma rule: rule needs a 'detection' section with a 'condition'" }, 422) });
    await user.click(await screen.findByRole("tab", { name: "Rules" }));
    await user.type(await screen.findByLabelText("Name"), "my-rule");
    await user.type(screen.getByLabelText("Rule content"), "title: t");
    await user.click(screen.getByRole("button", { name: "Create rule" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("422: invalid Sigma rule");
    expect(calls.find((c) => c.key === "POST /detection/rules")!.body).toMatchObject({ name: "my-rule", format: "sigma", domain: "identity" });
  });

  it("shows regressions in rule details and runs tests through the API", async () => {
    const user = userEvent.setup();
    const { calls } = renderAs("analyst", "u-analyst", <DetectionDashboard />, { ...base, "GET /detection/rules/r1": detail(),
      "POST /detection/rules/r1/runs": { id: "run2", passed: true, version: 2, results: [], regressions: [] } });
    await user.click(await screen.findByRole("tab", { name: "Rules" }));
    await user.click(await screen.findByRole("button", { name: "Details" }));
    expect(await screen.findByText(/REGRESSION: outside corp passed in v1/)).toBeInTheDocument();
    expect(screen.getByText("FAILED")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Run tests" }));
    await waitFor(() => expect(calls.some((c) => c.key === "POST /detection/rules/r1/runs")).toBe(true));
    expect(await screen.findByText("Tests executed.")).toBeInTheDocument();
  });

  it("shows a refusal to run tests on a rule that cannot be executed here", async () => {
    const user = userEvent.setup();
    renderAs("analyst", "u-analyst", <DetectionDashboard />, { ...base, "GET /detection/rules/r1": detail({ format: "yara", runs: [] }),
      "POST /detection/rules/r1/runs": () => json({ detail: "no local test engine can execute this rule: no local test engine for this format. It cannot be validated here." }, 409) });
    await user.click(await screen.findByRole("tab", { name: "Rules" }));
    await user.click(await screen.findByRole("button", { name: "Details" }));
    await user.click(await screen.findByRole("button", { name: "Run tests" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("409: no local test engine can execute this rule");
    expect(screen.queryByRole("button", { name: "Suggest synthetic tests" })).toBeNull();  // sigma only
  });

  it("offers verified synthetic tests and posts the chosen one", async () => {
    const user = userEvent.setup();
    const { calls } = renderAs("analyst", "u-analyst", <DetectionDashboard />, { ...base, "GET /detection/rules/r1": detail({ runs: [] }),
      "GET /detection/rules/r1/test-suggestions": { positive: [{ "event.type": "signin" }], negative: [{ "event.type": "logout" }], notes: [] },
      "POST /detection/rules/r1/tests": { id: "t9", name: "generated positive 1", kind: "positive" } });
    await user.click(await screen.findByRole("tab", { name: "Rules" }));
    await user.click(await screen.findByRole("button", { name: "Details" }));
    await user.click(await screen.findByRole("button", { name: "Suggest synthetic tests" }));
    await user.click(await screen.findByRole("button", { name: "Add as positive test" }));
    await waitFor(() => expect(calls.find((c) => c.key === "POST /detection/rules/r1/tests")?.body).toEqual({ name: "generated positive 1", kind: "positive", event: { "event.type": "signin" } }));
    expect(screen.getByText(/nothing is saved until you add it/)).toBeInTheDocument();
  });

  it("lets analysts change telemetry status; viewers only read it", async () => {
    const user = userEvent.setup();
    const t = [{ id: "t1", name: "okta", domain: "identity", status: "degraded", notes: "", observed_incident_events: 3, last_observed_event: "2026-11-01T12:00:00+00:00" }];
    const a = renderAs("analyst", "u-analyst", <DetectionDashboard />, { ...base, "GET /detection/telemetry": t, "POST /detection/telemetry": { id: "t1", name: "okta" } });
    await user.click(await screen.findByRole("tab", { name: "Telemetry" }));
    await user.selectOptions(await screen.findByLabelText("Status of okta"), "active");
    await waitFor(() => expect(a.calls.find((c) => c.key === "POST /detection/telemetry")?.body).toEqual({ name: "okta", domain: "identity", status: "active" }));
    a.unmount();
    renderAs("viewer", "u-viewer", <DetectionDashboard />, { ...base, "GET /detection/telemetry": t });
    await userEvent.setup().click(await screen.findByRole("tab", { name: "Telemetry" }));
    expect(await screen.findByText("degraded")).toBeInTheDocument();
    expect(screen.queryByLabelText("Status of okta")).toBeNull();
    expect(screen.queryByText("Register a source")).toBeNull();
  });

  it("lists recommendations with their evidence-based reasons", async () => {
    const user = userEvent.setup();
    renderAs("viewer", "u-viewer", <DetectionDashboard />, { ...base, "GET /detection/recommendations": [
      { type: "tune_rule", priority_hint: 2, title: "Tune noisy-rule", reason: "false-positive rate 67% over 12 decided alerts" }] });
    await user.click(await screen.findByRole("tab", { name: "Recommendations" }));
    expect(await screen.findByText("false-positive rate 67% over 12 decided alerts")).toBeInTheDocument();
  });
});

import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { IntegrationsDashboard } from "@/features/IntegrationsDashboard";
import { json, renderAs } from "./helpers";

vi.mock("next/link", () => ({ default: ({ href, children, ...r }: { href: string; children: React.ReactNode }) => <a href={href} {...r}>{children}</a> }));

const health = (over = {}) => ({ status: "healthy", reason: "last sync succeeded", consecutive_failures: 0, last_attempt_at: "2026-11-01T12:00:00+00:00", last_success_at: "2026-11-01T12:00:00+00:00",
  last_error_kind: null, expected_interval_s: 3600, registry_status: null, registry_hint: null, ...over });
const conn = (over = {}) => ({ id: "c1", name: "okta-demo", adapter: "okta_system_log", kind: "identity", mode: "fixture", simulated: true, settings: {}, secret_ref: null, secret_env_var: null,
  enabled: true, source_system: "okta", total_ingested: 4, health: health(), ...over });
const adapters = [
  { name: "okta_system_log", kind: "identity", domain: "identity", source_system: "okta", live_supported: true, produces_alerts: false, schema_note: "Okta note" },
  { name: "defender_endpoint_alerts", kind: "edr", domain: "endpoint", source_system: "defender", live_supported: false, produces_alerts: true, schema_note: "Defender note" }];
const run = (over = {}) => ({ id: "r1", status: "completed", pages: 2, fetched: 6, ingested: 4, duplicates: 1, event_errors: 1, retries: 2, waited_ms: 1500, error_kind: null, error: null, samples: [], synthetic: true,
  started_at: "2026-11-01T12:00:00+00:00", finished_at: null, ...over });
const ev = (over = {}) => ({ id: "e1", connector_id: "c1", source_system: "defender", source_event_id: "d1", event_type: "defender:CredentialAccess", entity: "host:ws-17", event_ts: "2026-11-01T12:10:00+00:00",
  alert: true, severity_hint: "high", mitre_technique: "T1003", summary: "Suspicious credential dumping", synthetic: true, raw_sha256: "x", ...over });
const base = { "GET /connectors": [conn()], "GET /connectors/adapters": adapters, "GET /telemetry/events?limit=200": [] };

describe("Integrations", () => {
  it("says plainly that nothing real is connected and labels fixture connectors as simulated", async () => {
    renderAs("viewer", "u-viewer", <IntegrationsDashboard />, base);
    expect(await screen.findByText(/No real security system is connected/)).toBeInTheDocument();
    const row = await screen.findByRole("row", { name: /okta-demo/ });
    expect(within(row).getByText("SYNTHETIC")).toBeInTheDocument();
    expect(within(row).getByText("healthy")).toBeInTheDocument();
    expect(screen.getByText("implemented (unverified against a real tenant)")).toBeInTheDocument();
    expect(screen.getByText("not implemented")).toBeInTheDocument();
  });

  it("shows health reasons and registry hints; failing connectors say what a person must do", async () => {
    renderAs("analyst", "u-analyst", <IntegrationsDashboard />, { ...base, "GET /connectors": [conn({
      health: health({ status: "failing", reason: "auth error needs a person to fix it: authentication or authorization failed (HTTP 401)", registry_hint: "telemetry registry marks 'okta' active but this connector is failing; a person should review the registry" }) })] });
    expect(await screen.findByText(/needs a person to fix it/)).toBeInTheDocument();
    expect(screen.getByText(/registry marks 'okta' active but this connector is failing/)).toBeInTheDocument();
    expect(screen.getByText("failing")).toBeInTheDocument();
  });

  it("gates controls by role", async () => {
    const a = renderAs("analyst", "u-analyst", <IntegrationsDashboard />, base);
    expect(await screen.findByRole("button", { name: "Sync now" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Disable" })).toBeNull();
    expect(screen.queryByText("Create a connector")).toBeNull();
    a.unmount();
    const v = renderAs("viewer", "u-viewer", <IntegrationsDashboard />, base);
    await screen.findByRole("row", { name: /okta-demo/ });
    expect(screen.queryByRole("button", { name: "Sync now" })).toBeNull();
    expect(screen.getByRole("button", { name: "Self-test" })).toBeInTheDocument();  // read-only
    v.unmount();
    renderAs("security_admin", "u-admin", <IntegrationsDashboard />, base);
    expect(await screen.findByRole("button", { name: "Disable" })).toBeInTheDocument();
    expect(screen.getByText("Create a connector")).toBeInTheDocument();
  });

  it("does not offer a sync for a disabled connector", async () => {
    renderAs("analyst", "u-analyst", <IntegrationsDashboard />, { ...base, "GET /connectors": [conn({ enabled: false, health: health({ status: "disabled", reason: "connector is disabled" }) })] });
    await screen.findByRole("row", { name: /okta-demo/ });
    expect(screen.queryByRole("button", { name: "Sync now" })).toBeNull();
  });

  it("reports a sync's real counts, and a failure verbatim", async () => {
    const user = userEvent.setup();
    let n = 0;
    const { calls } = renderAs("analyst", "u-analyst", <IntegrationsDashboard />, { ...base, "POST /connectors/c1/sync": () => json(n++ === 0 ? run() : run({ status: "failed", ingested: 0, fetched: 0, pages: 0, retries: 3, error_kind: "transient", error: "remote API error (HTTP 503)" }), 201) });
    await user.click(await screen.findByRole("button", { name: "Sync now" }));
    expect(await screen.findByText(/Sync completed for okta-demo: 2 page\(s\), 6 fetched, 4 ingested, 1 duplicate\(s\), 1 malformed event\(s\), 2 retries/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Sync now" }));
    expect(await screen.findByText(/Sync failed for okta-demo/)).toBeInTheDocument();
    expect(screen.getByText(/transient: remote API error \(HTTP 503\)/)).toBeInTheDocument();
    expect(calls.filter((c) => c.key === "POST /connectors/c1/sync")).toHaveLength(2);
  });

  it("shows self-test results with the synthetic caveat", async () => {
    const user = userEvent.setup();
    renderAs("viewer", "u-viewer", <IntegrationsDashboard />, { ...base, "POST /connectors/c1/self-test": { adapter: "okta_system_log", passed: true, note: "Runs against bundled SYNTHETIC fixtures; it proves the adapter matches its fixtures, not a live vendor API.", checks: [{ name: "a", passed: true, detail: "" }, { name: "b", passed: true, detail: "" }] } });
    await user.click(await screen.findByRole("button", { name: "Self-test" }));
    expect(await screen.findByText(/Self-test passed \(2\/2 checks\)/)).toBeInTheDocument();
    expect(screen.getByText(/not a live vendor API/)).toBeInTheDocument();
  });

  it("lists recent runs with their errors", async () => {
    const user = userEvent.setup();
    renderAs("viewer", "u-viewer", <IntegrationsDashboard />, { ...base, "GET /connectors/c1": { ...conn(), runs: [run({ status: "failed", error_kind: "auth", error: "authentication or authorization failed (HTTP 401)", ingested: 0 })] } });
    await user.click(await screen.findByRole("button", { name: "Runs" }));
    expect(await screen.findByText("auth: authentication or authorization failed (HTTP 401)")).toBeInTheDocument();
  });

  it("only allows live mode for adapters that have it, and never asks for a credential value", async () => {
    const user = userEvent.setup();
    const { calls } = renderAs("security_admin", "u-admin", <IntegrationsDashboard />, { ...base, "POST /connectors": () => json(conn({ id: "c2" }), 201) });
    await screen.findByText("Create a connector");
    await user.selectOptions(screen.getByLabelText("Adapter"), "defender_endpoint_alerts");
    expect(screen.getByRole("option", { name: "Live" })).toBeDisabled();
    expect(screen.getByText("This adapter has no live mode yet.")).toBeInTheDocument();
    await user.selectOptions(screen.getByLabelText("Adapter"), "okta_system_log");
    await user.selectOptions(screen.getByLabelText("Mode"), "live");
    expect(screen.getByText(/Never paste a credential here/)).toBeInTheDocument();
    expect(screen.queryByLabelText(/token|password|api key/i)).toBeNull();
    await user.type(screen.getByLabelText("Name"), "okta-live");
    await user.type(screen.getByLabelText("Base URL"), "https://acme.okta.com");
    await user.type(screen.getByLabelText("Secret reference"), "okta-prod");
    await user.click(screen.getByRole("button", { name: "Create connector" }));
    await waitFor(() => expect(calls.find((c) => c.key === "POST /connectors")?.body).toEqual({
      name: "okta-live", adapter: "okta_system_log", mode: "live", settings: { base_url: "https://acme.okta.com" }, secret_ref: "okta-prod" }));
  });

  it("reflects a server refusal when creating a connector", async () => {
    const user = userEvent.setup();
    renderAs("security_admin", "u-admin", <IntegrationsDashboard />, { ...base, "POST /connectors": () => json({ detail: "host is not in IC_CONNECTOR_ALLOWED_HOSTS; live connectors are default-deny" }, 422) });
    await screen.findByText("Create a connector");
    await user.selectOptions(screen.getByLabelText("Adapter"), "okta_system_log");
    await user.type(screen.getByLabelText("Name"), "okta-live");
    await user.selectOptions(screen.getByLabelText("Mode"), "live");
    await user.type(screen.getByLabelText("Base URL"), "https://evil.example.com");
    await user.type(screen.getByLabelText("Secret reference"), "okta-prod");
    await user.click(screen.getByRole("button", { name: "Create connector" }));
    expect(await screen.findByText(/422: host is not in IC_CONNECTOR_ALLOWED_HOSTS/)).toBeInTheDocument();
  });
});

describe("Telemetry events", () => {
  it("withholds raw telemetry from roles without access and does not even request it", async () => {
    const user = userEvent.setup();
    const { calls } = renderAs("viewer", "u-viewer", <IntegrationsDashboard />, base);
    await user.click(await screen.findByRole("tab", { name: "Telemetry events" }));
    expect(await screen.findByText(/Your role cannot read raw telemetry/)).toBeInTheDocument();
    expect(calls.some((c) => c.key.includes("/telemetry/events"))).toBe(false);
  });

  it("offers incident creation only for alerts, and links to the new incident (severity unassessed)", async () => {
    const user = userEvent.setup();
    const events = [ev(), ev({ id: "e2", alert: false, severity_hint: null, mitre_technique: null, summary: "User login to Okta", source_system: "okta" })];
    const { calls } = renderAs("analyst", "u-analyst", <IntegrationsDashboard />, { ...base, "GET /telemetry/events?limit=200": events,
      "POST /telemetry/events/e1/incident": () => json({ id: "inc-9", title: "defender: Suspicious credential dumping" }, 201) });
    await user.click(await screen.findByRole("tab", { name: "Telemetry events" }));
    expect(await screen.findByText("Suspicious credential dumping")).toBeInTheDocument();
    expect(screen.getAllByRole("button", { name: "Create incident" })).toHaveLength(1);  // the raw event has no button
    expect(screen.getByText("raw event")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Create incident" }));
    const link = await screen.findByRole("link", { name: "defender: Suspicious credential dumping" });
    expect(link).toHaveAttribute("href", "/incidents/inc-9");
    expect(screen.getByText(/severity not yet assessed/)).toBeInTheDocument();
    expect(calls.some((c) => c.key === "POST /telemetry/events/e1/incident")).toBe(true);
  });

  it("filters through the API", async () => {
    const user = userEvent.setup();
    const { calls } = renderAs("analyst", "u-analyst", <IntegrationsDashboard />, { ...base, "GET /telemetry/events?limit=200&alerts_only=true": [ev()] });
    await user.click(await screen.findByRole("tab", { name: "Telemetry events" }));
    await user.click(await screen.findByLabelText("Alerts only"));
    await waitFor(() => expect(calls.some((c) => c.key === "GET /telemetry/events?limit=200&alerts_only=true")).toBe(true));
    expect(await screen.findByText("Suspicious credential dumping")).toBeInTheDocument();
  });

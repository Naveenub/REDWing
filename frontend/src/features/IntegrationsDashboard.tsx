"use client";
import Link from "next/link";
import { useState, type FormEvent } from "react";
import { StatusBadge, SyntheticTag } from "@/components/badges";
import { Tabs } from "@/components/Tabs";
import { Alert, Button, Empty, ErrorBox, Field, inputCls, Loading, Section, Table, Td } from "@/components/ui";
import { post } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { fmtDuration, fmtTime, humanize } from "@/lib/format";
import { useAction, useFetch } from "@/lib/hooks";
import { can } from "@/lib/permissions";
import type { AdapterInfo, Connector, ConnectorDetail, SelfTest, SyncRunRec, TelemetryEventRec } from "@/lib/types";

export function IntegrationsDashboard() {
  return (
    <div className="space-y-4">
      <h1 className="text-xl font-semibold">Integrations</h1>
      <Alert kind="warn"><strong>No real security system is connected.</strong> Fixture-mode connectors replay SYNTHETIC recorded samples through the same parsing and normalization code a live connector uses. Only Okta has a live HTTP path, and it has been exercised only against a local test server. Live connectors are default-deny until the server lists their host.</Alert>
      <Tabs label="Integrations" tabs={[
        { id: "connectors", label: "Connectors", render: () => <ConnectorsTab /> },
        { id: "events", label: "Telemetry events", render: () => <EventsTab /> },
      ]} />
    </div>
  );
}

function ConnectorsTab() {
  const { user } = useAuth();
  const list = useFetch<Connector[]>("/connectors");
  const adapters = useFetch<AdapterInfo[]>("/connectors/adapters");
  const [selected, setSelected] = useState<string | null>(null);
  const [result, setResult] = useState<{ run?: SyncRunRec; test?: SelfTest; who: string } | null>(null);
  const { run, busy, error, notice } = useAction(list.reload);
  const [f, setF] = useState({ name: "", adapter: "", mode: "fixture", base_url: "", secret_ref: "" });
  if (list.loading || adapters.loading) return <Loading what="connectors" />;
  if (list.error) return <ErrorBox error={list.error} onRetry={list.reload} />;
  const role = user!.role;
  const info = (adapters.data ?? []).find((a) => a.name === f.adapter);
  const create = (e: FormEvent) => {
    e.preventDefault();
    void run(() => post("/connectors", { name: f.name, adapter: f.adapter, mode: f.mode, settings: f.mode === "live" ? { base_url: f.base_url } : {}, secret_ref: f.secret_ref || null }), "Connector created.")
      .then((ok) => ok && setF({ ...f, name: "", base_url: "", secret_ref: "" }));
  };
  return (
    <>
      {error && <Alert kind="error">{error}</Alert>}{notice && <Alert kind="success">{notice}</Alert>}
      {result?.run && (
        <Alert kind={result.run.status === "failed" ? "error" : result.run.status === "partial" ? "warn" : "success"}>
          Sync {result.run.status} for {result.who}: {result.run.pages} page(s), {result.run.fetched} fetched, {result.run.ingested} ingested, {result.run.duplicates} duplicate(s), {result.run.event_errors} malformed event(s), {result.run.retries} retr{result.run.retries === 1 ? "y" : "ies"}.
          {result.run.error && <> {result.run.error_kind}: {result.run.error}</>}
        </Alert>
      )}
      {result?.test && <Alert kind={result.test.passed ? "success" : "error"}>Self-test {result.test.passed ? "passed" : "FAILED"} ({result.test.checks.filter((c) => c.passed).length}/{result.test.checks.length} checks). {result.test.note}</Alert>}
      <Section title="Connectors">
        <Table caption="Connectors" head={["Connector", "Adapter", "Mode", "Health", "Last success", "Ingested", "Controls"]} empty="No connectors yet. An administrator can create one below.">
          {(list.data ?? []).map((c) => (
            <tr key={c.id}>
              <Td>{c.name}<div className="text-xs text-slate-600 dark:text-slate-400">source: {c.source_system}</div></Td>
              <Td>{humanize(c.adapter)}</Td>
              <Td>{c.simulated ? <span>fixture <SyntheticTag /></span> : "live"}</Td>
              <Td><StatusBadge value={c.health.status} />
                <div className="max-w-xs text-xs">{c.health.reason}</div>
                {c.health.registry_hint && <div className="max-w-xs text-xs font-medium">{c.health.registry_hint}</div>}</Td>
              <Td>{fmtTime(c.health.last_success_at)}</Td><Td>{c.total_ingested}</Td>
              <Td><div className="flex flex-wrap gap-1">
                {can(role, "connector.sync") && c.enabled && <Button variant="primary" busy={busy} onClick={() => run(async () => setResult({ run: await post<SyncRunRec>(`/connectors/${c.id}/sync`), who: c.name }))}>Sync now</Button>}
                <Button busy={busy} onClick={() => run(async () => setResult({ test: await post<SelfTest>(`/connectors/${c.id}/self-test`), who: c.name }))}>Self-test</Button>
                {can(role, "connector.manage") && <Button busy={busy} onClick={() => run(() => post(`/connectors/${c.id}/enabled`, { enabled: !c.enabled }), c.enabled ? "Connector disabled." : "Connector enabled.")}>{c.enabled ? "Disable" : "Enable"}</Button>}
                <Button aria-expanded={selected === c.id} onClick={() => setSelected(selected === c.id ? null : c.id)}>{selected === c.id ? "Hide runs" : "Runs"}</Button>
              </div></Td>
            </tr>
          ))}
        </Table>
      </Section>
      {selected && <Runs id={selected} />}
      <Section title="Available adapters">
        <Table caption="Adapters" head={["Adapter", "Kind", "Live mode", "Produces alerts", "Notes"]}>
          {(adapters.data ?? []).map((a) => (
            <tr key={a.name}><Td>{humanize(a.name)}</Td><Td>{a.kind}</Td><Td>{a.live_supported ? "implemented (unverified against a real tenant)" : "not implemented"}</Td><Td>{a.produces_alerts ? "yes" : "no"}</Td><Td className="max-w-md">{a.schema_note}</Td></tr>
          ))}
        </Table>
      </Section>
      {can(role, "connector.manage") && (
        <Section title="Create a connector">
          <form onSubmit={create} className="grid gap-3 md:grid-cols-3">
            <Field label="Name">{(id) => <input id={id} className={inputCls} required minLength={3} value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} />}</Field>
            <Field label="Adapter">{(id) => (
              <select id={id} className={inputCls} required value={f.adapter} onChange={(e) => setF({ ...f, adapter: e.target.value, mode: "fixture" })}>
                <option value="">Select…</option>{(adapters.data ?? []).map((a) => <option key={a.name} value={a.name}>{humanize(a.name)}</option>)}
              </select>)}</Field>
            <Field label="Mode" hint={info && !info.live_supported ? "This adapter has no live mode yet." : undefined}>{(id) => (
              <select id={id} className={inputCls} value={f.mode} onChange={(e) => setF({ ...f, mode: e.target.value })}>
                <option value="fixture">Fixture (SIMULATED, synthetic samples)</option>
                <option value="live" disabled={!info?.live_supported}>Live</option>
              </select>)}</Field>
            {f.mode === "live" && (<>
              <Field label="Base URL" hint="https only; the host must be in the server's IC_CONNECTOR_ALLOWED_HOSTS.">{(id) => <input id={id} className={inputCls} required value={f.base_url} onChange={(e) => setF({ ...f, base_url: e.target.value })} />}</Field>
              <Field label="Secret reference" hint="A name only. Set the credential on the server as REDWING_SECRET_<NAME>. Never paste a credential here.">{(id) => <input id={id} className={inputCls} required pattern="[A-Za-z0-9_.\-]{1,64}" value={f.secret_ref} onChange={(e) => setF({ ...f, secret_ref: e.target.value })} />}</Field>
            </>)}
            <div className="flex items-end md:col-span-3"><Button type="submit" variant="primary" busy={busy}>Create connector</Button></div>
          </form>
        </Section>
      )}
    </>
  );
}

function Runs({ id }: { id: string }) {
  const { data, error, loading, reload } = useFetch<ConnectorDetail>(`/connectors/${id}`);
  if (loading) return <Loading what="runs" />;
  if (error) return <ErrorBox error={error} onRetry={reload} />;
  return (
    <Section title={`Recent sync runs: ${data?.name}`}>
      <Table caption="Sync runs" head={["Started", "Status", "Pages", "Fetched", "Ingested", "Duplicates", "Malformed", "Retries", "Waited", "Error"]} empty="No sync has run yet.">
        {(data?.runs ?? []).map((r) => (
          <tr key={r.id}>
            <Td>{fmtTime(r.started_at)}</Td><Td><StatusBadge value={r.status} /></Td><Td>{r.pages}</Td><Td>{r.fetched}</Td><Td>{r.ingested}</Td><Td>{r.duplicates}</Td>
            <Td>{r.event_errors}</Td><Td>{r.retries}</Td><Td>{fmtDuration(r.waited_ms / 1000)}</Td><Td>{r.error ? `${r.error_kind}: ${r.error}` : "none"}</Td>
          </tr>
        ))}
      </Table>
    </Section>
  );
}

function EventsTab() {
  const { user } = useAuth();
  const role = user!.role;
  const [alertsOnly, setAlertsOnly] = useState(false);
  const [q, setQ] = useState("");
  const allowed = can(role, "telemetry.read");
  const qs = new URLSearchParams({ limit: "200", ...(alertsOnly ? { alerts_only: "true" } : {}), ...(q ? { q } : {}) }).toString();
  const { data, error, loading, reload } = useFetch<TelemetryEventRec[]>(allowed ? `/telemetry/events?${qs}` : null);
  const [created, setCreated] = useState<{ id: string; title: string } | null>(null);
  const { run, busy, error: actErr } = useAction();
  if (!allowed) return <Alert kind="info">Your role cannot read raw telemetry. Connector health and sync history remain visible on the Connectors tab.</Alert>;
  return (
    <>
      {actErr && <Alert kind="error">{actErr}</Alert>}
      {created && <Alert kind="success">Incident created from the alert (severity not yet assessed): <Link className="underline" href={`/incidents/${created.id}`}>{created.title}</Link></Alert>}
      <Section title="Ingested telemetry">
        <div className="mb-3 flex flex-wrap items-end gap-3">
          <Field label="Search summary, type or entity">{(id) => <input id={id} className={inputCls} value={q} onChange={(e) => setQ(e.target.value)} />}</Field>
          <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={alertsOnly} onChange={(e) => setAlertsOnly(e.target.checked)} /> Alerts only</label>
        </div>
        {error ? <ErrorBox error={error} onRetry={reload} /> : loading && !data ? <Loading what="events" /> : (
          <Table caption="Telemetry events" head={["Event time", "Source", "Type", "Entity", "Summary", "Technique", "Kind", ""]} empty="No telemetry matches. Run a sync on the Connectors tab.">
            {(data ?? []).map((e) => (
              <tr key={e.id}>
                <Td>{fmtTime(e.event_ts)}</Td><Td>{e.source_system}</Td><Td>{e.event_type}</Td><Td>{e.entity}</Td><Td className="max-w-sm">{e.summary}</Td><Td>{e.mitre_technique ?? "none"}</Td>
                <Td>{e.alert ? <strong>ALERT{e.severity_hint ? ` (${e.severity_hint})` : ""}</strong> : "raw event"} {e.synthetic && <SyntheticTag />}</Td>
                <Td>{e.alert && can(role, "incident.create") && (
                  <Button busy={busy} onClick={() => run(async () => { const i = await post<{ id: string; title: string }>(`/telemetry/events/${e.id}/incident`); setCreated({ id: i.id, title: i.title }); })}>Create incident</Button>)}</Td>
              </tr>
            ))}
          </Table>
        )}
        {(data ?? []).length === 200 && <Empty>Showing the newest 200 events; narrow the search to see others.</Empty>}
      </Section>
    </>
  );
}

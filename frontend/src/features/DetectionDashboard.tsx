"use client";
import { useState, type FormEvent } from "react";
import { StatusBadge } from "@/components/badges";
import { Tabs } from "@/components/Tabs";
import { Alert, Button, Empty, ErrorBox, Field, inputCls, Loading, Section, Table, Td } from "@/components/ui";
import { api, post } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { humanize, pct } from "@/lib/format";
import { useAction, useFetch } from "@/lib/hooks";
import { can } from "@/lib/permissions";
import type { Coverage, Recommendation, RuleDetail, RuleRow, TelemetryRec, TestSuggestions } from "@/lib/types";

const DOMAINS = ["identity", "endpoint", "cloud", "network", "kubernetes", "data_protection", "application_security", "cicd"];

export function DetectionDashboard() {
  return (
    <div className="space-y-4">
      <h1 className="text-xl font-semibold">Detection engineering</h1>
      <Alert kind="info">A rule counts as validated only after its synthetic positive and negative tests have run and passed against its current version. Parsing a rule proves nothing. Only Sigma rules (a safe subset) can be tested in this release; other formats are inventoried but can never be validated here.</Alert>
      <Tabs label="Detection engineering" tabs={[
        { id: "coverage", label: "Coverage matrix", render: () => <CoverageTab /> },
        { id: "rules", label: "Rules", render: () => <RulesTab /> },
        { id: "telemetry", label: "Telemetry", render: () => <TelemetryTab /> },
        { id: "recs", label: "Recommendations", render: () => <RecsTab /> },
      ]} />
    </div>
  );
}

function CoverageTab() {
  const { data, error, loading, reload } = useFetch<Coverage>("/detection/coverage");
  if (loading) return <Loading what="coverage" />;
  if (error) return <ErrorBox error={error} onRetry={reload} />;
  if (!data) return null;
  return (
    <>
      <Alert kind="info">{data.note}</Alert>
      <Section title="Coverage by domain">
        <Table caption="Detection coverage by domain" head={["Domain", "Rules", "Validated", "Failed / stale", "Not yet validated", "Untestable", "Telemetry active / degraded / absent", "Declared techniques", "Effective techniques", "Gaps"]}>
          {data.matrix.map((m) => (
            <tr key={m.domain}>
              <Td>{humanize(m.domain)}</Td><Td>{m.rules}</Td><Td>{m.validated}</Td><Td>{m.failed_or_stale}</Td><Td>{m.unvalidated_or_incomplete}</Td><Td>{m.untestable}</Td>
              <Td>{m.telemetry.active} / {m.telemetry.degraded} / {m.telemetry.absent}</Td>
              <Td>{m.declared_techniques.length}</Td><Td>{m.effective_techniques.length}</Td><Td>{m.gaps}</Td>
            </tr>
          ))}
        </Table>
      </Section>
      <Section title="Detection gaps">
        <Table caption="Detection gaps" head={["Technique", "Domain", "Origin", "Priority", "Why it is not effectively covered"]} empty="No gaps against recorded targets or techniques observed in incidents.">
          {data.gaps.map((g) => (
            <tr key={`${g.domain}-${g.technique}`}>
              <Td>{g.technique}</Td><Td>{humanize(g.domain)}</Td><Td>{humanize(g.origin.replace("+", " and "))}{g.incidents.length ? ` (${g.incidents.length} incident${g.incidents.length > 1 ? "s" : ""})` : ""}</Td>
              <Td>P{g.priority}</Td><Td>{g.reasons.join("; ")}</Td>
            </tr>
          ))}
        </Table>
      </Section>
    </>
  );
}

function RulesTab() {
  const { user } = useAuth();
  const { data, error, loading, reload } = useFetch<RuleRow[]>("/detection/rules");
  const [open, setOpen] = useState<string | null>(null);
  const [form, setForm] = useState({ name: "", format: "sigma", domain: "identity", content: "", sources: "" });
  const { run, busy, error: actErr, notice } = useAction(reload);
  if (loading) return <Loading what="rules" />;
  if (error) return <ErrorBox error={error} onRetry={reload} />;
  const role = user!.role;
  const create = (e: FormEvent) => {
    e.preventDefault();
    void run(() => post("/detection/rules", { name: form.name, format: form.format, domain: form.domain, content: form.content,
      metadata: { telemetry_sources: form.sources.split(",").map((s) => s.trim()).filter(Boolean) } }), "Rule created as an unvalidated draft.")
      .then((ok) => ok && setForm({ ...form, name: "", content: "" }));
  };
  return (
    <>
      {actErr && <Alert kind="error">{actErr}</Alert>}{notice && <Alert kind="success">{notice}</Alert>}
      <Section title="Rule inventory">
        <Table caption="Detection rules" head={["Rule", "Format", "Domain", "Version", "Validation", "Tests (+/−)", "Alert quality", "Techniques", ""]} empty="No rules yet.">
          {(data ?? []).map((r) => (
            <tr key={r.id}>
              <Td>{r.name}</Td><Td>{r.format}</Td><Td>{humanize(r.domain)}</Td><Td>v{r.version}</Td>
              <Td><StatusBadge value={r.validation.status === "validated" ? "verified" : r.validation.status === "failed" ? "failed" : r.validation.status === "untestable" ? "blocked" : "pending"} /> <span title={r.validation.reason}>{r.validation.status}</span></Td>
              <Td>{r.tests.positive}/{r.tests.negative}</Td>
              <Td>{r.feedback.insufficient_data ? `insufficient data (${r.feedback.decided} decided)` : `FP rate ${pct(r.feedback.false_positive_rate)} over ${r.feedback.decided}`}</Td>
              <Td>{r.mitre.join(", ") || "none"}</Td>
              <Td><Button onClick={() => setOpen(open === r.id ? null : r.id)} aria-expanded={open === r.id}>{open === r.id ? "Hide" : "Details"}</Button></Td>
            </tr>
          ))}
        </Table>
      </Section>
      {open && <RuleDetailPanel id={open} onChanged={reload} />}
      {can(role, "detection.write") && (
        <Section title="Create a rule (draft)">
          <form onSubmit={create} className="grid gap-3 md:grid-cols-3">
            <Field label="Name">{(id) => <input id={id} className={inputCls} required minLength={3} value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} />}</Field>
            <Field label="Format">{(id) => <select id={id} className={inputCls} value={form.format} onChange={(e) => setForm({ ...form, format: e.target.value })}>{["sigma", "yara", "siem_query", "cloud_native"].map((f) => <option key={f}>{f}</option>)}</select>}</Field>
            <Field label="Domain">{(id) => <select id={id} className={inputCls} value={form.domain} onChange={(e) => setForm({ ...form, domain: e.target.value })}>{DOMAINS.map((d) => <option key={d} value={d}>{humanize(d)}</option>)}</select>}</Field>
            <div className="md:col-span-3"><Field label="Rule content">{(id) => <textarea id={id} rows={8} className={`${inputCls} font-mono`} required value={form.content} onChange={(e) => setForm({ ...form, content: e.target.value })} />}</Field></div>
            <div className="md:col-span-2"><Field label="Telemetry sources (comma separated)" hint="Effective coverage needs every listed source to be marked active.">{(id) => <input id={id} className={inputCls} value={form.sources} onChange={(e) => setForm({ ...form, sources: e.target.value })} />}</Field></div>
            <div className="flex items-end"><Button type="submit" variant="primary" busy={busy}>Create rule</Button></div>
          </form>
        </Section>
      )}
    </>
  );
}

function RuleDetailPanel({ id, onChanged }: { id: string; onChanged: () => void }) {
  const { user } = useAuth();
  const { data, error, loading, reload } = useFetch<RuleDetail>(`/detection/rules/${id}`);
  const [sugg, setSugg] = useState<TestSuggestions | null>(null);
  const done = () => { reload(); onChanged(); };
  const { run, busy, error: actErr, notice } = useAction(done);
  if (loading && !data) return <Loading what="rule" />;
  if (error) return <ErrorBox error={error} onRetry={reload} />;
  if (!data) return null;
  const role = user!.role;
  const lastRun = data.runs[0];
  return (
    <Section title={`${data.name}: v${data.version} (${data.validation.status})`}>
      {actErr && <Alert kind="error">{actErr}</Alert>}{notice && <Alert kind="success">{notice}</Alert>}
      <p className="mb-2 text-sm">{data.validation.reason}</p>
      <div className="mb-3 flex flex-wrap gap-2">
        {can(role, "detection.run_tests") && <Button variant="primary" busy={busy} onClick={() => run(() => post(`/detection/rules/${id}/runs`, {}), "Tests executed.")}>Run tests</Button>}
        {can(role, "detection.write") && data.format === "sigma" && <Button onClick={() => run(async () => setSugg(await api<TestSuggestions>(`/detection/rules/${id}/test-suggestions`)))}>Suggest synthetic tests</Button>}
      </div>
      {sugg && (
        <div className="mb-3 space-y-2 rounded border border-slate-300 p-3 text-sm dark:border-slate-700" aria-label="Suggested tests">
          <p className="font-medium">Suggested events (each verified by the evaluator; nothing is saved until you add it)</p>
          {sugg.notes.map((n) => <Alert key={n} kind="warn">{n}</Alert>)}
          {(["positive", "negative"] as const).flatMap((k) => sugg[k].map((ev, i) => (
            <div key={`${k}-${i}`} className="flex flex-wrap items-center gap-2">
              <code className="text-xs">{k}: {JSON.stringify(ev)}</code>
              {can(role, "detection.write") && <Button busy={busy} onClick={() => run(() => post(`/detection/rules/${id}/tests`, { name: `generated ${k} ${i + 1}`, kind: k, event: ev }), "Test added.")}>Add as {k} test</Button>}
            </div>
          )))}
        </div>
      )}
      <h3 className="mt-2 font-medium">Tests</h3>
      <Table caption="Tests" head={["Name", "Kind", "Event"]} empty="No tests yet. A rule needs at least one positive and one negative test to be validated.">
        {data.tests.map((t) => <tr key={t.id}><Td>{t.name}</Td><Td>{t.kind}</Td><Td><code className="text-xs">{JSON.stringify(t.event)}</code></Td></tr>)}
      </Table>
      <h3 className="mt-4 font-medium">Latest run</h3>
      {lastRun ? (
        <>
          <p className="text-sm">v{lastRun.version}: {lastRun.passed ? "all tests passed" : "failures"}{lastRun.regressions.length > 0 && ` · REGRESSION: ${lastRun.regressions.map((r) => `${r.name} passed in v${r.previous_version}`).join("; ")}`}</p>
          <Table caption="Latest test results" head={["Test", "Kind", "Result"]}>
            {lastRun.results.map((r) => <tr key={r.name  r.kind}><Td>{r.name}</Td><Td>{r.kind}</Td><Td>{r.passed ? "passed" : `FAILED${r.error ? `: ${r.error}` : ""}`}</Td></tr>)}
          </Table>
        </>
      ) : <Empty>Never run.</Empty>}
      <h3 className="mt-4 font-medium">Versions</h3>
      <Table caption="Versions" head={["Version", "Engine", "Change"]}>
        {data.versions.map((v) => <tr key={v.version}><Td>v{v.version}</Td><Td>{humanize(v.engine_support)}</Td><Td>{v.change_note || "initial"}</Td></tr>)}
      </Table>
    </Section>
  );
}

function TelemetryTab() {
  const { user } = useAuth();
  const { data, error, loading, reload } = useFetch<TelemetryRec[]>("/detection/telemetry");
  const { run, busy, error: actErr, notice } = useAction(reload);
  const [f, setF] = useState({ name: "", domain: "identity", status: "active" });
  if (loading) return <Loading what="telemetry sources" />;
  if (error) return <ErrorBox error={error} onRetry={reload} />;
  const can_ = can(user?.role, "detection.telemetry");
  return (
    <>
      {actErr && <Alert kind="error">{actErr}</Alert>}{notice && <Alert kind="success">{notice}</Alert>}
      <Section title="Telemetry sources">
        <Table caption="Telemetry sources" head={["Source", "Domain", "Status (asserted by a person)", "Seen in incident evidence", "Last observed"]} empty="No telemetry sources registered; every rule that names a source will show it as 'not registered'.">
          {(data ?? []).map((t) => (
            <tr key={t.id}>
              <Td>{t.name}</Td><Td>{humanize(t.domain)}</Td>
              <Td>{can_ ? (
                <select aria-label={`Status of ${t.name}`} className={inputCls} value={t.status} disabled={busy}
                  onChange={(e) => run(() => post("/detection/telemetry", { name: t.name, domain: t.domain, status: e.target.value }), `${t.name} marked ${e.target.value}.`)}>
                  {["active", "degraded", "absent"].map((s) => <option key={s}>{s}</option>)}
                </select>) : t.status}</Td>
              <Td>{t.observed_incident_events} event(s)</Td><Td>{t.last_observed_event ?? "never"}</Td>
            </tr>
          ))}
        </Table>
      </Section>
      {can_ && (
        <Section title="Register a source">
          <form className="grid gap-3 md:grid-cols-4" onSubmit={(e) => { e.preventDefault(); void run(() => post("/detection/telemetry", f), "Source registered."); }}>
            <Field label="Name">{(id) => <input id={id} className={inputCls} required value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} />}</Field>
            <Field label="Domain">{(id) => <select id={id} className={inputCls} value={f.domain} onChange={(e) => setF({ ...f, domain: e.target.value })}>{DOMAINS.map((d) => <option key={d} value={d}>{humanize(d)}</option>)}</select>}</Field>
            <Field label="Status">{(id) => <select id={id} className={inputCls} value={f.status} onChange={(e) => setF({ ...f, status: e.target.value })}>{["active", "degraded", "absent"].map((s) => <option key={s}>{s}</option>)}</select>}</Field>
            <div className="flex items-end"><Button type="submit" variant="primary" busy={busy}>Register</Button></div>
          </form>
        </Section>
      )}
    </>
  );
}

function RecsTab() {
  const { data, error, loading, reload } = useFetch<Recommendation[]>("/detection/recommendations");
  if (loading) return <Loading what="recommendations" />;
  if (error) return <ErrorBox error={error} onRetry={reload} />;
  return (
    <Section title="Improvement recommendations (computed from recorded gaps, tests, feedback and missed detections)">
      <Table caption="Recommendations" head={["Priority", "Type", "Recommendation", "Why"]} empty="Nothing to recommend from the current records.">
        {(data ?? []).map((r) => <tr key={r.type + r.title}><Td>P{r.priority_hint}</Td><Td>{humanize(r.type)}</Td><Td>{r.title}</Td><Td>{r.reason}</Td></tr>)}
      </Table>
    </Section>
  );
}

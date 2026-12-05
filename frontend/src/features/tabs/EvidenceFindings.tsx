"use client";
import { useState, type FormEvent } from "react";
import { StatusBadge } from "@/components/badges";
import { Alert, Button, ErrorBox, Field, inputCls, Loading, Section, Table, Td } from "@/components/ui";
import { post, api } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { fmtTime, shortId } from "@/lib/format";
import { useAction, useFetch } from "@/lib/hooks";
import { can } from "@/lib/permissions";
import type { Evidence, Finding } from "@/lib/types";
import type { TabProps } from "./shared";

export function EvidenceTab({ iid }: TabProps) {
  const { data, error, loading, reload } = useFetch<Evidence[]>(`/incidents/${iid}/evidence`);
  const [result, setResult] = useState<{ ok: boolean; checked: number; mismatched_evidence_ids: string[] } | null>(null);
  const { run, busy, error: actErr } = useAction();
  if (loading) return <Loading what="evidence" />;
  if (error) return <ErrorBox error={error} onRetry={reload} />;
  return (
    <Section title="Evidence" actions={
      <Button busy={busy} onClick={() => run(async () => setResult(await api(`/incidents/${iid}/evidence/verify`)))}>Verify integrity</Button>}>
      {actErr && <Alert kind="error">{actErr}</Alert>}
      {result && (result.ok
        ? <Alert kind="success">All {result.checked} evidence records match their ingestion hash.</Alert>
        : <Alert kind="error">Integrity mismatch on {result.mismatched_evidence_ids.length} record(s): {result.mismatched_evidence_ids.map(shortId).join(", ")}</Alert>)}
      <Table caption="Evidence" head={["Event time", "Source", "Type", "Entity", "SHA-256", "Data"]} empty="No evidence recorded.">
        {(data ?? []).map((e) => (
          <tr key={e.id}>
            <Td>{fmtTime(e.event_ts)}</Td><Td>{e.source_system}/{e.source_event_id}</Td><Td>{e.event_type}</Td><Td>{e.affected_entity}</Td>
            <Td><code title={e.raw_sha256}>{e.raw_sha256.slice(0, 12)}…</code></Td><Td>{e.synthetic ? "SYNTHETIC" : "recorded"}</Td>
          </tr>
        ))}
      </Table>
      <p className="mt-2 text-xs">Evidence is append-only. Original payloads are never edited; ingestion is performed by connectors and analysts through the API.</p>
    </Section>
  );
}

const KINDS = ["hypothesis", "unknown", "contradictory", "corroborated", "confirmed"];

export function FindingsTab({ iid }: TabProps) {
  const { user } = useAuth();
  const f = useFetch<Finding[]>(`/incidents/${iid}/findings`);
  const e = useFetch<Evidence[]>(`/incidents/${iid}/evidence`);
  const { run, busy, error, notice } = useAction(f.reload);
  const [kind, setKind] = useState("hypothesis");
  const [statement, setStatement] = useState("");
  const [picked, setPicked] = useState<string[]>([]);
  const [unknowns, setUnknowns] = useState("");
  if (f.loading) return <Loading what="findings" />;
  if (f.error) return <ErrorBox error={f.error} onRetry={f.reload} />;
  const submit = (ev: FormEvent) => {
    ev.preventDefault();
    void run(() => post(`/incidents/${iid}/findings`, { kind, statement, evidence_ids: picked, unknowns: unknowns.split("\n").map((s) => s.trim()).filter(Boolean) }), "Finding recorded.")
      .then((ok) => { if (ok) { setStatement(""); setPicked([]); setUnknowns(""); } });
  };
  return (
    <>
      <Section title="Findings and hypotheses">
        <Table caption="Findings" head={["Kind", "Statement", "Evidence", "Unknowns"]} empty="No findings recorded.">
          {(f.data ?? []).map((x) => (
            <tr key={x.id}><Td><StatusBadge value={x.kind} /></Td><Td>{x.statement}</Td><Td>{x.evidence_ids.length}</Td><Td>{x.unknowns.join("; ") || "none stated"}</Td></tr>
          ))}
        </Table>
      </Section>
      {can(user?.role, "finding.add") && (
        <Section title="Record a finding">
          {error && <Alert kind="error">{error}</Alert>}
          {notice && <Alert kind="success">{notice}</Alert>}
          <form onSubmit={submit} className="space-y-3">
            <Field label="Kind" hint="Confirmed and corroborated findings must cite evidence (corroborated needs two sources). Agents cannot assert confirmed.">{(id) => (
              <select id={id} className={inputCls} value={kind} onChange={(x) => setKind(x.target.value)}>{KINDS.map((k) => <option key={k}>{k}</option>)}</select>)}</Field>
            <Field label="Statement">{(id) => <textarea id={id} className={inputCls} required minLength={3} value={statement} onChange={(x) => setStatement(x.target.value)} />}</Field>
            <fieldset className="space-y-1">
              <legend className="text-sm font-medium">Supporting evidence</legend>
              {(e.data ?? []).map((ev) => (
                <label key={ev.id} className="flex items-center gap-2 text-sm">
                  <input type="checkbox" checked={picked.includes(ev.id)} onChange={(x) => setPicked(x.target.checked ? [...picked, ev.id] : picked.filter((i) => i !== ev.id))} />
                  {ev.source_system}: {ev.event_type} on {ev.affected_entity}
                </label>
              ))}
            </fieldset>
            <Field label="Unknowns (one per line)">{(id) => <textarea id={id} className={inputCls} value={unknowns} onChange={(x) => setUnknowns(x.target.value)} />}</Field>
            <Button type="submit" variant="primary" busy={busy}>Record finding</Button>
          </form>
        </Section>
      )}
    </>
  );
}

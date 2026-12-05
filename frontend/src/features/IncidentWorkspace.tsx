"use client";
import { useParams } from "next/navigation";
import { useState, type FormEvent } from "react";
import { SeverityBadge, StageBadge, SyntheticTag } from "@/components/badges";
import { Tabs } from "@/components/Tabs";
import { Alert, Button, Empty, ErrorBox, Field, inputCls, Loading, Section, Table, Td } from "@/components/ui";
import { useAuth } from "@/lib/auth";
import { fmtTime, humanize } from "@/lib/format";
import { useAction, useFetch, useUsers } from "@/lib/hooks";
import { post } from "@/lib/api";
import { analystStages, can, closureChecks, nextStages } from "@/lib/permissions";
import type { ActionItem, Evidence, Incident, Transition } from "@/lib/types";
import { Containment } from "./tabs/Containment";
import { Decisions, Handoffs, Workstreams } from "./tabs/Coordination";
import { EvidenceTab, FindingsTab } from "./tabs/EvidenceFindings";
import { Learning } from "./tabs/Learning";
import { PostIncident } from "./tabs/PostIncident";
import { RemediationTab } from "./tabs/Remediation";
import { ReportsTab } from "./tabs/ReportsTab";
import { mayAdvance, type TabProps } from "./tabs/shared";

export function IncidentWorkspace() {
  const { id } = useParams<{ id: string }>();
  const { data: incident, error, loading, reload } = useFetch<Incident>(`/incidents/${id}`);
  const { name } = useUsers();
  if (loading && !incident) return <Loading what="incident" />;
  if (error) return <ErrorBox error={error.status === 404 ? "Incident not found (or not in your organization)." : error} onRetry={reload} />;
  if (!incident) return null;
  const p: TabProps = { iid: id, incident, reloadIncident: reload };
  return (
    <div className="space-y-4">
      <header className="space-y-2">
        <h1 className="text-xl font-semibold">{incident.title}</h1>
        <p className="flex flex-wrap items-center gap-2 text-sm">
          <SeverityBadge severity={incident.severity} /> <StageBadge stage={incident.stage} />
          {incident.synthetic && <SyntheticTag />}
          <span>Commander: <strong data-testid="commander">{name(incident.commander_id)}</strong></span>
        </p>
      </header>
      <Tabs label="Incident workspace" tabs={[
        { id: "overview", label: "Overview", render: () => <Overview {...p} /> },
        { id: "timeline", label: "Timeline", render: () => <Timeline {...p} /> },
        { id: "evidence", label: "Evidence", render: () => <EvidenceTab {...p} /> },
        { id: "findings", label: "Findings", render: () => <FindingsTab {...p} /> },
        { id: "work", label: "Workstreams", render: () => <Workstreams {...p} /> },
        { id: "decisions", label: "Decisions", render: () => <Decisions {...p} /> },
        { id: "containment", label: "Containment", render: () => <Containment {...p} /> },
        { id: "remediation", label: "Remediation", render: () => <RemediationTab {...p} /> },
        { id: "post", label: "Post-incident", render: () => <PostIncident {...p} /> },
        { id: "handoffs", label: "Handoffs", render: () => <Handoffs {...p} /> },
        { id: "reports", label: "Reports", render: () => <ReportsTab {...p} /> },
        { id: "learning", label: "Lessons", render: () => <Learning {...p} /> },
      ]} />
    </div>
  );
}

const FACTORS = ["business_impact", "data_sensitivity", "scope", "privilege_level", "threat_activity", "operational_disruption", "continued_compromise_potential"] as const;

function Overview({ iid, incident, reloadIncident }: TabProps) {
  const { user } = useAuth();
  const { users, name } = useUsers();
  const { run, busy, error, notice } = useAction(reloadIncident);
  const [reason, setReason] = useState("");
  const [factors, setFactors] = useState<Record<string, number>>(Object.fromEntries(FACTORS.map((f) => [f, 0])));
  const [commander, setCommander] = useState("");
  const rationale = incident.severity_rationale;
  const role = user!.role;

  const assess = (e: FormEvent) => { e.preventDefault(); void run(() => post(`/incidents/${iid}/severity`, { inputs: { ...factors, evidence_confidence: 0.5 } }), "Severity assessed."); };

  return (
    <>
      {error && <Alert kind="error">{error}</Alert>}
      {notice && <Alert kind="success">{notice}</Alert>}
      <Section title="Severity and ownership">
        <dl className="grid gap-2 text-sm md:grid-cols-2">
          <div><dt className="font-medium">Category</dt><dd>{incident.category}</dd></div>
          <div><dt className="font-medium">Commander</dt><dd>{name(incident.commander_id)}</dd></div>
          <div><dt className="font-medium">Severity rationale</dt>
            <dd>{rationale.score != null ? `score ${rationale.score} of ${rationale.max_score}` : "not assessed"}
              {rationale.floors_applied?.length ? `; floors: ${rationale.floors_applied.join("; ")}` : ""}
              {rationale.override ? `; human override: ${rationale.override.reason}` : ""}</dd></div>
        </dl>
        {!incident.commander_id && can(role, "incident.assign_commander") && (
          <div className="mt-3 flex flex-wrap items-end gap-2">
            <Field label="Assign commander">{(fid) => (
              <select id={fid} className={inputCls} value={commander} onChange={(e) => setCommander(e.target.value)}>
                <option value="">Select a commander…</option>
                {users.filter((u) => ["incident_commander", "security_admin"].includes(u.role)).map((u) => <option key={u.id} value={u.id}>{u.email}</option>)}
              </select>)}</Field>
            <Button variant="primary" busy={busy} disabled={!commander} onClick={() => run(() => post(`/incidents/${iid}/commander`, { commander_id: commander }), "Commander assigned.")}>Assign</Button>
          </div>
        )}
      </Section>

      <Section title="Lifecycle">
        <p className="mb-2 text-sm">Current stage: <StageBadge stage={incident.stage} /></p>
        {nextStages(incident.stage).length === 0 ? <Empty>No further stages.</Empty> : (
          <div className="space-y-2">
            <Field label="Reason (required for dismissal; recorded in the audit trail)">{(fid) => <input id={fid} className={inputCls} value={reason} onChange={(e) => setReason(e.target.value)} />}</Field>
            <div className="flex flex-wrap gap-2">
              {nextStages(incident.stage).map((to) => {
                const ok = mayAdvance(user!, incident, to, analystStages);
                return (
                  <Button key={to} variant="primary" busy={busy} disabled={!ok} title={ok ? undefined : "Only the assigned commander or an admin may advance this stage"}
                    onClick={() => run(() => post(`/incidents/${iid}/transition`, { to, reason }), `Moved to ${humanize(to)}.`)}>
                    Move to {humanize(to)}
                  </Button>
                );
              })}
            </div>
            <p className="text-xs text-slate-600 dark:text-slate-400">The server enforces guards: declaration needs a commander and severity; containing needs an approved action; closure needs the full checklist, an inspection, and no unowned critical actions.</p>
          </div>
        )}
      </Section>

      <Section title="Closure checklist">
        <ul className="space-y-1 text-sm">
          {closureChecks.map((k) => (
            <li key={k}><label className="flex items-center gap-2">
              <input type="checkbox" checked={!!incident.closure_checklist[k]} disabled={!can(role, "closure.check") || busy}
                onChange={(e) => run(() => post(`/incidents/${iid}/closure-checks`, { key: k, value: e.target.checked }))} />
              {humanize(k)}
            </label></li>
          ))}
        </ul>
      </Section>

      {can(role, "incident.severity") && (
        <Section title="Assess severity">
          <form onSubmit={assess} className="grid gap-3 md:grid-cols-3">
            {FACTORS.map((f) => (
              <Field key={f} label={humanize(f)}>{(fid) => (
                <select id={fid} className={inputCls} value={factors[f]} onChange={(e) => setFactors({ ...factors, [f]: Number(e.target.value) })}>
                  {[0, 1, 2, 3].map((n) => <option key={n} value={n}>{n}</option>)}
                </select>)}</Field>
            ))}
            <div className="md:col-span-3"><Button type="submit" variant="primary" busy={busy}>Assess</Button>
              <span className="ml-2 text-xs">Severity never lowers automatically; lowering is a recorded human override.</span></div>
          </form>
        </Section>
      )}
    </>
  );
}

function Timeline({ iid }: TabProps) {
  const t = useFetch<Transition[]>(`/incidents/${iid}/transitions`);
  const e = useFetch<Evidence[]>(`/incidents/${iid}/evidence`);
  const a = useFetch<ActionItem[]>(`/incidents/${iid}/actions`);
  const { name } = useUsers();
  if (t.loading || e.loading || a.loading) return <Loading what="timeline" />;
  const err = t.error ?? e.error ?? a.error;
  if (err) return <ErrorBox error={err} />;
  const rows = [
    ...(t.data ?? []).map((x) => ({ at: x.at, kind: "Stage change", text: `${humanize(x.from_stage)} → ${humanize(x.to_stage)} by ${name(x.actor_id)}${x.reason ? ` (${x.reason})` : ""}` })),
    ...(e.data ?? []).map((x) => ({ at: x.event_ts, kind: "Evidence", text: `${x.source_system}: ${x.event_type} on ${x.affected_entity}` })),
    ...(a.data ?? []).filter((x) => x.executed_at).map((x) => ({ at: x.executed_at as string, kind: "Action executed", text: `${humanize(x.kind)}${x.execution_result.simulated ? " (SIMULATED dry-run)" : ""}` })),
  ].sort((x, y) => x.at.localeCompare(y.at));
  return (
    <Section title="Timeline">
      <Table caption="Incident timeline" head={["Time", "Type", "Detail"]} empty="Nothing recorded yet.">
        {rows.map((r, i) => <tr key={i}><Td>{fmtTime(r.at)}</Td><Td>{r.kind}</Td><Td>{r.text}</Td></tr>)}
      </Table>
    </Section>
  );
}

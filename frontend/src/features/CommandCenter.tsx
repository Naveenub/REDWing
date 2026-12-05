"use client";
import Link from "next/link";
import { PriorityBadge, SeverityBadge, StageBadge, SyntheticTag } from "@/components/badges";
import { Alert, Empty, ErrorBox, Loading, Section, Stat, Table, Td } from "@/components/ui";
import { useAuth } from "@/lib/auth";
import { fmtDuration, fmtTime, pct, SEVERITY_LABEL, shortId } from "@/lib/format";
import { useFetch, useUsers } from "@/lib/hooks";
import type { ActionItem, Analytics, Incident, Roadmap } from "@/lib/types";

const INACTIVE = ["closed", "dismissed"];

export function CommandCenter() {
  const { user } = useAuth();
  const incidents = useFetch<Incident[]>("/incidents");
  const pending = useFetch<ActionItem[]>("/actions?status=pending_approval");
  const roadmap = useFetch<Roadmap>("/remediation/roadmap");
  const analytics = useFetch<Analytics>("/analytics/post-incident");
  const { name } = useUsers();

  if (incidents.loading) return <Loading what="incidents" />;
  if (incidents.error) return <ErrorBox error={incidents.error} onRetry={incidents.reload} />;
  const all = incidents.data ?? [];
  const active = all.filter((i) => !INACTIVE.includes(i.stage)).sort((a, b) => (a.severity ?? 9) - (b.severity ?? 9));
  const dist = [1, 2, 3, 4].map((s) => ({ s, n: active.filter((i) => i.severity === s).length }));
  const unassessed = active.filter((i) => !i.severity).length;
  const noCommander = active.filter((i) => !i.commander_id).length;
  const max = Math.max(1, ...dist.map((d) => d.n));
  const critical = roadmap.data ? [...roadmap.data.critical, ...roadmap.data.overdue.filter((r) => r.priority !== 1)] : [];
  const a = analytics.data;

  return (
    <div className="space-y-4">
      <h1 className="text-xl font-semibold">Command Center</h1>
      {a?.data_classification.includes_synthetic && (
        <Alert kind="warn">Figures include SYNTHETIC incidents ({a.data_classification.synthetic_incidents} of {a.data_classification.total_incidents}). They demonstrate workflows, not real performance.</Alert>
      )}
      <dl className="grid grid-cols-2 gap-3 md:grid-cols-4">
        <Stat label="Active incidents" value={active.length} />
        <Stat label="SEV-1 active" value={dist[0].n} />
        <Stat label="Pending approvals" value={pending.data?.length ?? "…"} hint={pending.error ? "unavailable" : undefined} />
        <Stat label="Without a commander" value={noCommander} />
      </dl>

      <Section title="Severity distribution (active incidents)">
        <ul className="space-y-1" aria-label="Severity distribution">
          {dist.map(({ s, n }) => (
            <li key={s} className="flex items-center gap-3 text-sm">
              <span className="w-32">{SEVERITY_LABEL[s]}</span>
              <span className="h-3 rounded bg-slate-700 dark:bg-slate-300" style={{ width: `${(n / max) * 12}rem`, minWidth: n ? "0.25rem" : 0 }} aria-hidden="true" />
              <span data-testid={`sev-count-${s}`} className="font-semibold">{n}</span>
            </li>
          ))}
          {unassessed > 0 && <li className="text-sm">Severity not assessed: <strong>{unassessed}</strong></li>}
        </ul>
      </Section>

      <Section title="Active incidents">
        <Table caption="Active incidents" head={["Incident", "Severity", "Stage", "Commander", "Category"]} empty="No active incidents.">
          {active.map((i) => (
            <tr key={i.id}>
              <Td><Link className="font-medium underline" href={`/incidents/${i.id}`}>{i.title}</Link> {i.synthetic && <SyntheticTag />}</Td>
              <Td><SeverityBadge severity={i.severity} /></Td>
              <Td><StageBadge stage={i.stage} /></Td>
              <Td>{name(i.commander_id)}</Td>
              <Td>{i.category}</Td>
            </tr>
          ))}
        </Table>
      </Section>

      <div className="grid gap-4 lg:grid-cols-2">
        <Section title="Pending approvals">
          {pending.error ? <ErrorBox error={pending.error} /> : (
            <Table caption="Pending approvals" head={["Action", "Level", "Approvals", "Expires", "Incident"]} empty="Nothing awaits approval.">
              {(pending.data ?? []).map((p) => (
                <tr key={p.id}>
                  <Td>{p.kind.replace(/_/g, " ")}</Td>
                  <Td>L{p.level}</Td>
                  <Td>{p.approvals.filter((x) => x.approved).length}/{p.required_approvals}</Td>
                  <Td>{fmtTime(p.expires_at)}</Td>
                  <Td><Link className="underline" href={`/incidents/${p.incident_id}`}>{shortId(p.incident_id)}</Link></Td>
                </tr>
              ))}
            </Table>
          )}
        </Section>

        <Section title="Critical and overdue corrective actions">
          {roadmap.error ? <ErrorBox error={roadmap.error} /> : critical.length === 0 ? <Empty>No critical or overdue actions.</Empty> : (
            <Table caption="Critical and overdue corrective actions" head={["Action", "Priority", "Status", "Owner", "Due"]}>
              {critical.map((r) => (
                <tr key={r.id}>
                  <Td><Link className="underline" href={`/incidents/${r.incident_id}`}>{r.title}</Link></Td>
                  <Td><PriorityBadge priority={r.priority} /></Td>
                  <Td>{r.status.replace(/_/g, " ")}{r.overdue && <strong> · OVERDUE</strong>}</Td>
                  <Td>{name(r.owner_id)}</Td>
                  <Td>{fmtTime(r.due_at)}</Td>
                </tr>
              ))}
            </Table>
          )}
        </Section>
      </div>

      <Section title="Response metrics (from recorded data)">
        {analytics.error ? (
          <Alert kind="info">{analytics.error.status === 403 ? `Metrics are not available to the ${user?.role.replace(/_/g, " ")} role.` : `Metrics unavailable: ${analytics.error.detail}`}</Alert>
        ) : !a ? <Loading what="metrics" /> : (
          <dl className="grid grid-cols-2 gap-3 md:grid-cols-4">
            <Stat label="Incidents closed" value={a.incidents.closed} hint={`${a.incidents.reopened_events} reopen event(s)`} />
            <Stat label="Corrective action completion" value={pct(a.corrective_actions.completion_rate)} hint={`${a.corrective_actions.verified_or_closed} verified or closed`} />
            <Stat label="Avg time to verified" value={fmtDuration(a.corrective_actions.avg_seconds_to_verified)} />
            <Stat label="Overdue / blocked actions" value={`${a.corrective_actions.overdue} / ${a.corrective_actions.blocked}`} />
          </dl>
        )}
      </Section>
    </div>
  );
}

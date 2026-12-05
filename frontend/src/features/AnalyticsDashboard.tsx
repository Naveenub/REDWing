"use client";
import { Alert, Empty, ErrorBox, Loading, Section, Stat, Table, Td } from "@/components/ui";
import { fmtDuration, pct } from "@/lib/format";
import { useFetch } from "@/lib/hooks";
import type { Analytics } from "@/lib/types";

export function AnalyticsDashboard() {
  const { data: a, error, loading, reload } = useFetch<Analytics>("/analytics/post-incident");
  if (loading) return <Loading what="analytics" />;
  if (error) return error.status === 403 ? <Alert kind="info">Your role cannot read post-incident analytics.</Alert> : <ErrorBox error={error} onRetry={reload} />;
  if (!a) return null;
  const ca = a.corrective_actions;
  return (
    <div className="space-y-4">
      <h1 className="text-xl font-semibold">Post-incident analytics</h1>
      {a.data_classification.includes_synthetic && (
        <Alert kind="warn">{a.data_classification.synthetic_only ? "All" : `${a.data_classification.synthetic_incidents} of ${a.data_classification.total_incidents}`} incidents behind these figures are SYNTHETIC.</Alert>
      )}
      <dl className="grid grid-cols-2 gap-3 md:grid-cols-4">
        <Stat label="Incidents closed" value={`${a.incidents.closed} / ${a.incidents.total}`} />
        <Stat label="Reopened incidents" value={a.incidents.reopened_incidents} hint={`${a.incidents.reopened_events} event(s)`} />
        <Stat label="Inspections completed" value={a.inspections.completed} hint={`${a.inspections.outstanding} outstanding, ${a.inspections.incomplete_justified} justified incomplete`} />
        <Stat label="Open residual risks" value={a.inspections.open_residual_risks} />
        <Stat label="Corrective action completion" value={pct(ca.completion_rate)} />
        <Stat label="Verified or closed" value={ca.verified_or_closed} hint={`${ca.implemented_unverified} implemented but not verified`} />
        <Stat label="Overdue / blocked" value={`${ca.overdue} / ${ca.blocked}`} />
        <Stat label="Avg time to verified" value={fmtDuration(ca.avg_seconds_to_verified)} />
      </dl>
      <div className="grid gap-4 lg:grid-cols-2">
        <Section title="Corrective actions by priority and status">
          <Table caption="Corrective actions" head={["Group", "Value", "Count"]} empty="No corrective actions.">
            {[...Object.entries(ca.by_priority).map(([k, v]) => ["priority", k, v] as const), ...Object.entries(ca.by_status).map(([k, v]) => ["status", k, v] as const)].map(([g, k, v]) => (
              <tr key={`${g}-${k}`}><Td>{g}</Td><Td>{k.replace(/_/g, " ")}</Td><Td>{v}</Td></tr>
            ))}
          </Table>
        </Section>
        <Section title="Recurring weaknesses">
          {a.recurring_root_causes.length + a.recurring_improvement_themes.length === 0 ? <Empty>No theme recurs across two or more incidents yet.</Empty> : (
            <Table caption="Recurring themes" head={["Theme", "Kind", "Incidents"]}>
              {a.recurring_root_causes.map((r) => <tr key={`rc-${r.theme}`}><Td>{r.theme}</Td><Td>root cause</Td><Td>{r.incident_count}</Td></tr>)}
              {a.recurring_improvement_themes.map((r) => <tr key={`im-${r.theme}`}><Td>{r.theme}</Td><Td>improvement ({r.open} open)</Td><Td>{r.incident_count}</Td></tr>)}
            </Table>
          )}
        </Section>
        <Section title="Detection gaps and improvements">
          <dl className="grid grid-cols-2 gap-3">
            <Stat label="Detection gaps (approved analyses)" value={a.detection_gaps_in_approved_analyses} />
            <Stat label="Improvements (overdue)" value={`${a.improvements.total} (${a.improvements.overdue})`} />
          </dl>
        </Section>
        <Section title="Repeat incident trends">
          {Object.keys(a.repeat_incident_trends.by_category).length === 0 ? <Empty>No incidents recorded.</Empty> : (
            <Table caption="Incidents by category" head={["Category", "Incidents", "Repeat"]}>
              {Object.entries(a.repeat_incident_trends.by_category).map(([c, n]) => (
                <tr key={c}><Td>{c}</Td><Td>{n}</Td><Td>{a.repeat_incident_trends.repeat_categories.includes(c) ? "yes" : "no"}</Td></tr>
              ))}
            </Table>
          )}
        </Section>
      </div>
    </div>
  );
}

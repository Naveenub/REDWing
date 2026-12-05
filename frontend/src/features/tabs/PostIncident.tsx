"use client";
import { StatusBadge } from "@/components/badges";
import { Alert, Button, ErrorBox, Loading, Section, Table, Td } from "@/components/ui";
import { post } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { humanize } from "@/lib/format";
import { useAction, useFetch, useUsers } from "@/lib/hooks";
import { can } from "@/lib/permissions";
import type { HuntRec, InspectionRec, RcaRec } from "@/lib/types";
import type { TabProps } from "./shared";

export function PostIncident({ iid }: TabProps) {
  const { user } = useAuth();
  const { name } = useUsers();
  const insp = useFetch<InspectionRec[]>(`/incidents/${iid}/inspections`);
  const hunts = useFetch<HuntRec[]>(`/incidents/${iid}/hunts`);
  const rca = useFetch<RcaRec[]>(`/incidents/${iid}/rca`);
  const reload = () => { insp.reload(); hunts.reload(); rca.reload(); };
  const { run, busy, error, notice } = useAction(reload);
  if (insp.loading || hunts.loading || rca.loading) return <Loading what="post-incident records" />;
  const err = insp.error ?? hunts.error ?? rca.error;
  if (err) return <ErrorBox error={err} onRetry={reload} />;
  const role = user!.role;
  return (
    <>
      <Alert kind="info">A clean result is claimed only from fresh positive telemetry. Missing telemetry shows as inconclusive, never as clean.</Alert>
      {error && <Alert kind="error">{error}</Alert>}{notice && <Alert kind="success">{notice}</Alert>}
      <Section title="Post-incident inspections">
        <Table caption="Inspections" head={["Category", "Owner", "Status", "Result", "Failed", "Residual risks", "Controls"]} empty="No inspections yet. Closure requires one, or an approved justification.">
          {(insp.data ?? []).map((i) => (
            <tr key={i.id}>
              <Td>{humanize(i.category)}</Td><Td>{name(i.owner_id)}</Td><Td><StatusBadge value={i.status} /></Td>
              <Td><StatusBadge value={i.verification_status === "unverified" ? "pending" : i.verification_status} /></Td>
              <Td>{i.failed_checks.length}</Td>
              <Td>{i.residual_risks.length === 0 ? "none recorded" : <ul className="list-disc pl-4">{i.residual_risks.slice(0, 4).map((r) => <li key={r}>{r}</li>)}{i.residual_risks.length > 4 && <li>and {i.residual_risks.length - 4} more</li>}</ul>}</Td>
              <Td><div className="flex flex-wrap gap-1">
                {!["completed", "incomplete_justified"].includes(i.status) && can(role, "inspection.run") && <Button busy={busy} onClick={() => run(() => post(`/inspections/${i.id}/run`), "Inspection evaluated.")}>Run</Button>}
                {i.status === "in_progress" && can(role, "inspection.complete") && <Button variant="primary" busy={busy} onClick={() => run(() => post(`/inspections/${i.id}/complete`), "Inspection completed.")}>Complete</Button>}
              </div></Td>
            </tr>
          ))}
        </Table>
      </Section>
      <Section title="Residual threat hunts">
        <Table caption="Hunts" head={["Indicators", "Status", "Assessment", "Limitations", "Controls"]} empty="No hunts yet.">
          {(hunts.data ?? []).map((h) => (
            <tr key={h.id}>
              <Td>{h.indicators.map((x) => `${x.type}:${x.value}`).join(", ")}</Td><Td><StatusBadge value={h.status} /></Td>
              <Td><StatusBadge value={h.assessment} /></Td><Td>{h.coverage_limitations.length} noted</Td>
              <Td>{can(role, "hunt.run") && h.assessment !== "confirmed_continued_compromise" && <Button busy={busy} onClick={() => run(() => post(`/hunts/${h.id}/run`), "Hunt run.")}>Run</Button>}</Td>
            </tr>
          ))}
        </Table>
      </Section>
      <Section title="Root cause analysis">
        <Table caption="Root cause analyses" head={["Version", "Status", "Root cause", "Causes recorded"]} empty="No analysis yet.">
          {(rca.data ?? []).map((r) => (
            <tr key={r.id}><Td>v{r.version}</Td><Td><StatusBadge value={r.status} /></Td><Td>{r.root_cause_status}</Td><Td>{r.causes.length}</Td></tr>
          ))}
        </Table>
      </Section>
    </>
  );
}

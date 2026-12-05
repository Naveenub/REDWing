"use client";
import { useState } from "react";
import { PriorityBadge, StatusBadge } from "@/components/badges";
import { Alert, Button, ErrorBox, Field, inputCls, Loading, Section, Table, Td } from "@/components/ui";
import { post } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { fmtTime } from "@/lib/format";
import { useAction, useFetch, useUsers } from "@/lib/hooks";
import { can } from "@/lib/permissions";
import type { Remediation } from "@/lib/types";
import type { TabProps } from "./shared";

const VERIFIED = ["verified", "closed"];

export function RemediationTab({ iid }: TabProps) {
  const { user } = useAuth();
  const { users, name } = useUsers();
  const { data, error, loading, reload } = useFetch<Remediation[]>(`/incidents/${iid}/remediation`);
  const { run, busy, error: actErr, notice } = useAction(reload);
  const [owner, setOwner] = useState<Record<string, string>>({});
  const [due, setDue] = useState<Record<string, string>>({});
  if (loading) return <Loading what="corrective actions" />;
  if (error) return <ErrorBox error={error} onRetry={reload} />;
  const role = user!.role;
  const now = Date.now();
  return (
    <>
      <Alert kind="info">Implemented is not verified, and verified is not closed. Verification needs independent evidence collected after implementation; use the API for plan approval, verification and risk acceptance until those forms land.</Alert>
      {actErr && <Alert kind="error">{actErr}</Alert>}{notice && <Alert kind="success">{notice}</Alert>}
      <Section title="Corrective actions" actions={can(role, "remediation.create") && (
        <Button busy={busy} onClick={() => run(() => post(`/incidents/${iid}/remediation/generate`), "Actions generated from confirmed and corroborated findings.")}>Generate from findings</Button>)}>
        <Table caption="Corrective actions" head={["Action", "Priority", "Status", "Verification", "Owner", "Due", "Assign"]} empty="No corrective actions. Generate them from findings.">
          {(data ?? []).map((r) => {
            const overdue = r.due_at && new Date(r.due_at).getTime() < now && !["verified", "closed", "risk_accepted"].includes(r.status);
            return (
              <tr key={r.id}>
                <Td>{r.title}{r.auto_generated && " (auto-generated)"}</Td>
                <Td><PriorityBadge priority={r.priority} provisional={r.priority_provisional} /></Td>
                <Td><StatusBadge value={r.status} />{overdue && <strong> · OVERDUE</strong>}</Td>
                <Td>{VERIFIED.includes(r.status) ? "VERIFIED" : "NOT VERIFIED"}</Td>
                <Td>{name(r.owner_id)}</Td><Td>{fmtTime(r.due_at)}</Td>
                <Td>{can(role, "remediation.assign") && !["verified", "closed", "risk_accepted"].includes(r.status) && (
                  <div className="flex flex-wrap items-end gap-1">
                    <Field label="Owner">{(id) => (
                      <select id={id} className={inputCls} value={owner[r.id] ?? ""} onChange={(e) => setOwner({ ...owner, [r.id]: e.target.value })}>
                        <option value="">Select…</option>{users.filter((u) => u.role !== "agent" && u.role !== "viewer").map((u) => <option key={u.id} value={u.id}>{u.email}</option>)}
                      </select>)}</Field>
                    <Field label="Due date">{(id) => <input id={id} type="date" className={inputCls} value={due[r.id] ?? ""} onChange={(e) => setDue({ ...due, [r.id]: e.target.value })} />}</Field>
                    <Button busy={busy} disabled={!owner[r.id]} onClick={() => run(() => post(`/remediation/${r.id}/assign`, { owner_id: owner[r.id], due_at: due[r.id] ? `${due[r.id]}T00:00:00Z` : undefined }), "Assigned.")}>Assign</Button>
                  </div>)}</Td>
              </tr>
            );
          })}
        </Table>
      </Section>
    </>
  );
}

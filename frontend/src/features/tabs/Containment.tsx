"use client";
import { useState, type FormEvent } from "react";
import { StatusBadge } from "@/components/badges";
import { Alert, Button, ErrorBox, Field, inputCls, Loading, Section, Table, Td } from "@/components/ui";
import { post } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { fmtTime, humanize } from "@/lib/format";
import { useAction, useFetch, useUsers } from "@/lib/hooks";
import { can } from "@/lib/permissions";
import type { ActionItem } from "@/lib/types";
import { uuid, type TabProps } from "./shared";

export function Containment({ iid }: TabProps) {
  const { user } = useAuth();
  const { name } = useUsers();
  const { data, error, loading, reload } = useFetch<ActionItem[]>(`/incidents/${iid}/actions`);
  const { run, busy, error: actErr, notice } = useAction(reload);
  const [comment, setComment] = useState("");
  const [kind, setKind] = useState("revoke_sessions");
  const [level, setLevel] = useState(2);
  const [params, setParams] = useState("{}");
  const [rollback, setRollback] = useState("");
  if (loading) return <Loading what="containment actions" />;
  if (error) return <ErrorBox error={error} onRetry={reload} />;
  const role = user!.role;

  const request = (e: FormEvent) => {
    e.preventDefault();
    let parsed: unknown;
    try { parsed = JSON.parse(params); } catch { void run(async () => { throw new Error("Parameters must be valid JSON"); }); return; }
    void run(() => post(`/incidents/${iid}/actions`, { kind, level, params: parsed, idempotency_key: uuid(), rollback_plan: rollback }), "Action requested; it now awaits human approval.");
  };

  return (
    <>
      <Alert kind="info">Level 2 actions need one human approval; level 3 needs two distinct authorized approvers. Requesters and agents can never approve. Execution here is a SIMULATED dry run.</Alert>
      {actErr && <Alert kind="error">{actErr}</Alert>}
      {notice && <Alert kind="success">{notice}</Alert>}
      <Section title="Containment and recovery actions">
        <div className="mb-3 max-w-md"><Field label="Comment for approval or rejection">{(id) => <input id={id} className={inputCls} value={comment} onChange={(e) => setComment(e.target.value)} />}</Field></div>
        <Table caption="Containment actions" head={["Action", "Level", "Status", "Approvals", "Requested by", "Expires", "Controls"]} empty="No actions requested.">
          {(data ?? []).map((a) => {
            const done = a.approvals.filter((x) => x.approved).length;
            return (
              <tr key={a.id}>
                <Td>{humanize(a.kind)} <code className="text-xs">{JSON.stringify(a.params)}</code></Td>
                <Td>L{a.level}</Td><Td><StatusBadge value={a.status} /></Td>
                <Td>{done}/{a.required_approvals}{a.approvals.some((x) => !x.approved) && " (rejected)"}</Td>
                <Td>{name(a.requested_by)}</Td><Td>{fmtTime(a.expires_at)}</Td>
                <Td>
                  <div className="flex flex-wrap gap-1">
                    {a.status === "pending_approval" && can(role, "action.approve") && (<>
                      <Button variant="primary" busy={busy} disabled={a.requested_by === user!.id} title={a.requested_by === user!.id ? "Requesters cannot approve their own action" : undefined}
                        onClick={() => run(() => post(`/actions/${a.id}/approval`, { approve: true, comment }), "Approval recorded.")}>Approve</Button>
                      <Button variant="danger" busy={busy} onClick={() => run(() => post(`/actions/${a.id}/approval`, { approve: false, comment }), "Rejection recorded.")}>Reject</Button>
                    </>)}
                    {a.status === "approved" && can(role, "action.execute") && (
                      <Button variant="primary" busy={busy} onClick={() => run(() => post(`/actions/${a.id}/execute`), "Executed (simulated dry run).")}>Execute (dry run)</Button>)}
                    {a.status === "executed" && <span className="text-xs">{a.execution_result.simulated ? "Simulated dry run; no external change" : "executed"}</span>}
                  </div>
                </Td>
              </tr>
            );
          })}
        </Table>
      </Section>
      {can(role, "action.request") && (
        <Section title="Request an action">
          <form onSubmit={request} className="grid gap-3 md:grid-cols-2">
            <Field label="Action kind" hint="Any kind may be requested by a human; agents are limited to an allowlist.">{(id) => <input id={id} className={inputCls} value={kind} onChange={(e) => setKind(e.target.value)} required />}</Field>
            <Field label="Level">{(id) => (
              <select id={id} className={inputCls} value={level} onChange={(e) => setLevel(Number(e.target.value))}>
                <option value={1}>1 – prepare only</option><option value={2}>2 – human approved</option><option value={3}>3 – high impact (two approvers)</option>
              </select>)}</Field>
            <Field label="Parameters (JSON)">{(id) => <input id={id} className={inputCls} value={params} onChange={(e) => setParams(e.target.value)} />}</Field>
            <Field label="Rollback plan" hint="Required for level 3.">{(id) => <input id={id} className={inputCls} value={rollback} onChange={(e) => setRollback(e.target.value)} />}</Field>
            <div className="md:col-span-2"><Button type="submit" variant="primary" busy={busy}>Request</Button></div>
          </form>
        </Section>
      )}
    </>
  );
}

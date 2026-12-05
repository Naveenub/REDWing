"use client";
import { useState, type FormEvent } from "react";
import { StatusBadge } from "@/components/badges";
import { Alert, Button, Empty, ErrorBox, Field, inputCls, Loading, Section, Table, Td } from "@/components/ui";
import { post } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { humanize, shortId } from "@/lib/format";
import { useAction, useFetch, useUsers } from "@/lib/hooks";
import { can } from "@/lib/permissions";
import type { Decision, Handoff, Task, Workstream } from "@/lib/types";
import type { TabProps } from "./shared";

const HUMAN = ["analyst", "incident_commander", "approver", "security_admin"];
const TASK_NEXT: Record<string, string[]> = { open: ["in_progress", "blocked"], in_progress: ["done", "blocked"], blocked: ["in_progress"], done: [] };

export function Workstreams({ iid }: TabProps) {
  const { user } = useAuth();
  const { users, name } = useUsers();
  const ws = useFetch<Workstream[]>(`/incidents/${iid}/workstreams`);
  const tasks = useFetch<Task[]>(`/incidents/${iid}/tasks`);
  const reload = () => { ws.reload(); tasks.reload(); };
  const { run, busy, error, notice } = useAction(reload);
  const [wsForm, setWs] = useState({ name: "", objective: "", owner_id: "" });
  const [taskForm, setTask] = useState({ workstream: "", title: "", owner_id: "" });
  if (ws.loading || tasks.loading) return <Loading what="workstreams" />;
  if (ws.error || tasks.error) return <ErrorBox error={(ws.error ?? tasks.error)!} onRetry={reload} />;
  const humans = users.filter((u) => HUMAN.includes(u.role));
  const role = user!.role;
  const createWs = (e: FormEvent) => { e.preventDefault(); void run(() => post(`/incidents/${iid}/workstreams`, wsForm), "Workstream created.").then((ok) => ok && setWs({ name: "", objective: "", owner_id: "" })); };
  const createTask = (e: FormEvent) => { e.preventDefault(); void run(() => post(`/workstreams/${taskForm.workstream}/tasks`, { title: taskForm.title, owner_id: taskForm.owner_id }), "Task created."); };
  return (
    <>
      {error && <Alert kind="error">{error}</Alert>}
      {notice && <Alert kind="success">{notice}</Alert>}
      <Section title="Workstreams and tasks">
        {(ws.data ?? []).length === 0 ? <Empty>No workstreams yet.</Empty> : (ws.data ?? []).map((w) => (
          <div key={w.id} className="mb-4">
            <h3 className="font-medium">{w.name} <span className="text-sm font-normal">owner {name(w.owner_id)}</span> <StatusBadge value={w.status} /></h3>
            <p className="text-sm">{w.objective}</p>
            <Table caption={`Tasks for ${w.name}`} head={["Task", "Owner", "Status", "Controls"]} empty="No tasks.">
              {(tasks.data ?? []).filter((t) => t.workstream_id === w.id).map((t) => (
                <tr key={t.id}>
                  <Td>{t.title}</Td><Td>{name(t.owner_id)}</Td><Td><StatusBadge value={t.status} />{t.blocked_reason && ` ${t.blocked_reason}`}</Td>
                  <Td><div className="flex flex-wrap gap-1">
                    {(t.owner_id === user!.id || ["incident_commander", "security_admin"].includes(role)) && TASK_NEXT[t.status]?.map((to) => (
                      <Button key={to} busy={busy} onClick={() => {
                        const reason = to === "blocked" ? window.prompt("Reason for blocking") ?? "" : "";
                        if (to === "blocked" && !reason) return;
                        void run(() => post(`/tasks/${t.id}/status`, { status: to, reason }));
                      }}>{humanize(to)}</Button>))}
                  </div></Td>
                </tr>
              ))}
            </Table>
          </div>
        ))}
      </Section>
      {can(role, "workstream.create") && (
        <Section title="New workstream">
          <form onSubmit={createWs} className="grid gap-3 md:grid-cols-3">
            <Field label="Name">{(id) => <input id={id} className={inputCls} required value={wsForm.name} onChange={(e) => setWs({ ...wsForm, name: e.target.value })} />}</Field>
            <Field label="Objective">{(id) => <input id={id} className={inputCls} required value={wsForm.objective} onChange={(e) => setWs({ ...wsForm, objective: e.target.value })} />}</Field>
            <Field label="Human owner">{(id) => (
              <select id={id} className={inputCls} required value={wsForm.owner_id} onChange={(e) => setWs({ ...wsForm, owner_id: e.target.value })}>
                <option value="">Select…</option>{humans.map((u) => <option key={u.id} value={u.id}>{u.email}</option>)}
              </select>)}</Field>
            <div className="md:col-span-3"><Button type="submit" variant="primary" busy={busy}>Create workstream</Button></div>
          </form>
        </Section>
      )}
      {can(role, "task.create") && (ws.data ?? []).length > 0 && (
        <Section title="New task">
          <form onSubmit={createTask} className="grid gap-3 md:grid-cols-3">
            <Field label="Workstream">{(id) => (
              <select id={id} className={inputCls} required value={taskForm.workstream} onChange={(e) => setTask({ ...taskForm, workstream: e.target.value })}>
                <option value="">Select…</option>{(ws.data ?? []).map((w) => <option key={w.id} value={w.id}>{w.name}</option>)}
              </select>)}</Field>
            <Field label="Title">{(id) => <input id={id} className={inputCls} required value={taskForm.title} onChange={(e) => setTask({ ...taskForm, title: e.target.value })} />}</Field>
            <Field label="Human owner" hint="Analysts may only assign tasks to themselves.">{(id) => (
              <select id={id} className={inputCls} required value={taskForm.owner_id} onChange={(e) => setTask({ ...taskForm, owner_id: e.target.value })}>
                <option value="">Select…</option>{humans.map((u) => <option key={u.id} value={u.id}>{u.email}</option>)}
              </select>)}</Field>
            <div className="md:col-span-3"><Button type="submit" variant="primary" busy={busy}>Create task</Button></div>
          </form>
        </Section>
      )}
    </>
  );
}

export function Decisions({ iid }: TabProps) {
  const { user } = useAuth();
  const { name } = useUsers();
  const { data, error, loading, reload } = useFetch<Decision[]>(`/incidents/${iid}/decisions`);
  const { run, busy, error: actErr, notice } = useAction(reload);
  const [f, setF] = useState({ title: "", chosen_option: "", rationale: "" });
  if (loading) return <Loading what="decisions" />;
  if (error) return <ErrorBox error={error} onRetry={reload} />;
  const submit = (e: FormEvent) => { e.preventDefault(); void run(() => post(`/incidents/${iid}/decisions`, f), "Decision recorded.").then((ok) => ok && setF({ title: "", chosen_option: "", rationale: "" })); };
  return (
    <>
      <Section title="Decision log (append-only, human decisions)">
        <Table caption="Decisions" head={["Decision", "Chosen", "Rationale", "Decided by"]} empty="No decisions recorded.">
          {(data ?? []).map((d) => <tr key={d.id}><Td>{d.title}</Td><Td>{d.chosen_option}</Td><Td>{d.rationale}</Td><Td>{name(d.decided_by)}</Td></tr>)}
        </Table>
      </Section>
      {can(user?.role, "decision.record") && (
        <Section title="Record a decision">
          {actErr && <Alert kind="error">{actErr}</Alert>}{notice && <Alert kind="success">{notice}</Alert>}
          <form onSubmit={submit} className="grid gap-3 md:grid-cols-3">
            {(["title", "chosen_option", "rationale"] as const).map((k) => (
              <Field key={k} label={humanize(k)}>{(id) => <input id={id} className={inputCls} required value={f[k]} onChange={(e) => setF({ ...f, [k]: e.target.value })} />}</Field>
            ))}
            <div className="md:col-span-3"><Button type="submit" variant="primary" busy={busy}>Record</Button></div>
          </form>
        </Section>
      )}
    </>
  );
}

export function Handoffs({ iid, incident, reloadIncident }: TabProps) {
  const { user } = useAuth();
  const { users, name } = useUsers();
  const { data, error, loading, reload } = useFetch<Handoff[]>(`/incidents/${iid}/handoffs`);
  const done = () => { reload(); reloadIncident(); };
  const { run, busy, error: actErr, notice } = useAction(done);
  const [to, setTo] = useState("");
  const [note, setNote] = useState("");
  if (loading) return <Loading what="handoffs" />;
  if (error) return <ErrorBox error={error} onRetry={reload} />;
  const role = user!.role;
  const pending = (data ?? []).find((h) => h.status === "pending");
  const isCurrent = incident.commander_id === user!.id || role === "security_admin";
  return (
    <>
      {actErr && <Alert kind="error">{actErr}</Alert>}{notice && <Alert kind="success">{notice}</Alert>}
      <Section title="Command handoffs">
        <p className="mb-2 text-sm">Current commander: <strong>{name(incident.commander_id)}</strong>. Command never transfers until the named incoming commander acknowledges.</p>
        {(data ?? []).length === 0 ? <Empty>No handoffs recorded.</Empty> : (data ?? []).map((h) => (
          <article key={h.id} className="mb-3 rounded border border-slate-300 p-3 text-sm dark:border-slate-700" aria-label={`Handoff ${shortId(h.id)}`}>
            <p><StatusBadge value={h.status} /> {name(h.from)} → <strong>{name(h.to)}</strong> {h.note && `· ${h.note}`}</p>
            <ul className="mt-1 list-disc pl-5">
              <li>Stage {humanize(h.snapshot.stage ?? "unknown")}; severity {h.snapshot.severity ?? "not assessed"}</li>
              <li>{h.snapshot.confirmed_findings?.length ?? 0} confirmed/corroborated findings, {h.snapshot.unresolved_hypotheses?.length ?? 0} unresolved hypotheses</li>
              <li>{h.snapshot.active_workstreams?.length ?? 0} active workstreams, {h.snapshot.open_tasks?.length ?? 0} open tasks, {h.snapshot.pending_approvals?.length ?? 0} pending approvals</li>
              <li>Not recorded by the platform: {(h.snapshot.not_recorded ?? []).map(humanize).join(", ") || "nothing"}</li>
            </ul>
            {h.status === "pending" && (
              <div className="mt-2 flex gap-2">
                {h.to === user!.id && can(role, "handoff.acknowledge") && <Button variant="primary" busy={busy} onClick={() => run(() => post(`/handoffs/${h.id}/acknowledge`, { comment: "acknowledged" }), "Handoff acknowledged; you are now commander.")}>Acknowledge and take command</Button>}
                {(h.from === user!.id || role === "security_admin") && <Button busy={busy} onClick={() => run(() => post(`/handoffs/${h.id}/cancel`, { comment: "cancelled" }), "Handoff cancelled.")}>Cancel</Button>}
              </div>
            )}
          </article>
        ))}
      </Section>
      {can(role, "handoff.initiate") && isCurrent && !pending && incident.commander_id && (
        <Section title="Initiate a handoff">
          <form className="grid gap-3 md:grid-cols-2" onSubmit={(e) => { e.preventDefault(); void run(() => post(`/incidents/${iid}/handoffs`, { to_commander_id: to, note }), "Handoff initiated; awaiting acknowledgement."); }}>
            <Field label="Incoming commander">{(id) => (
              <select id={id} className={inputCls} required value={to} onChange={(e) => setTo(e.target.value)}>
                <option value="">Select…</option>{users.filter((u) => u.role === "incident_commander" && u.id !== incident.commander_id).map((u) => <option key={u.id} value={u.id}>{u.email}</option>)}
              </select>)}</Field>
            <Field label="Note">{(id) => <input id={id} className={inputCls} value={note} onChange={(e) => setNote(e.target.value)} />}</Field>
            <div className="md:col-span-2"><Button type="submit" variant="primary" busy={busy}>Initiate handoff</Button></div>
          </form>
        </Section>
      )}
    </>
  );
}

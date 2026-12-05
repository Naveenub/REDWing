"use client";
import { useState, type FormEvent } from "react";
import { StatusBadge } from "@/components/badges";
import { Alert, Button, ErrorBox, Field, inputCls, Loading, Section, Table, Td } from "@/components/ui";
import { post } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { fmtTime, humanize, PRIORITY_LABEL } from "@/lib/format";
import { useAction, useFetch, useUsers } from "@/lib/hooks";
import { can } from "@/lib/permissions";
import type { ImprovementRec, Lesson } from "@/lib/types";
import type { TabProps } from "./shared";

interface Suggestion { type: string; title: string; theme: string; reason: string }
const ASPECTS = ["detection", "containment", "recovery", "communication", "coordination", "decision_quality", "tooling", "other"];

export function Learning({ iid }: TabProps) {
  const { user } = useAuth();
  const { name } = useUsers();
  const lessons = useFetch<Lesson[]>(`/incidents/${iid}/lessons`);
  const imps = useFetch<ImprovementRec[]>(`/incidents/${iid}/improvements`);
  const sugg = useFetch<Suggestion[]>(can(user?.role, "improvement.suggest") ? `/incidents/${iid}/improvements/suggestions` : null);
  const reload = () => { lessons.reload(); imps.reload(); sugg.reload(); };
  const { run, busy, error, notice } = useAction(reload);
  const [f, setF] = useState({ aspect: "detection", verdict: "worked_well", observation: "" });
  if (lessons.loading || imps.loading) return <Loading what="lessons" />;
  if (lessons.error || imps.error) return <ErrorBox error={(lessons.error ?? imps.error)!} onRetry={reload} />;
  const role = user!.role;
  const submit = (e: FormEvent) => { e.preventDefault(); void run(() => post(`/incidents/${iid}/lessons`, f), "Lesson recorded.").then((ok) => ok && setF({ ...f, observation: "" })); };
  return (
    <>
      {error && <Alert kind="error">{error}</Alert>}{notice && <Alert kind="success">{notice}</Alert>}
      <Section title="Lessons learned">
        <Table caption="Lessons" head={["Aspect", "Verdict", "Observation"]} empty="No lessons recorded.">
          {(lessons.data ?? []).map((l) => <tr key={l.id}><Td>{humanize(l.aspect)}</Td><Td>{humanize(l.verdict)}</Td><Td>{l.observation}</Td></tr>)}
        </Table>
        {can(role, "lesson.record") && (
          <form onSubmit={submit} className="mt-4 grid gap-3 md:grid-cols-3" aria-label="Record a lesson">
            <Field label="Aspect">{(id) => <select id={id} className={inputCls} value={f.aspect} onChange={(e) => setF({ ...f, aspect: e.target.value })}>{ASPECTS.map((a) => <option key={a} value={a}>{humanize(a)}</option>)}</select>}</Field>
            <Field label="Verdict">{(id) => <select id={id} className={inputCls} value={f.verdict} onChange={(e) => setF({ ...f, verdict: e.target.value })}><option value="worked_well">Worked well</option><option value="needs_improvement">Needs improvement</option></select>}</Field>
            <Field label="Observation">{(id) => <input id={id} className={inputCls} required value={f.observation} onChange={(e) => setF({ ...f, observation: e.target.value })} />}</Field>
            <div className="md:col-span-3"><Button type="submit" variant="primary" busy={busy}>Record lesson</Button></div>
          </form>
        )}
      </Section>
      <Section title="Improvements (human owner, priority and target date required)">
        <Table caption="Improvements" head={["Improvement", "Theme", "Owner", "Priority", "Target", "Status"]} empty="No improvements adopted.">
          {(imps.data ?? []).map((i) => (
            <tr key={i.id}><Td>{i.title}</Td><Td>{i.theme}</Td><Td>{name(i.owner_id)}</Td><Td>{PRIORITY_LABEL[i.priority]}</Td><Td>{fmtTime(i.target_date)}</Td><Td><StatusBadge value={i.status} /></Td></tr>
          ))}
        </Table>
      </Section>
      {can(role, "improvement.suggest") && (
        <Section title="Suggested improvements (computed from recorded signals; not yet adopted)">
          {sugg.error ? <ErrorBox error={sugg.error} /> : (
            <Table caption="Suggestions" head={["Suggestion", "Type", "Theme", "Reason"]} empty="No new suggestions.">
              {(sugg.data ?? []).map((s) => <tr key={s.theme}><Td>{s.title}</Td><Td>{humanize(s.type)}</Td><Td>{s.theme}</Td><Td>{s.reason}</Td></tr>)}
            </Table>
          )}
          <p className="mt-2 text-xs">A commander or admin adopts a suggestion through the API by naming an owner, priority and target date.</p>
        </Section>
      )}
    </>
  );
}

"use client";
import { useState } from "react";
import { StatusBadge, SyntheticTag } from "@/components/badges";
import { Alert, Button, ErrorBox, Field, inputCls, Loading, Section, Table, Td } from "@/components/ui";
import { downloadExport, post } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { fmtTime, humanize } from "@/lib/format";
import { useAction, useFetch } from "@/lib/hooks";
import { can } from "@/lib/permissions";
import type { ReportRec } from "@/lib/types";
import type { TabProps } from "./shared";

const TYPES = ["executive", "technical", "forensic", "pir", "management_action", "regulatory_impact"];

export function ReportsTab({ iid }: TabProps) {
  const { user } = useAuth();
  const { data, error, loading, reload } = useFetch<ReportRec[]>(`/incidents/${iid}/reports`);
  const { run, busy, error: actErr, notice } = useAction(reload);
  const [type, setType] = useState("executive");
  if (loading) return <Loading what="reports" />;
  if (error) return <ErrorBox error={error} onRetry={reload} />;
  const role = user!.role;
  return (
    <>
      <Alert kind="info">Reports are generated only from recorded data. Anything the platform does not record is listed as missing information, never guessed. The platform makes no legal determination and sends no notifications.</Alert>
      {actErr && <Alert kind="error">{actErr}</Alert>}{notice && <Alert kind="success">{notice}</Alert>}
      <Section title="Reports">
        <Table caption="Reports" head={["Type", "Version", "Status", "Generated", "Missing info", "Controls"]} empty="No reports generated yet.">
          {(data ?? []).map((r) => {
            const approveOk = can(role, r.type === "regulatory_impact" ? "report.approve_regulatory" : "report.approve");
            return (
              <tr key={r.id}>
                <Td>{humanize(r.type)} {r.synthetic && <SyntheticTag />}</Td><Td>v{r.version}</Td><Td><StatusBadge value={r.status} /></Td>
                <Td>{fmtTime(r.generated_at)}</Td><Td>{r.missing_information.length} item(s)</Td>
                <Td><div className="flex flex-wrap gap-1">
                  {r.status === "draft" && can(role, "report.review") && r.author_id !== user!.id && <Button busy={busy} onClick={() => run(() => post(`/reports/${r.id}/review`), "Report reviewed.")}>Review</Button>}
                  {r.status === "reviewed" && approveOk && r.author_id !== user!.id && <Button variant="primary" busy={busy} onClick={() => run(() => post(`/reports/${r.id}/approve`), "Report approved.")}>Approve</Button>}
                  {(["md", "json", "pdf"] as const).map((f) => <Button key={f} onClick={() => run(() => downloadExport(r.id, f))}>{f.toUpperCase()}</Button>)}
                </div></Td>
              </tr>
            );
          })}
        </Table>
      </Section>
      {can(role, "report.generate") && (
        <Section title="Generate a report">
          <div className="flex flex-wrap items-end gap-2">
            <Field label="Type" hint="Generating again refreshes a draft; after review it creates a new version.">{(id) => (
              <select id={id} className={inputCls} value={type} onChange={(e) => setType(e.target.value)}>{TYPES.map((t) => <option key={t} value={t}>{humanize(t)}</option>)}</select>)}</Field>
            <Button variant="primary" busy={busy} onClick={() => run(() => post(`/incidents/${iid}/reports`, { type }), "Report generated.")}>Generate</Button>
          </div>
        </Section>
      )}
    </>
  );
}

import { SEVERITY_LABEL, PRIORITY_LABEL, humanize } from "@/lib/format";

// Every badge carries its meaning in text; color is only reinforcement.
const base = "inline-block whitespace-nowrap rounded border px-1.5 py-0.5 text-xs font-semibold";
const TONE = {
  red: "border-red-700 bg-red-100 text-red-900 dark:bg-red-950 dark:text-red-100",
  orange: "border-orange-700 bg-orange-100 text-orange-900 dark:bg-orange-950 dark:text-orange-100",
  amber: "border-amber-700 bg-amber-100 text-amber-900 dark:bg-amber-950 dark:text-amber-100",
  green: "border-green-700 bg-green-100 text-green-900 dark:bg-green-950 dark:text-green-100",
  blue: "border-blue-700 bg-blue-100 text-blue-900 dark:bg-blue-950 dark:text-blue-100",
  slate: "border-slate-500 bg-slate-100 text-slate-900 dark:bg-slate-800 dark:text-slate-100",
};

export function SeverityBadge({ severity }: { severity: number | null | undefined }) {
  if (!severity) return <span className={`${base} ${TONE.slate}`}>Severity not assessed</span>;
  const tone = ({ 1: "red", 2: "orange", 3: "amber", 4: "blue" } as const)[severity as 1 | 2 | 3 | 4] ?? "slate";
  return <span className={`${base} ${TONE[tone]}`}>{SEVERITY_LABEL[severity] ?? `SEV-${severity}`}</span>;
}

export function PriorityBadge({ priority, provisional }: { priority: number; provisional?: boolean }) {
  const tone = ({ 1: "red", 2: "orange", 3: "amber", 4: "blue" } as const)[priority as 1 | 2 | 3 | 4] ?? "slate";
  return <span className={`${base} ${TONE[tone]}`}>{PRIORITY_LABEL[priority]}{provisional ? " (provisional)" : ""}</span>;
}

const GOOD = ["healthy", "approved", "verified", "closed", "executed", "completed", "acknowledged", "done", "clean_within_scope", "no_additional_evidence_within_scope", "confirmed", "corroborated"];
const BAD = ["failing", "rejected", "expired", "failed", "issues_found", "cancelled", "reopened", "contradictory", "confirmed_continued_compromise", "additional_suspicious_evidence", "dead_letter"];
const WARN = ["degraded", "stale", "never_run", "partial", "pending_approval", "pending_verification", "blocked", "inconclusive", "incomplete_justified", "investigation_incomplete_insufficient_telemetry", "hypothesis", "unknown", "pending"];

export function StatusBadge({ value }: { value: string }) {
  const tone = BAD.includes(value) ? "red" : WARN.includes(value) ? "amber" : GOOD.includes(value) ? "green" : "slate";
  return <span className={`${base} ${TONE[tone]}`}>{humanize(value)}</span>;
}

export const StageBadge = ({ stage }: { stage: string }) => <span className={`${base} ${TONE.blue}`}>{humanize(stage)}</span>;
export const SyntheticTag = () => <span className={`${base} ${TONE.slate}`} title="Synthetic or simulated data">SYNTHETIC</span>;

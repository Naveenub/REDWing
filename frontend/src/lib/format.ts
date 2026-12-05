export const SEVERITY_LABEL: Record<number, string> = { 1: "SEV-1 Critical", 2: "SEV-2 High", 3: "SEV-3 Medium", 4: "SEV-4 Low" };
export const PRIORITY_LABEL: Record<number, string> = { 1: "Critical", 2: "High", 3: "Medium", 4: "Low" };

export function fmtTime(iso: string | null | undefined): string {
  if (!iso) return "none";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? "invalid date" : d.toISOString().replace("T", " ").slice(0, 16) + " UTC";
}

export function fmtDuration(seconds: number | null | undefined): string {
  if (seconds == null) return "not computable";
  if (seconds < 90) return `${Math.round(seconds)} s`;
  if (seconds < 5400) return `${Math.round(seconds / 60)} min`;
  if (seconds < 172800) return `${(seconds / 3600).toFixed(1)} h`;
  return `${(seconds / 86400).toFixed(1)} d`;
}

export const humanize = (s: string) => s.replace(/[_-]+/g, " ");
export const shortId = (id: string) => id.slice(0, 8);
export const pct = (v: number | null | undefined) => (v == null ? "n/a" : `${Math.round(v * 100)}%`);

"use client";
import { useId, type ButtonHTMLAttributes, type ReactNode } from "react";
import type { ApiError } from "@/lib/api";

export function Section({ title, actions, children }: { title: string; actions?: ReactNode; children: ReactNode }) {
  const id = useId();
  return (
    <section aria-labelledby={id} className="rounded-lg border border-slate-300 bg-white p-4 dark:border-slate-700 dark:bg-slate-900">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <h2 id={id} className="text-base font-semibold">{title}</h2>
        {actions}
      </div>
      {children}
    </section>
  );
}

const ALERT = {
  error: "border-red-700 bg-red-50 text-red-900 dark:bg-red-950 dark:text-red-100",
  warn: "border-amber-700 bg-amber-50 text-amber-900 dark:bg-amber-950 dark:text-amber-100",
  info: "border-sky-700 bg-sky-50 text-sky-900 dark:bg-sky-950 dark:text-sky-100",
  success: "border-green-700 bg-green-50 text-green-900 dark:bg-green-950 dark:text-green-100",
};

export function Alert({ kind = "info", children }: { kind?: keyof typeof ALERT; children: ReactNode }) {
  return (
    <div role={kind === "error" ? "alert" : "status"} className={`rounded border-l-4 px-3 py-2 text-sm ${ALERT[kind]}`}>
      {children}
    </div>
  );
}

export function ErrorBox({ error, onRetry }: { error: ApiError | string; onRetry?: () => void }) {
  const text = typeof error === "string" ? error : `${error.status}: ${error.detail}`;
  return (
    <Alert kind="error">
      {text}
      {onRetry && <button className="ml-3 underline" onClick={onRetry}>Retry</button>}
    </Alert>
  );
}

export const Loading = ({ what = "data" }: { what?: string }) => <p role="status" className="text-sm text-slate-600 dark:text-slate-400">Loading {what}…</p>;
export const Empty = ({ children }: { children: ReactNode }) => <p className="text-sm text-slate-600 dark:text-slate-400">{children}</p>;

type BtnProps = ButtonHTMLAttributes<HTMLButtonElement> & { variant?: "primary" | "danger" | "ghost"; busy?: boolean };
export function Button({ variant = "ghost", busy, children, disabled, className = "", ...rest }: BtnProps) {
  const base = "rounded px-3 py-1.5 text-sm font-medium disabled:cursor-not-allowed disabled:opacity-50";
  const tone = {
    primary: "bg-blue-700 text-white hover:bg-blue-800",
    danger: "bg-red-700 text-white hover:bg-red-800",
    ghost: "border border-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800",
  }[variant];
  return (
    <button type="button" className={`${base} ${tone} ${className}`} disabled={disabled || busy} aria-busy={busy || undefined} {...rest}>
      {busy ? "Working…" : children}
    </button>
  );
}

export function Field({ label, hint, children }: { label: string; hint?: string; children: (id: string) => ReactNode }) {
  const id = useId();
  return (
    <div className="flex flex-col gap-1">
      <label htmlFor={id} className="text-sm font-medium">{label}</label>
      {children(id)}
      {hint && <p className="text-xs text-slate-600 dark:text-slate-400">{hint}</p>}
    </div>
  );
}

export const inputCls = "w-full rounded border border-slate-400 bg-white px-2 py-1.5 text-sm dark:bg-slate-950";

export function Table({ caption, head, children, empty }: { caption: string; head: string[]; children: ReactNode; empty?: string }) {
  const rows = Array.isArray(children) ? children.length : children ? 1 : 0;
  if (!rows && empty) return <Empty>{empty}</Empty>;
  return (
    <div className="overflow-x-auto">
      <table className="w-full min-w-[32rem] border-collapse text-left text-sm">
        <caption className="sr-only">{caption}</caption>
        <thead>
          <tr className="border-b border-slate-400">
            {head.map((h) => <th key={h} scope="col" className="px-2 py-1.5 font-semibold">{h}</th>)}
          </tr>
        </thead>
        <tbody className="[&>tr]:border-b [&>tr]:border-slate-200 dark:[&>tr]:border-slate-800">{children}</tbody>
      </table>
    </div>
  );
}
export const Td = ({ children, className = "", ...rest }: { children: ReactNode; className?: string } & Record<string, unknown>) => <td className={`px-2 py-1.5 align-top ${className}`} {...rest}>{children}</td>;

export function Stat({ label, value, hint }: { label: string; value: ReactNode; hint?: string }) {
  return (
    <div className="rounded-lg border border-slate-300 p-3 dark:border-slate-700">
      <dt className="text-xs uppercase tracking-wide text-slate-600 dark:text-slate-400">{label}</dt>
      <dd>
        <span className="text-2xl font-semibold">{value}</span>
        {hint && <span className="block text-xs text-slate-600 dark:text-slate-400">{hint}</span>}
      </dd>
    </div>
  );
}

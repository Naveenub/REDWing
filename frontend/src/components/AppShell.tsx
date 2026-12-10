"use client";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useEffect, type ReactNode } from "react";
import { useAuth } from "@/lib/auth";
import { humanize } from "@/lib/format";
import { Loading } from "./ui";

const NAV = [
  { href: "/", label: "Command Center" },
  { href: "/analytics", label: "Post-incident analytics" },
  { href: "/detection", label: "Detection engineering" },
  { href: "/integrations", label: "Integrations" },
  { href: "/playbooks", label: "Playbooks (planned)" },
];

export function AppShell({ children }: { children: ReactNode }) {
  const { user, loading, signOut } = useAuth();
  const router = useRouter();
  const path = usePathname();

  useEffect(() => {
    if (!loading && !user) router.replace("/login");
  }, [loading, user, router]);

  if (loading || !user) return <div className="p-6"><Loading what="session" /></div>;

  return (
    <div className="min-h-screen">
      <a href="#main" className="sr-only focus:not-sr-only focus:absolute focus:left-2 focus:top-2 focus:bg-white focus:p-2 focus:text-black">Skip to main content</a>
      <div className="bg-amber-200 px-4 py-1 text-center text-xs font-medium text-amber-950">
        Development sign-in: authentication is SIMULATED (X-User-Id). Execution adapters are dry-run. Do not use with real incidents.
      </div>
      <header className="border-b border-slate-300 dark:border-slate-700">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-3 px-4 py-2">
          <div className="flex flex-wrap items-center gap-4">
            <Link href="/" className="text-lg font-bold">REDWing</Link>
            <nav aria-label="Primary" className="flex flex-wrap gap-3 text-sm">
              {NAV.map((n) => (
                <Link key={n.href} href={n.href} aria-current={path === n.href ? "page" : undefined}
                  className={path === n.href ? "font-semibold underline" : "hover:underline"}>{n.label}</Link>
              ))}
            </nav>
          </div>
          <div className="flex items-center gap-3 text-sm">
            <span data-testid="whoami">{user.email} <span className="rounded border border-slate-500 px-1 text-xs">{humanize(user.role)}</span></span>
            <button className="underline" onClick={() => { signOut(); router.replace("/login"); }}>Sign out</button>
          </div>
        </div>
      </header>
      <main id="main" className="mx-auto max-w-7xl space-y-4 px-4 py-4">{children}</main>
    </div>
  );
}

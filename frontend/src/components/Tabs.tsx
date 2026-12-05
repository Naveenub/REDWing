"use client";
import { useId, useRef, useState, type KeyboardEvent, type ReactNode } from "react";

export interface TabDef { id: string; label: string; render: () => ReactNode }

export function Tabs({ tabs, label }: { tabs: TabDef[]; label: string }) {
  const [active, setActive] = useState(tabs[0].id);
  const uid = useId();
  const refs = useRef<Record<string, HTMLButtonElement | null>>({});

  const onKey = (e: KeyboardEvent, i: number) => {
    const move = { ArrowRight: 1, ArrowLeft: -1 }[e.key as "ArrowRight" | "ArrowLeft"];
    const to = e.key === "Home" ? 0 : e.key === "End" ? tabs.length - 1 : move ? (i + move + tabs.length) % tabs.length : null;
    if (to === null) return;
    e.preventDefault();
    setActive(tabs[to].id);
    refs.current[tabs[to].id]?.focus();
  };

  return (
    <div>
      <div role="tablist" aria-label={label} className="flex flex-wrap gap-1 border-b border-slate-400">
        {tabs.map((t, i) => (
          <button
            key={t.id}
            ref={(el) => { refs.current[t.id] = el; }}
            role="tab"
            id={`${uid}-tab-${t.id}`}
            aria-selected={active === t.id}
            aria-controls={`${uid}-panel-${t.id}`}
            tabIndex={active === t.id ? 0 : -1}
            onClick={() => setActive(t.id)}
            onKeyDown={(e) => onKey(e, i)}
            className={`-mb-px rounded-t border border-b-0 px-3 py-1.5 text-sm font-medium ${active === t.id ? "border-slate-400 bg-white dark:bg-slate-900" : "border-transparent text-slate-700 hover:underline dark:text-slate-300"}`}
          >
            {t.label}
          </button>
        ))}
      </div>
      {tabs.map((t) => active === t.id && (
        <div key={t.id} role="tabpanel" id={`${uid}-panel-${t.id}`} aria-labelledby={`${uid}-tab-${t.id}`} tabIndex={0} className="mt-4 space-y-4">
          {t.render()}
        </div>
      ))}
    </div>
  );
}

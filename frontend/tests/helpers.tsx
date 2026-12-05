import { render } from "@testing-library/react";
import type { ReactElement } from "react";
import { vi } from "vitest";
import { sessionStore } from "@/lib/api";
import { AuthProvider } from "@/lib/auth";
import type { Role } from "@/lib/types";

export const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

type Handler = (req: { url: string; method: string; body: unknown; headers: Headers }) => Response | Promise<Response>;

/** Routes are keyed "METHOD /path" (query string included when present). Unmatched calls fail the test loudly. */
export function mockApi(routes: Record<string, Handler | unknown>) {
  const calls: { key: string; body: unknown; headers: Headers }[] = [];
  vi.stubGlobal("fetch", vi.fn(async (input: string, init: RequestInit = {}) => {
    const method = (init.method ?? "GET").toUpperCase();
    const path = String(input).replace(/^\/api/, "");
    const key = `${method} ${path}`;
    const body = init.body ? JSON.parse(String(init.body)) : undefined;
    const headers = new Headers(init.headers);
    calls.push({ key, body, headers });
    const h = routes[key];
    if (h === undefined) throw new Error(`unmocked request: ${key}`);
    return typeof h === "function" ? (h as Handler)({ url: path, method, body, headers }) : json(h);
  }));
  return calls;
}

export const USERS = [
  { id: "u-analyst", email: "analyst@acme.test", role: "analyst" },
  { id: "u-cmd", email: "cmd@acme.test", role: "incident_commander" },
  { id: "u-cmd2", email: "cmd2@acme.test", role: "incident_commander" },
  { id: "u-approver", email: "approver@acme.test", role: "approver" },
  { id: "u-viewer", email: "viewer@acme.test", role: "viewer" },
];

export function renderAs(role: Role, id: string, ui: ReactElement, routes: Record<string, Handler | unknown> = {}) {
  sessionStore.set(id);
  const calls = mockApi({ "GET /me": { id, email: `${id}@acme.test`, role, org_id: "org" }, "GET /users": USERS, ...routes });
  return { calls, ...render(<AuthProvider>{ui}</AuthProvider>) };
}

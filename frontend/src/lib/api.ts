export class ApiError extends Error {
  constructor(public status: number, public detail: string) {
    super(detail);
    this.name = "ApiError";
  }
}

const KEY = "redwing.userId";
let memory: string | null = null;

/** Development sign-in only: the API's SIMULATED auth reads an X-User-Id header. OIDC is planned. */
export const sessionStore = {
  get(): string | null {
    if (typeof window === "undefined") return memory;
    return window.sessionStorage.getItem(KEY) ?? memory;
  },
  set(id: string) {
    memory = id;
    if (typeof window !== "undefined") window.sessionStorage.setItem(KEY, id);
  },
  clear() {
    memory = null;
    if (typeof window !== "undefined") window.sessionStorage.removeItem(KEY);
  },
};

export const API_BASE = process.env.NEXT_PUBLIC_API_BASE ?? "/api";

type Init = Omit<RequestInit, "body"> & { json?: unknown };

export async function api<T>(path: string, init: Init = {}): Promise<T> {
  const headers = new Headers(init.headers);
  const uid = sessionStore.get();
  if (uid) headers.set("X-User-Id", uid);
  let body: BodyInit | undefined;
  if (init.json !== undefined) {
    headers.set("Content-Type", "application/json");
    body = JSON.stringify(init.json);
  }
  const { json: _json, ...rest } = init;
  const res = await fetch(`${API_BASE}${path}`, { ...rest, headers, body });
  if (!res.ok) {
    let detail = res.statusText || `HTTP ${res.status}`;
    try {
      const j = await res.json();
      detail = typeof j.detail === "string" ? j.detail : JSON.stringify(j.detail ?? j);
    } catch {
      /* keep status text */
    }
    throw new ApiError(res.status, detail);
  }
  const ct = res.headers.get("content-type") ?? "";
  return (ct.includes("json") ? res.json() : res.text()) as Promise<T>;
}

export const post = <T>(path: string, json: unknown = {}) => api<T>(path, { method: "POST", json });

/** The export endpoints need the auth header, so a plain link cannot be used. */
export async function downloadExport(reportId: string, format: "md" | "json" | "pdf"): Promise<void> {
  const headers = new Headers();
  const uid = sessionStore.get();
  if (uid) headers.set("X-User-Id", uid);
  const res = await fetch(`${API_BASE}/reports/${reportId}/export?format=${format}`, { headers });
  if (!res.ok) throw new ApiError(res.status, res.statusText);
  const url = URL.createObjectURL(await res.blob());
  const a = document.createElement("a");
  a.href = url;
  a.download = `report-${reportId}.${format}`;
  a.click();
  URL.revokeObjectURL(url);
}

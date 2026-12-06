"use client";
import { useCallback, useEffect, useRef, useState } from "react";
import { api, ApiError } from "./api";
import type { UserLite } from "./types";

export function useFetch<T>(path: string | null) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const [loading, setLoading] = useState(path !== null);
  const [tick, setTick] = useState(0);
  const seq = useRef(0);
  const dataRef = useRef<T | null>(null);
  const pathRef = useRef(path);

  useEffect(() => {
    if (path === null) return;
    if (pathRef.current !== path) {  // a different resource: do not show the old one
      pathRef.current = path;
      dataRef.current = null;
      setData(null);
    }
    const mine = ++seq.current;
    setLoading(dataRef.current === null);  // a refresh keeps showing current data; only a first load shows "Loading"
    api<T>(path)
      .then((d) => { if (mine === seq.current) { dataRef.current = d; setData(d); setError(null); } })
      .catch((e) => mine === seq.current && setError(e instanceof ApiError ? e : new ApiError(0, String(e))))
      .finally(() => mine === seq.current && setLoading(false));
  }, [path, tick]);

  const reload = useCallback(() => setTick((t) => t + 1), []);
  return { data, error, loading, reload };
}

export function useUsers() {
  const { data } = useFetch<UserLite[]>("/users");
  const byId = new Map((data ?? []).map((u) => [u.id, u]));
  return { users: data ?? [], name: (id: string | null | undefined) => (id ? byId.get(id)?.email ?? id.slice(0, 8) : "unassigned") };
}

/** Runs a mutation, reports server errors verbatim (the server is the authority), then reloads. */
export function useAction(onDone?: () => void) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const run = useCallback(async (fn: () => Promise<unknown>, success?: string): Promise<boolean> => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      await fn();
      if (success) setNotice(success);
      onDone?.();
      return true;
    } catch (e) {
      setError(e instanceof ApiError ? `${e.status}: ${e.detail}` : e instanceof Error ? e.message : String(e));
      return false;
    } finally {
      setBusy(false);
    }
  }, [onDone]);
  return { run, busy, error, notice, clear: () => (setError(null), setNotice(null)) };
}

"use client";
import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { api, ApiError, sessionStore } from "./api";
import type { Me } from "./types";

interface AuthState { user: Me | null; loading: boolean; error: string | null; signIn: (id: string) => Promise<boolean>; signOut: () => void }
const Ctx = createContext<AuthState | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<Me | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    if (!sessionStore.get()) { setUser(null); setLoading(false); return; }
    try {
      setUser(await api<Me>("/me"));
      setError(null);
    } catch (e) {
      sessionStore.clear();
      setUser(null);
      setError(e instanceof ApiError ? e.detail : "cannot reach the API");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => { void load(); }, [load]);

  const signIn = useCallback(async (id: string) => {
    sessionStore.set(id.trim());
    setLoading(true);
    await load();
    return sessionStore.get() !== null;
  }, [load]);

  const signOut = useCallback(() => { sessionStore.clear(); setUser(null); }, []);
  const value = useMemo(() => ({ user, loading, error, signIn, signOut }), [user, loading, error, signIn, signOut]);
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useAuth(): AuthState {
  const v = useContext(Ctx);
  if (!v) throw new Error("useAuth outside AuthProvider");
  return v;
}

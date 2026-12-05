"use client";
import { useRouter } from "next/navigation";
import { useState, type FormEvent } from "react";
import { Alert, Button, Field, inputCls } from "@/components/ui";
import { useAuth } from "@/lib/auth";

export default function LoginPage() {
  const { signIn, error, loading } = useAuth();
  const router = useRouter();
  const [id, setId] = useState("");

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (await signIn(id)) router.replace("/");
  }

  return (
    <main className="mx-auto max-w-md space-y-4 p-6">
      <h1 className="text-xl font-semibold">REDWing sign-in</h1>
      <Alert kind="warn">Development sign-in. The API's authentication is SIMULATED: it trusts the user id you enter. Run <code>python -m app.cli</code> to print seeded ids. OIDC is planned.</Alert>
      <form onSubmit={submit} className="space-y-3">
        <Field label="User id (UUID)">{(fid) => <input id={fid} className={inputCls} value={id} onChange={(e) => setId(e.target.value)} autoComplete="off" required />}</Field>
        <Button variant="primary" type="submit" busy={loading}>Sign in</Button>
        {error && <Alert kind="error">Sign-in failed: {error}</Alert>}
      </form>
    </main>
  );
}

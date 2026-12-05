"use client";
import { AppShell } from "@/components/AppShell";
import { PlannedFeature } from "@/components/PlannedFeature";

export default function Page() {
  return (
    <AppShell>
      <PlannedFeature title="Playbook management" planned={["Version-controlled playbooks for the twelve required scenarios", "Playbook execution status and approval requirements", "Version history and review"]} />
    </AppShell>
  );
}

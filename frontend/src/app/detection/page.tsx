"use client";
import { AppShell } from "@/components/AppShell";
import { PlannedFeature } from "@/components/PlannedFeature";

export default function Page() {
  return (
    <AppShell>
      <PlannedFeature title="Detection engineering" planned={["Detection rule inventory and versioning", "Positive/negative synthetic tests and regression runs", "Coverage matrix across identity, endpoint, cloud, network, Kubernetes, data, application and CI/CD", "False-positive trends and gap reporting"]} />
    </AppShell>
  );
}

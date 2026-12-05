import { Alert, Section } from "./ui";

export function PlannedFeature({ title, planned }: { title: string; planned: string[] }) {
  return (
    <div className="space-y-4">
      <h1 className="text-xl font-semibold">{title}</h1>
      <Alert kind="warn"><strong>Not implemented in this release.</strong> The API has no endpoints for this area, so this page shows nothing instead of mock data.</Alert>
      <Section title="Planned">
        <ul className="list-disc pl-5 text-sm">{planned.map((p) => <li key={p}>{p}</li>)}</ul>
      </Section>
    </div>
  );
}

import type { Incident, Me } from "@/lib/types";

export interface TabProps { iid: string; incident: Incident; reloadIncident: () => void }

/** UI hint mirroring the server rule: analysts own triage; later stages belong to the assigned commander or an admin. */
export function mayAdvance(user: Me, incident: Incident, to: string, analystStages: string[]): boolean {
  if (user.role === "agent") return false;
  if (analystStages.includes(to)) return ["analyst", "incident_commander", "security_admin"].includes(user.role);
  return user.role === "security_admin" || user.id === incident.commander_id;
}

export const uuid = () => (typeof crypto !== "undefined" && "randomUUID" in crypto ? crypto.randomUUID() : String(Date.now()) + Math.random());

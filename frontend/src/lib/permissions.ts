import perms from "./permissions.generated.json";
import life from "./lifecycle.generated.json";
import type { Role } from "./types";

const table = perms.permissions as Record<string, string[]>;

/** UI hint only. Generated from the backend rules; the server still enforces every request. */
export function can(role: Role | undefined, permission: string): boolean {
  return !!role && (table[permission] ?? []).includes(role);
}

export const closureChecks: string[] = life.closureChecks;
export const analystStages: string[] = life.analystStages;
export function nextStages(stage: string): string[] {
  return (life.transitions as Record<string, string[]>)[stage] ?? [];
}
export const knownPermissions = Object.keys(table);

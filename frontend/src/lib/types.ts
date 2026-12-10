// Hand-written shapes for the fields the UI reads. tests/live.test.ts checks them against a running API.
export type Role = "viewer" | "analyst" | "incident_commander" | "approver" | "security_admin" | "agent" | "compliance_legal";

export interface Me { id: string; email: string; role: Role; org_id: string }
export interface UserLite { id: string; email: string; role: Role }

export interface Incident {
  id: string; title: string; category: string; severity: number | null;
  severity_rationale: { score?: number; max_score?: number; floors_applied?: string[]; override?: { reason: string } };
  stage: string; commander_id: string | null; closure_checklist: Record<string, boolean>; synthetic: boolean;
}
export interface Transition { id: string; from_stage: string; to_stage: string; actor_id: string; reason: string; at: string }
export interface Evidence {
  id: string; source_system: string; source_event_id: string; event_type: string; affected_entity: string;
  event_ts: string; raw_sha256: string; synthetic: boolean;
}
export interface Finding { id: string; kind: string; statement: string; evidence_ids: string[]; unknowns: string[] }
export interface Approval { approver_id: string; approved: boolean; comment: string; at: string }
export interface ActionItem {
  id: string; incident_id: string; kind: string; level: number; status: string; params: Record<string, unknown>;
  rationale: string; requested_by: string; expires_at: string | null; executed_at: string | null;
  execution_result: { simulated?: boolean; note?: string }; required_approvals: number; approvals: Approval[];
}
export interface Workstream { id: string; name: string; objective: string; owner_id: string; status: string }
export interface Task { id: string; workstream_id: string; title: string; owner_id: string; status: string; blocked_reason: string }
export interface Decision { id: string; title: string; chosen_option: string; rationale: string; decided_by: string }
export interface Handoff {
  id: string; status: string; from: string; to: string; note: string;
  snapshot: {
    stage?: string; severity?: number | null; confirmed_findings?: unknown[]; unresolved_hypotheses?: unknown[];
    open_tasks?: unknown[]; pending_approvals?: unknown[]; active_workstreams?: unknown[]; not_recorded?: string[];
  };
}
export interface Remediation {
  id: string; title: string; category: string; status: string; priority: number; priority_provisional: boolean;
  owner_id: string | null; due_at: string | null; auto_generated: boolean; verified_at: string | null; escalations: number;
}
export interface RoadmapRow { id: string; incident_id: string; title: string; priority: number; status: string; owner_id: string | null; due_at: string | null; overdue: boolean }
export interface Roadmap { critical: RoadmapRow[]; high: RoadmapRow[]; medium: RoadmapRow[]; low: RoadmapRow[]; overdue: RoadmapRow[]; blocked: RoadmapRow[]; unowned: RoadmapRow[] }
export interface InspectionRec {
  id: string; category: string; status: string; verification_status: string; failed_checks: string[]; residual_risks: string[];
  checks: { check: string; status: string }[]; data_exposure: string; owner_id: string;
}
export interface HuntRec { id: string; status: string; assessment: string; indicators: { type: string; value: string }[]; coverage_limitations: string[] }
export interface RcaRec { id: string; version: number; status: string; root_cause_status: string; causes: { kind: string; statement: string }[] }
export interface ReportRec {
  id: string; type: string; version: number; status: string; synthetic: boolean; generated_at: string;
  missing_information: string[]; author_id: string;
}
export interface Lesson { id: string; aspect: string; verdict: string; observation: string }
export interface ImprovementRec { id: string; title: string; theme: string; type: string; owner_id: string; priority: number; target_date: string; status: string }
export interface Analytics {
  incidents: { total: number; closed: number; reopened_events: number; reopened_incidents: number };
  inspections: { completed: number; incomplete_justified: number; outstanding: number; open_residual_risks: number };
  corrective_actions: {
    by_priority: Record<string, number>; by_status: Record<string, number>; overdue: number; blocked: number;
    verified_or_closed: number; implemented_unverified: number; completion_rate: number | null; avg_seconds_to_verified: number | null;
  };
  recurring_root_causes: { theme: string; incident_count: number }[];
  recurring_improvement_themes: { theme: string; incident_count: number; open: number }[];
  detection_gaps_in_approved_analyses: number;
  improvements: { total: number; overdue: number };
  repeat_incident_trends: { by_category: Record<string, number>; repeat_categories: string[] };
  data_classification: { synthetic_incidents: number; total_incidents: number; includes_synthetic: boolean; synthetic_only: boolean };
}

export interface TelemetryRec { id: string; name: string; domain: string; status: string; notes: string; observed_incident_events: number; last_observed_event: string | null }
export interface FeedbackStats {
  counts: Record<string, number>; decided: number; insufficient_data: boolean;
  false_positive_rate: number | null; precision: number | null; note: string | null;
}
export interface RuleRow {
  id: string; name: string; format: string; domain: string; status: string; version: number; title: string; level: string | null;
  mitre: string[]; telemetry_sources: string[]; engine_support: string;
  validation: { status: string; reason: string }; tests: { positive: number; negative: number };
  last_run: { version: number; passed: boolean; ran_at: string; regressions: number } | null; feedback: FeedbackStats;
}
export interface RuleDetail extends Omit<RuleRow, "tests"> {
  versions: { version: number; sha256: string; engine_support: string; change_note: string; created_at: string; content: string }[];
  tests: { id: string; name: string; kind: string; event: Record<string, unknown> }[];
  runs: { id: string; version: number; passed: boolean; ran_at: string; regressions: { name: string; previous_version: number }[];
    results: { name: string; kind: string; passed: boolean; error: string | null }[] }[];
}
export interface CoverageRow { domain: string; technique: string; origin: string; priority: number; incidents: string[]; effective: boolean; reasons: string[]; rule_ids: string[] }
export interface Coverage {
  matrix: { domain: string; rules: number; validated: number; failed_or_stale: number; unvalidated_or_incomplete: number; untestable: number;
    telemetry: Record<string, number>; declared_techniques: string[]; effective_techniques: string[]; gaps: number }[];
  gaps: CoverageRow[]; covered: CoverageRow[]; note: string;
}
export interface Recommendation { type: string; priority_hint: number; title: string; reason: string }
export interface TestSuggestions { positive: Record<string, unknown>[]; negative: Record<string, unknown>[]; notes: string[] }

export interface AdapterInfo { name: string; kind: string; domain: string | null; source_system: string; live_supported: boolean; produces_alerts: boolean; schema_note: string }
export interface Health {
  status: string; reason: string; consecutive_failures: number; last_attempt_at: string | null; last_success_at: string | null;
  last_error_kind: string | null; expected_interval_s: number; registry_status: string | null; registry_hint: string | null;
}
export interface Connector {
  id: string; name: string; adapter: string; kind: string; mode: string; simulated: boolean; settings: Record<string, unknown>;
  secret_ref: string | null; secret_env_var: string | null; enabled: boolean; source_system: string; total_ingested: number; health: Health;
}
export interface SyncRunRec {
  id: string; status: string; pages: number; fetched: number; ingested: number; duplicates: number; event_errors: number; retries: number;
  waited_ms: number; error_kind: string | null; error: string | null; samples: { error: string; event_hint: string }[]; synthetic: boolean;
  started_at: string; finished_at: string | null;
}
export interface ConnectorDetail extends Connector { runs: SyncRunRec[] }
export interface SelfTest { adapter: string; passed: boolean; note: string; checks: { name: string; passed: boolean; detail: string }[] }
export interface TelemetryEventRec {
  id: string; connector_id: string; source_system: string; source_event_id: string; event_type: string; entity: string; event_ts: string;
  alert: boolean; severity_hint: string | null; mitre_technique: string | null; summary: string; synthetic: boolean; raw_sha256: string;
}

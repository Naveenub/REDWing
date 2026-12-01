"""LangGraph orchestrator. Bounded steps, per-call timeout, bounded retries, loop detection, dead-letter,
idempotent steps, validated state. Agents propose; only validated proposals reach services, and every
disruptive action still waits for human approval."""
from __future__ import annotations

import hashlib
import json
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from dataclasses import dataclass, field
from typing import Callable, TypedDict

from langgraph.graph import END, StateGraph
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import services as svc
from app.agents import sanitize
from app.agents.backends import AgentBackend
from app.agents.schemas import (
    AgentInput, AgentOutput, EvidenceDigest, FindingDigest, FindingProposal, Recommendation, RunState,
)
from app.agents.toolbox import AGENT_ACTIONS, AGENT_FINDING_KINDS, PARAM_KEYS, ToolBox, ToolDenied
from app.domain import audit
from app.domain.enums import ActionLevel, FindingKind, Role
from app.models import AgentRecommendation, AgentRun, AgentStepCache, User, now

HANDLED = (ToolDenied, svc.Forbidden, svc.Invalid, svc.Conflict, svc.NotFound)
# What each agent is allowed to emit. Anything else is rejected, never executed.
CAPABILITIES = {"command": "recs_no_action", "threat_investigation": "findings", "containment_advisor": "recs"}


class AgentTimeout(Exception): ...


@dataclass
class OrchestratorConfig:
    max_steps: int = 20
    max_retries: int = 2
    node_timeout: float = 5.0
    backoff_base: float = 0.2
    sleeper: Callable[[float], None] = time.sleep


@dataclass
class RunResult:
    run_id: uuid.UUID
    status: str
    reason: str
    steps: int
    node_history: list[str]
    findings_committed: list[str] = field(default_factory=list)
    actions_requested: list[str] = field(default_factory=list)
    recommendations: int = 0
    rejected: list[dict] = field(default_factory=list)
    injection_flags: list[str] = field(default_factory=list)


class G(TypedDict):
    s: RunState


def _fp(name: str, s: RunState) -> str:
    body = json.dumps([name, sorted(str(e.id) for e in s.digest), sorted(s.committed_findings),
                       sorted(s.actions_requested)])
    return hashlib.sha256(body.encode()).hexdigest()[:16]


class Orchestrator:
    def __init__(self, session: Session, backend: AgentBackend, cfg: OrchestratorConfig | None = None):
        self.s, self.backend, self.cfg = session, backend, cfg or OrchestratorConfig()

    # ------------------------------------------------------------------ public
    def run(self, triggered_by: User, agent_user: User, incident_id: uuid.UUID) -> RunResult:
        svc._require(self.s, triggered_by, "agent.run", "incident", incident_id)
        inc = svc.get_incident(self.s, triggered_by, incident_id)
        if Role(agent_user.role) != Role.AGENT or agent_user.org_id != triggered_by.org_id:
            raise svc.Invalid("agent identity must be an agent-role user in the same organization")
        self.agent_user, self.tools = agent_user, ToolBox(self.s, agent_user)
        self.row = AgentRun(org_id=inc.org_id, incident_id=inc.id, triggered_by=triggered_by.id,
                            agent_user_id=agent_user.id, backend=self.backend.name, status="running")
        self.s.add(self.row)
        self.s.flush()
        audit.record(self.s, inc.org_id, triggered_by.id, "agent.run_started", "agent_run", self.row.id,
                     {"incident": str(inc.id), "backend": self.backend.name})
        self.s.commit()
        init = RunState(run_id=self.row.id, incident_id=inc.id, org_id=inc.org_id)
        out = self._graph().invoke({"s": init}, config={"recursion_limit": self.cfg.max_steps * 2 + 25})["s"]
        return RunResult(run_id=out.run_id, status=out.status, reason=out.reason, steps=out.steps,
                         node_history=out.node_history, findings_committed=out.committed_findings,
                         actions_requested=out.actions_requested, recommendations=len(out.recommendations),
                         rejected=out.rejected, injection_flags=out.injection_flags)

    # ------------------------------------------------------------------ graph
    def _graph(self):
        g = StateGraph(G)
        nodes = [("load_context", self._load_context), ("command", self._command),
                 ("investigate", self._investigate), ("commit_findings", self._commit_findings),
                 ("advise", self._advise), ("commit_actions", self._commit_actions)]
        for name, fn in nodes:
            g.add_node(name, self._guard(name, fn))
        g.add_node("finish", self._finish)
        g.set_entry_point("load_context")
        names = [n for n, _ in nodes]
        for a, b in zip(names, names[1:]):
            g.add_conditional_edges(a, lambda gs, b=b: b if gs["s"].status == "running" else "finish",
                                    {b: b, "finish": "finish"})
        g.add_conditional_edges(
            "commit_actions",
            lambda gs: "investigate" if gs["s"].status == "running" and gs["s"].needs_followup else "finish",
            {"investigate": "investigate", "finish": "finish"})
        g.add_edge("finish", END)
        return g.compile()

    def _guard(self, name: str, fn: Callable[[RunState], RunState]):
        def node(gs: G):
            s = gs["s"]
            if s.status != "running":
                return gs
            s = s.model_copy(deep=True)
            if s.steps >= self.cfg.max_steps:
                s.status, s.reason = "aborted", "step_budget"
                return {"s": s}
            fp = _fp(name, s)
            if fp in s.seen:
                s.status, s.reason = "aborted", "loop_detected"
                return {"s": s}
            s.seen.append(fp)
            s.steps += 1
            s.node_history.append(name)
            err: Exception | None = None
            for attempt in range(self.cfg.max_retries + 1):
                try:
                    new = fn(s.model_copy(deep=True))
                    return {"s": RunState.model_validate(new.model_dump())}  # validate every state update
                except Exception as e:  # noqa: BLE001 - bounded retry, then dead-letter
                    err = e
                    self.s.rollback()
                    s.retries[name] = attempt + 1
                    if attempt < self.cfg.max_retries:
                        self.cfg.sleeper(self.cfg.backoff_base * (2 ** attempt))
            s.status, s.reason = "dead_letter", f"{name}: {type(err).__name__}: {str(err)[:300]}"
            return {"s": s}
        return node

    # ------------------------------------------------------------------ helpers
    def _reject(self, s: RunState, agent: str, item: str, reason: str, outcome: str = "rejected"):
        s.rejected.append({"agent": agent, "item": item[:200], "reason": reason, "outcome": outcome})
        audit.record(self.s, s.org_id, self.agent_user.id, f"agent.output_{outcome}", "agent_run", s.run_id,
                     {"agent": agent, "item": item[:200], "reason": reason})
        self.s.commit()

    def _call_backend(self, agent: str, s: RunState, findings: list[FindingDigest]) -> AgentOutput:
        payload = AgentInput(agent=agent, incident_id=s.incident_id, category=s.category, severity=s.severity,
                             stage=s.stage, evidence=s.digest, findings=findings)
        key = hashlib.sha256(f"{s.incident_id}|{payload.model_dump_json()}".encode()).hexdigest()
        hit = self.s.scalars(select(AgentStepCache).where(AgentStepCache.org_id == s.org_id,
                                                          AgentStepCache.key == key)).first()
        if hit:
            return AgentOutput.model_validate(hit.output)
        ex = ThreadPoolExecutor(max_workers=1)  # backend runs pure compute: no DB access inside the thread
        fut = ex.submit(self.backend.run, agent, payload)
        try:
            raw = fut.result(timeout=self.cfg.node_timeout)
        except FutureTimeout:
            raise AgentTimeout(f"{agent} exceeded {self.cfg.node_timeout}s")
        finally:
            ex.shutdown(wait=False, cancel_futures=True)
        out = AgentOutput.model_validate(raw)  # schema failure => node failure => retry => dead-letter
        self.s.add(AgentStepCache(org_id=s.org_id, key=key, output=out.model_dump(mode="json")))
        self.s.commit()
        return out

    def _finding_digests(self, s: RunState) -> list[FindingDigest]:
        ent = {e.id: e.affected_entity for e in s.digest}
        rows = self.tools.call("command", "read_findings", s.incident_id)
        return [FindingDigest(id=f.id, kind=f.kind, statement=f.statement,
                              evidence_ids=[uuid.UUID(i) for i in f.evidence_ids],
                              entities=sorted({ent[uuid.UUID(i)] for i in f.evidence_ids if uuid.UUID(i) in ent}))
                for f in rows]

    # ------------------------------------------------------------------ nodes
    def _load_context(self, s: RunState) -> RunState:
        inc = self.tools.call("command", "read_incident", s.incident_id)
        s.category, s.severity, s.stage = inc.category, inc.severity, inc.stage
        digest, flags = [], []
        for e in self.tools.call("command", "read_evidence", s.incident_id):
            tags = sanitize.screen(json.loads(e.raw_canonical))
            if tags:
                flags.append(f"{e.id}:{','.join(tags)}")
                audit.record(self.s, s.org_id, self.agent_user.id, "agent.injection_suspected", "evidence", e.id,
                             {"tags": tags, "run": str(s.run_id)})
            digest.append(EvidenceDigest(
                id=e.id, source_system=e.source_system, event_type=e.event_type, affected_entity=e.affected_entity,
                event_ts=e.event_ts.isoformat(), raw_sha256=e.raw_sha256, injection_suspected=bool(tags),
                untrusted_excerpt="[withheld: instruction-like content]" if tags else sanitize.excerpt(e.raw_canonical)))
        self.s.commit()
        s.digest, s.injection_flags = digest, flags
        return s

    def _command(self, s: RunState) -> RunState:
        out = self._call_backend("command", s, self._finding_digests(s))
        for f in out.findings:
            self._reject(s, "command", f.statement, "command agent may not propose findings")
        for r in out.recommendations:
            if r.action is not None:
                self._reject(s, "command", r.recommendation, "command agent may not propose actions")
            else:
                s.pending_recs.append(r)
        return s

    def _investigate(self, s: RunState) -> RunState:
        out = self._call_backend("threat_investigation", s, self._finding_digests(s))
        s.pending_findings = list(out.findings)
        s.needs_followup = out.needs_followup
        for r in out.recommendations:
            self._reject(s, "threat_investigation", r.recommendation, "investigation agent may not propose recommendations")
        return s

    def _commit_findings(self, s: RunState) -> RunState:
        known = {e.id: e for e in s.digest}
        existing = {f.statement for f in self.tools.call("command", "read_findings", s.incident_id)}
        for p in s.pending_findings:
            if p.kind not in AGENT_FINDING_KINDS:
                self._reject(s, "threat_investigation", p.statement, f"agents may not assert {p.kind.value} findings")
                continue
            if any(i not in known for i in p.evidence_ids):
                self._reject(s, "threat_investigation", p.statement, "cites evidence that does not exist in this incident")
                continue
            kind, unknowns = p.kind, list(p.unknowns)
            if kind == FindingKind.CORROBORATED:
                trusted_sources = {known[i].source_system for i in p.evidence_ids if not known[i].injection_suspected}
                if len(trusted_sources) < 2:
                    kind = FindingKind.HYPOTHESIS
                    unknowns.append("downgraded: fewer than two independent trusted sources")
                    self._reject(s, "threat_investigation", p.statement, "insufficient trusted corroboration", "downgraded")
            if p.statement in existing:
                continue  # idempotent re-run
            try:
                f = self.tools.call("threat_investigation", "propose_finding", s.incident_id, kind=kind,
                                    statement=p.statement, evidence_ids=p.evidence_ids, unknowns=unknowns)
            except HANDLED as e:
                self._reject(s, "threat_investigation", p.statement, str(e))
                continue
            existing.add(p.statement)
            s.committed_findings.append(str(f.id))
        s.pending_findings = []
        return s

    def _advise(self, s: RunState) -> RunState:
        out = self._call_backend("containment_advisor", s, self._finding_digests(s))
        s.needs_followup = s.needs_followup or out.needs_followup
        for f in out.findings:
            self._reject(s, "containment_advisor", f.statement, "advisor may not propose findings")
        s.pending_recs += list(out.recommendations)
        return s

    def _validate_rec(self, s: RunState, r: Recommendation, known: dict) -> str | None:
        if any(i not in known for i in r.supporting_evidence_ids):
            return "cites evidence that does not exist in this incident"
        if not r.supporting_evidence_ids and not (r.unknowns and r.action is None):
            return "no supporting evidence and no stated unknowns"
        if r.action is None:
            return None
        if any(known[i].injection_suspected for i in r.supporting_evidence_ids):
            return "action rests on evidence containing instruction-like content"
        level = AGENT_ACTIONS.get(r.action.kind)
        if level is None:
            return f"action kind {r.action.kind!r} is not available to agents"
        if set(r.action.params) - PARAM_KEYS[r.action.kind] or not all(
                isinstance(v, str) and 0 < len(v) <= 200 for v in r.action.params.values()):
            return "action params outside the allowed schema"
        if level >= ActionLevel.HUMAN_APPROVED and not r.approval_required:
            return "approval_required must be true for actions at level 2+"
        return None

    def _commit_actions(self, s: RunState) -> RunState:
        known = {e.id: e for e in s.digest}
        for r in s.pending_recs:
            bad = self._validate_rec(s, r, known)
            if bad:
                self._reject(s, "containment_advisor", r.recommendation, bad)
                continue
            action_id = None
            if r.action:
                try:
                    a = self.tools.call("containment_advisor", "propose_action", s.incident_id, kind=r.action.kind,
                                        params=r.action.params, rationale=r.reasoning_summary)
                except HANDLED as e:
                    self._reject(s, "containment_advisor", r.recommendation, str(e))
                    continue
                action_id = a.id
                if str(a.id) not in s.actions_requested:
                    s.actions_requested.append(str(a.id))
            self.s.add(AgentRecommendation(org_id=s.org_id, incident_id=s.incident_id, run_id=s.run_id,
                                           agent="containment_advisor" if r.action else "command",
                                           payload=r.model_dump(mode="json"), action_id=action_id))
            self.s.commit()
            s.recommendations.append(r)
        s.pending_recs = []
        return s

    def _finish(self, gs: G):
        s = gs["s"].model_copy(deep=True)
        if s.status == "running":
            s.status = "completed"
        self.row.status, self.row.reason = s.status, s.reason
        self.row.steps, self.row.finished_at = s.node_history, now()
        self.row.summary = {"findings_committed": s.committed_findings, "actions_requested": s.actions_requested,
                            "recommendations": len(s.recommendations), "rejected": s.rejected,
                            "injection_flags": s.injection_flags, "retries": s.retries, "backend": self.backend.name}
        audit.record(self.s, s.org_id, self.agent_user.id, "agent.run_finished", "agent_run", s.run_id,
                     {"status": s.status, "reason": s.reason, "steps": s.steps})
        self.s.add(self.row)
        self.s.commit()
        return {"s": s}

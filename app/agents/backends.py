from __future__ import annotations

from collections import defaultdict
from typing import Protocol

from app.agents.schemas import AgentInput


class AgentBackend(Protocol):
    name: str

    def run(self, agent: str, payload: AgentInput) -> dict: ...


class LLMBackend:
    """PLANNED: structured-output LLM call. Not implemented; raises so nothing silently pretends to be an LLM."""

    name = "llm-unimplemented"

    def run(self, agent: str, payload: AgentInput) -> dict:
        raise NotImplementedError("LLM backend is not implemented in this release")


class DeterministicBackend:
    """SIMULATED rule-based agents. No model is called; useful for workflow tests and demos."""

    name = "deterministic-simulated"

    def run(self, agent: str, payload: AgentInput) -> dict:
        return getattr(self, f"_{agent}")(payload)

    def _command(self, p: AgentInput) -> dict:
        trusted = [e for e in p.evidence if not e.injection_suspected]
        if not trusted:
            return {"recommendations": []}
        sev = f"SEV-{p.severity}" if p.severity else "unassessed severity"
        entities = sorted({e.affected_entity for e in trusted})
        return {"recommendations": [{
            "recommendation": f"Open one workstream per affected entity group ({len(entities)} entities); owner assignment by commander",
            "reasoning_summary": f"{len(trusted)} trusted events across {len(entities)} entities at {sev}",
            "supporting_evidence_ids": [str(e.id) for e in trusted[:5]],
            "confidence": 0.5, "business_impact": "not assessed", "operational_risk": "low (planning only)",
            "reversibility": "fully reversible", "approval_required": False,
            "unknowns": ["business impact not yet assessed"],
            "next_steps": ["commander creates workstreams and assigns human owners"],
        }]}

    def _threat_investigation(self, p: AgentInput) -> dict:
        by_entity = defaultdict(list)
        for e in p.evidence:
            by_entity[e.affected_entity].append(e)
        findings = []
        for entity, evs in sorted(by_entity.items()):
            trusted = [e for e in evs if not e.injection_suspected]
            sources = {e.source_system for e in trusted}
            tainted = [str(e.id) for e in evs if e.injection_suspected]
            unknowns = ([f"{len(tainted)} event(s) withheld: instruction-like content in evidence"] if tainted else [])
            if len(sources) >= 2:
                findings.append({"kind": "corroborated", "evidence_ids": [str(e.id) for e in trusted],
                                 "statement": f"Activity on {entity} observed by {len(sources)} independent sources",
                                 "unknowns": unknowns})
            elif evs:
                findings.append({"kind": "hypothesis", "evidence_ids": [str(e.id) for e in evs],
                                 "statement": f"Single-source activity on {entity}; unverified",
                                 "unknowns": ["no corroborating source"] + unknowns})
        return {"findings": findings}

    def _containment_advisor(self, p: AgentInput) -> dict:
        recs = []
        for f in p.findings:
            if f.kind != "corroborated":
                continue
            for ent in f.entities:
                prefix, _, name = ent.partition(":")
                kind = {"user": "revoke_sessions", "host": "isolate_endpoint",
                        "key": "rotate_credentials", "ip": "block_indicator"}.get(prefix)
                if not kind:
                    continue
                param = {"user": "user", "host": "host", "key": "key_id", "ip": "indicator"}[prefix]
                recs.append({
                    "recommendation": f"{kind.replace('_', ' ')} for {ent}",
                    "reasoning_summary": f"Corroborated finding: {f.statement}",
                    "supporting_evidence_ids": [str(i) for i in f.evidence_ids],
                    "confidence": 0.6, "business_impact": "possible user/service disruption for the entity",
                    "operational_risk": "medium", "reversibility": "reversible (re-enable / re-issue)",
                    "approval_required": True, "unknowns": ["blast radius of entity not assessed"],
                    "next_steps": ["human approver reviews", "execute via approved action"],
                    "action": {"kind": kind, "params": {param: name}},
                })
        return {"recommendations": recs}

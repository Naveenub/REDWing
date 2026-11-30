from typing import Protocol

from app.models import ActionRequest


class ExecutorAdapter(Protocol):
    def execute(self, action: ActionRequest) -> dict: ...


class DryRunAdapter:
    """SIMULATED. Performs no external change. The only executor shipped in Release 1."""

    def execute(self, action: ActionRequest) -> dict:
        return {"simulated": True, "dry_run": True, "kind": action.kind, "params": action.params,
                "note": "No external system was modified."}

"""Machine-readable copies of backend rules the web UI mirrors. The UI never invents permissions: it reads these
files, and a test fails if they drift from the backend. The server remains the only authority."""
from __future__ import annotations

import json
from pathlib import Path

from app.domain.authz import PERMISSIONS
from app.domain.enums import Role
from app.domain.lifecycle import ANALYST_STAGES, CLOSURE_CHECKS, TRANSITIONS

LIB = Path(__file__).resolve().parents[1] / "frontend" / "src" / "lib"


def build() -> dict[str, str]:
    perms = {"roles": [r.value for r in Role],
             "permissions": {k: sorted(r.value for r in v) for k, v in sorted(PERMISSIONS.items())}}
    life = {"transitions": {k.value: sorted(x.value for x in v) for k, v in TRANSITIONS.items()},
            "analystStages": sorted(s.value for s in ANALYST_STAGES), "closureChecks": list(CLOSURE_CHECKS)}
    return {"permissions.generated.json": json.dumps(perms, indent=2) + "\n", "lifecycle.generated.json": json.dumps(life, indent=2) + "\n"}


def write() -> None:
    LIB.mkdir(parents=True, exist_ok=True)
    for name, body in build().items():
        (LIB / name).write_text(body)

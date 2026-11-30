import hashlib
import json
import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import AuditRecord, now

GENESIS = "0" * 64


def _digest(prev: str, org_id, actor_id, action, entity_type, entity_id, payload, at_iso) -> str:
    body = json.dumps(
        [str(org_id), str(actor_id) if actor_id else None, action, entity_type, entity_id, payload, at_iso],
        sort_keys=True, separators=(",", ":"), default=str,
    )
    return hashlib.sha256((prev + body).encode()).hexdigest()


def record(session: Session, org_id: uuid.UUID, actor_id: uuid.UUID | None, action: str,
           entity_type: str, entity_id, payload: dict | None = None) -> AuditRecord:
    payload = payload or {}
    last = session.scalars(
        select(AuditRecord).where(AuditRecord.org_id == org_id).order_by(AuditRecord.id.desc()).limit(1)
    ).first()
    prev = last.hash if last else GENESIS
    at_iso = now().isoformat()
    h = _digest(prev, org_id, actor_id, action, entity_type, str(entity_id), payload, at_iso)
    rec = AuditRecord(org_id=org_id, actor_id=actor_id, action=action, entity_type=entity_type,
                      entity_id=str(entity_id), payload=payload, at_iso=at_iso, prev_hash=prev, hash=h)
    session.add(rec)
    session.flush()
    return rec


def verify_chain(session: Session, org_id: uuid.UUID) -> dict:
    prev = GENESIS
    count = 0
    for r in session.scalars(select(AuditRecord).where(AuditRecord.org_id == org_id).order_by(AuditRecord.id)):
        expect = _digest(prev, r.org_id, r.actor_id, r.action, r.entity_type, r.entity_id, r.payload, r.at_iso)
        if r.prev_hash != prev or r.hash != expect:
            return {"ok": False, "records_checked": count, "first_bad_id": r.id}
        prev = r.hash
        count += 1
    return {"ok": True, "records_checked": count, "first_bad_id": None}

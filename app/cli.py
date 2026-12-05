"""Dev-only seed: creates a SYNTHETIC org with one user per role and prints their IDs."""
from app.db import SessionLocal
from app.domain.enums import Role
from app.models import Organization, User


def seed() -> None:
    with SessionLocal() as s:
        org = Organization(name="Acme (synthetic)")
        s.add(org)
        s.flush()
        for r in Role:
            u = User(org_id=org.id, email=f"{r.value}@acme.test", role=r.value)
            s.add(u)
            s.flush()
            print(f"{r.value:20} X-User-Id: {u.id}")
        s.commit()


if __name__ == "__main__":
    import sys

    if len(sys.argv) > 1 and sys.argv[1] == "export-contracts":
        from app import contracts

        contracts.write()
        print("wrote frontend/src/lib/*.generated.json")
    else:
        seed()

from app import inspection as ins


def justify_inspection(session, world, inc):
    """Satisfies the closure gate the way 25.10 allows: incomplete, with an approved justification."""
    i = ins.create_inspection(session, world["incident_commander"], inc.id, "identity", world["analyst"].id)
    return ins.mark_incomplete(session, world["security_admin"], i.id,
                               "No identity telemetry is available in this synthetic environment")

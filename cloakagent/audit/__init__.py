"""Audit and evaluation record.

Every metric in the evaluation is computed from the JSONL this package writes, so
the evaluation reads what the system actually did rather than re-deriving it.

A warning on handling: in `BoundaryMode.PASSTHROUGH` -- the raw-context baseline
used for comparison -- the captured egress payloads contain unsanitized page
content by design, because measuring that exposure is the whole point. Audit logs
are therefore treated as sensitive artifacts and are excluded from version
control.
"""

from cloakagent.audit.events import AuditEvent, Stage
from cloakagent.audit.log import AuditLog

__all__ = ["AuditEvent", "AuditLog", "Stage"]

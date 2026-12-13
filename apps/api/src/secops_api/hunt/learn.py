"""Learning loop: confirmed outcomes propose rules and hunt templates. Nothing goes live until a
different human approves it (same candidate -> approved lifecycle as every other detection)."""

import re
from uuid import UUID, uuid4

from sqlalchemy import text
from sqlalchemy.orm import Session

from .. import audit
from ..control import cases, detections

COMMON = {
    "powershell",
    "cmd.exe",
    "windows",
    "system32",
    "program",
    "files",
    "users",
    "svchost",
    "explorer",
    "chrome",
    "python",
    "http",
    "https",
}


def record_outcome(
    s: Session,
    tid: UUID,
    case_id: UUID,
    analyst: str,
    outcome: str,
    detection_id: UUID | None = None,
) -> bool:
    """Analyst feedback on a closed case. Returns True if the rule should be reviewed."""
    if outcome not in ("true_positive", "false_positive"):
        raise ValueError("outcome must be true_positive or false_positive")
    cases.timeline(s, tid, case_id, analyst, "outcome_confirmed", {"outcome": outcome})
    audit.record(s, tid, analyst, "learning.outcome", {"case": str(case_id), "outcome": outcome})
    if detection_id:
        return detections.feedback(s, tid, detection_id, analyst, outcome == "false_positive")
    return False


def propose_rule(s: Session, tid: UUID, confirmed_cmdlines: list[str]) -> UUID | None:
    """Needs at least two confirmed true positives sharing a distinctive token."""
    if len(confirmed_cmdlines) < 2:
        return None
    sets = [set(re.findall(r"[a-z0-9_:\-\.]{6,}", c.lower())) - COMMON for c in confirmed_cmdlines]
    shared = sorted(set.intersection(*sets), key=len, reverse=True)
    if not shared:
        return None
    tok = shared[0]
    sigma = (
        f"title: Learned rule for {tok}\nlogsource:\n  category: process_creation\n"
        f"detection:\n  sel:\n    CommandLine|contains: '{tok}'\n  condition: sel\n"
    )
    return detections.propose(s, tid, "learning-loop", f"learned: {tok}", sigma)


def propose_hunt_template(s: Session, tid: UUID, name: str, ioc_type: str, query: str) -> UUID:
    tid_ = uuid4()
    s.execute(
        text(
            "INSERT INTO hunt_templates (id,tenant_id,name,ioc_type,sigma,query,status,"
            "author) VALUES (:i,:t,:n,:ty,'title: learned',:q,'candidate','learning-loop')"
        ),
        {"i": tid_, "t": tid, "n": name, "ty": ioc_type, "q": query},
    )
    audit.record(s, tid, "learning-loop", "hunt_template.proposed", {"id": str(tid_)})
    return tid_


def approve_hunt_template(s: Session, tid: UUID, template_id: UUID, approver: str) -> None:
    r = s.execute(
        text("SELECT status,author FROM hunt_templates WHERE id=:i FOR UPDATE"), {"i": template_id}
    ).one()
    if r[0] != "candidate":
        raise ValueError(f"cannot approve a {r[0]} template")
    if r[1] == approver:
        raise PermissionError("separation of duties: author cannot approve own template")
    s.execute(
        text(
            "UPDATE hunt_templates SET status='approved', approved_by=:a, updated_at=now() "
            "WHERE id=:i"
        ),
        {"a": approver, "i": template_id},
    )
    audit.record(s, tid, approver, "hunt_template.approved", {"id": str(template_id)})

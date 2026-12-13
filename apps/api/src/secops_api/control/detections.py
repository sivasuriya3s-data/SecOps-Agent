"""Sigma rule lifecycle: candidate -> approved -> retired, with false-positive feedback."""

from uuid import UUID, uuid4

from sqlalchemy import text
from sqlalchemy.orm import Session

from .. import audit

REVIEW_MIN_HITS, REVIEW_FP_RATE = 10, 0.5


def propose(s: Session, tid: UUID, author: str, name: str, sigma: str) -> UUID:
    if "detection:" not in sigma or "logsource:" not in sigma:
        raise ValueError("not a Sigma rule (needs logsource and detection)")
    did = uuid4()
    s.execute(
        text(
            "INSERT INTO detections (id,tenant_id,name,sigma,status,author) "
            "VALUES (:i,:t,:n,:s,'candidate',:a)"
        ),
        {"i": did, "t": tid, "n": name, "s": sigma, "a": author},
    )
    audit.record(s, tid, author, "detection.proposed", {"id": str(did)})
    return did


def _status(s: Session, did: UUID) -> tuple[str, str]:
    r = s.execute(
        text("SELECT status, author FROM detections WHERE id=:i FOR UPDATE"), {"i": did}
    ).one_or_none()
    if r is None:
        raise KeyError("detection not found")
    return r[0], r[1]


def approve(s: Session, tid: UUID, did: UUID, approver: str) -> None:
    st, author = _status(s, did)
    if st != "candidate":
        raise ValueError(f"cannot approve a {st} rule")
    if approver == author:
        raise PermissionError("separation of duties: author cannot approve own rule")
    s.execute(
        text(
            "UPDATE detections SET status='approved', approved_by=:a, updated_at=now() WHERE id=:i"
        ),
        {"a": approver, "i": did},
    )
    audit.record(s, tid, approver, "detection.approved", {"id": str(did)})


def retire(s: Session, tid: UUID, did: UUID, actor: str) -> None:
    st, _ = _status(s, did)
    if st != "approved":
        raise ValueError(f"cannot retire a {st} rule")
    s.execute(
        text("UPDATE detections SET status='retired', updated_at=now() WHERE id=:i"), {"i": did}
    )
    audit.record(s, tid, actor, "detection.retired", {"id": str(did)})


def feedback(s: Session, tid: UUID, did: UUID, actor: str, false_positive: bool) -> bool:
    """Record an analyst verdict. Returns True when the rule should be reviewed for retirement."""
    s.execute(
        text("UPDATE detections SET hits=hits+1, false_positives=false_positives+:fp WHERE id=:i"),
        {"fp": int(false_positive), "i": did},
    )
    hits, fps = s.execute(
        text("SELECT hits,false_positives FROM detections WHERE id=:i"), {"i": did}
    ).one()
    audit.record(s, tid, actor, "detection.feedback", {"id": str(did), "fp": false_positive})
    return bool(hits >= REVIEW_MIN_HITS and fps / hits > REVIEW_FP_RATE)

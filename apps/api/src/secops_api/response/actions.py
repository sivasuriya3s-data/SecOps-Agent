"""Response actions. Every action has do() and undo(); undo tokens are stored with the action so a
rollback survives a restart. Safe auto-actions and human-gated actions share the executor, but
gated ones refuse to run unless the action row is `approved`."""

import json
from dataclasses import dataclass, field
from typing import Any
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.orm import Session

from .. import audit
from ..connectors.base import EdrConnector

SAFE_AUTO = {
    "isolate_host",
    "block_hash",
    "block_url",
    "block_domain",
    "revoke_session",
    "quarantine_file",
}
HUMAN_GATED = {"patch", "reboot", "broad_segmentation", "bulk_user_disable"}


@dataclass
class FakeEnvironment:
    """Stands in for blocklists, IdP, endpoint file ops and change tooling."""

    blocked: set[tuple[str, str]] = field(default_factory=set)
    revoked: set[str] = field(default_factory=set)
    quarantined: set[tuple[str, str]] = field(default_factory=set)
    patched: set[str] = field(default_factory=set)
    rebooted: list[str] = field(default_factory=list)
    segments: set[str] = field(default_factory=set)
    disabled_users: set[str] = field(default_factory=set)
    fail_on: set[str] = field(default_factory=set)  # test hook: actions that should fail


class NotApproved(Exception):
    pass


class NotReversible(Exception):
    pass


class Executor:
    def __init__(self, edr: EdrConnector, env: FakeEnvironment) -> None:
        self.edr, self.env = edr, env

    # --- do: returns the undo token -------------------------------------------------------
    def _do(self, t: str, target: str, p: dict[str, Any]) -> dict[str, Any]:
        e = self.env
        if t in e.fail_on:
            raise RuntimeError(f"{t} failed")
        if t == "isolate_host":
            if not self.edr.isolate_host(target):
                raise RuntimeError(f"cannot isolate {target}")
        elif t in ("block_hash", "block_url", "block_domain"):
            e.blocked.add((t, target))
        elif t == "revoke_session":
            e.revoked.add(target)
        elif t == "quarantine_file":
            e.quarantined.add((p["host"], target))
        elif t == "patch":
            e.patched.add(target)
        elif t == "reboot":
            e.rebooted.append(target)
        elif t == "broad_segmentation":
            e.segments.add(target)
        elif t == "bulk_user_disable":
            e.disabled_users.update(p["users"])
        else:
            raise ValueError(f"unknown action {t}")
        return {"type": t, "target": target, **p}

    def _undo(self, tok: dict[str, Any]) -> None:
        e, t, target = self.env, tok["type"], tok["target"]
        if t == "isolate_host":
            self.edr.release_host(target)
        elif t in ("block_hash", "block_url", "block_domain"):
            e.blocked.discard((t, target))
        elif t == "revoke_session":
            e.revoked.discard(target)  # re-allows sign-in; the old session is not restored
        elif t == "quarantine_file":
            e.quarantined.discard((tok["host"], target))
        elif t == "patch":
            e.patched.discard(target)
        elif t == "reboot":
            raise NotReversible("a reboot cannot be undone")
        elif t == "broad_segmentation":
            e.segments.discard(target)
        elif t == "bulk_user_disable":
            e.disabled_users.difference_update(tok["users"])

    # --- persisted lifecycle ----------------------------------------------------------------
    def execute(self, s: Session, tid: UUID, action_id: UUID, actor: str) -> bool:
        """Runs an approved action. A failure is recorded (not raised) so the record commits."""
        r = (
            s.execute(
                text("SELECT type,target,params,status FROM actions WHERE id=:i FOR UPDATE"),
                {"i": action_id},
            )
            .mappings()
            .one()
        )
        if r["status"] != "approved":
            raise NotApproved(f"action is {r['status']}, not approved")
        try:
            tok = self._do(r["type"], r["target"], r["params"] or {})
        except Exception as e:  # noqa: BLE001 - any adapter failure is recorded as a failed action
            self._set(s, action_id, "failed", {"error": str(e)})
            audit.record(
                s, tid, actor, "action.failed", {"action": str(action_id), "error": str(e)}
            )
            return False
        self._set(s, action_id, "executed", {"undo": tok})
        audit.record(
            s, tid, actor, "action.executed", {"action": str(action_id), "type": r["type"]}
        )
        return True

    def rollback(self, s: Session, tid: UUID, action_id: UUID, actor: str) -> None:
        r = (
            s.execute(
                text("SELECT params,status FROM actions WHERE id=:i FOR UPDATE"), {"i": action_id}
            )
            .mappings()
            .one()
        )
        if r["status"] != "executed":
            raise ValueError(f"cannot roll back an action that is {r['status']}")
        self._undo(r["params"]["undo"])
        self._set(s, action_id, "rolled_back", {})
        audit.record(s, tid, actor, "action.rolled_back", {"action": str(action_id)})

    @staticmethod
    def _set(s: Session, action_id: UUID, status: str, patch: dict[str, Any]) -> None:
        s.execute(
            text(
                "UPDATE actions SET status=:st, params = params || CAST(:p AS jsonb), "
                "updated_at=now() WHERE id=:i"
            ),
            {"st": status, "p": json.dumps(patch), "i": action_id},
        )


def plan(
    verdict: str, host: str, tier: int | None, iocs: dict[str, list[str]]
) -> list[dict[str, Any]]:
    """Remediation planner. Proposes only; the policy gate decides what actually runs."""
    if verdict == "false_positive":
        return []
    acts: list[dict[str, Any]] = [{"type": "isolate_host", "target": host}]
    acts += [{"type": "block_hash", "target": h} for h in iocs.get("hashes", [])]
    acts += [{"type": "block_domain", "target": d} for d in iocs.get("domains", [])]
    acts += [{"type": "revoke_session", "target": u} for u in iocs.get("users", [])]
    if verdict == "true_positive" and tier is not None and tier <= 1:
        acts.append({"type": "patch", "target": host, "reversible": True})  # gated by policy
    return acts

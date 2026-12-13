"""Temporal: agents reason, workflows execute deterministically, with saga rollback on failure."""

from datetime import timedelta
from typing import Any
from uuid import UUID

from temporalio import activity, workflow
from temporalio.common import RetryPolicy

with workflow.unsafe.imports_passed_through():
    from . import actions as act
    from . import reactive as r

SVC: r.Services | None = None  # set by the worker process at startup


def _svc() -> r.Services:
    if SVC is None:
        raise RuntimeError("worker did not set SVC")
    return SVC


@activity.defn
def a_triage(tid: str, alert: dict[str, Any]) -> dict[str, Any]:
    return r.step_triage(_svc(), UUID(tid), alert)


@activity.defn
def a_investigate(tid: str, case_id: str, alert: dict[str, Any]) -> dict[str, Any]:
    return r.step_investigate(_svc(), UUID(tid), case_id, alert)


@activity.defn
def a_collect(tid: str, case_id: str, host: str, tier: int | None) -> dict[str, Any]:
    return r.step_collect(_svc(), UUID(tid), case_id, host, tier)


@activity.defn
def a_plan(
    verdict: str, host: str, tier: int | None, iocs: dict[str, list[str]]
) -> list[dict[str, Any]]:
    return act.plan(verdict, host, tier, iocs)


@activity.defn
def a_contain(tid: str, case_id: str, planned: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return r.step_contain(_svc(), UUID(tid), case_id, planned)


@activity.defn
def a_approve_execute(tid: str, action_id: str, approver: str, roles: list[str]) -> str:
    return r.step_approve_execute(_svc(), UUID(tid), action_id, approver, roles)


@activity.defn
def a_rollback(tid: str, case_id: str) -> list[str]:
    return r.step_rollback(_svc(), UUID(tid), case_id)


@activity.defn
def a_close(tid: str, case_id: str) -> dict[str, Any]:
    return r.step_close(_svc(), UUID(tid), case_id)


ACTIVITIES = [
    a_triage,
    a_investigate,
    a_collect,
    a_plan,
    a_contain,
    a_approve_execute,
    a_rollback,
    a_close,
]
OPTS = {
    "start_to_close_timeout": timedelta(seconds=60),
    "retry_policy": RetryPolicy(maximum_attempts=1),
}


@workflow.defn
class IncidentWorkflow:
    def __init__(self) -> None:
        self.approvals: list[dict[str, Any]] = []

    @workflow.signal
    def approve(self, approver: str, roles: list[str]) -> None:
        self.approvals.append({"approver": approver, "roles": roles})

    @workflow.run
    async def run(self, inp: dict[str, Any]) -> dict[str, Any]:
        tid, alert, iocs = inp["tenant"], inp["alert"], inp["iocs"]
        t = await workflow.execute_activity(a_triage, args=[tid, alert], **OPTS)
        if t["closed"]:
            return t
        cid = t["case_id"]
        inv = await workflow.execute_activity(a_investigate, args=[tid, cid, alert], **OPTS)
        ev = await workflow.execute_activity(
            a_collect, args=[tid, cid, alert["host"], inv["tier"]], **OPTS
        )
        planned = await workflow.execute_activity(
            a_plan, args=[t["verdict"]["verdict"], alert["host"], inv["tier"], iocs], **OPTS
        )
        try:
            done = await workflow.execute_activity(a_contain, args=[tid, cid, planned], **OPTS)
            pending = [a for a in done if a["status"] == "pending_approval"]
            for a in pending:
                await workflow.wait_condition(
                    lambda: bool(self.approvals), timeout=timedelta(hours=1)
                )
                ap = self.approvals.pop(0)
                a["status"] = await workflow.execute_activity(
                    a_approve_execute,
                    args=[tid, a["action_id"], ap["approver"], ap["roles"]],
                    **OPTS,
                )
        except Exception:
            # saga: undo everything already executed, then surface the failure
            await workflow.execute_activity(a_rollback, args=[tid, cid], **OPTS)
            raise
        closed = await workflow.execute_activity(a_close, args=[tid, cid], **OPTS)
        return {**t, "evidence": ev, "actions": done, **closed}

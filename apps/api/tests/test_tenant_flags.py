from typing import Any
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, text
from test_workbench import ALERT, wb  # noqa: F401 - wb is a fixture

from secops_api.agents.heuristic_backend import HeuristicBackend
from secops_api.db import tenant_session
from secops_api.ingest.worker import open_case
from secops_api.llm.gateway import LLMGateway

MAL = [{"id": "e1", "text": "mimikatz.exe sekurlsa::logonpasswords"}]


def proposals(tid: Any) -> int:
    with tenant_session(tid) as s:
        return int(
            s.execute(
                text("SELECT count(*) FROM actions WHERE type='isolate_host' AND target='web-1'")
            ).scalar()
            or 0
        )


@pytest.mark.parametrize("flag,expected", [(None, 1), (False, 0)])
def test_auto_propose_flag_per_tenant(wb: Any, pg_urls: Any, flag: Any, expected: int) -> None:  # noqa: F811
    c, tid, _, _, _ = wb
    if flag is not None:
        with create_engine(pg_urls[0]).begin() as conn:
            conn.execute(
                text(
                    "UPDATE tenants SET config=jsonb_build_object('auto_propose', :f) WHERE id=:i"
                ),
                {"f": flag, "i": tid},
            )
    alert = {**ALERT, "wazuh_id": f"w-{uuid4().hex[:6]}", "events": MAL}
    gw = LLMGateway(HeuristicBackend(), default_budget_usd=1e9)
    before = proposals(tid)
    open_case(None, tid, alert, c.app.state.orch, gw)
    assert proposals(tid) - before == expected

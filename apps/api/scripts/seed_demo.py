"""Dev-only: run a few synthetic incidents end to end so the Workbench has data.
Run inside the api container:  python scripts/seed_demo.py"""

import os
from pathlib import Path
from typing import Any
from uuid import UUID

from sqlalchemy import create_engine

from secops_api.agents.corpus_seed import load
from secops_api.agents.heuristic_backend import HeuristicBackend
from secops_api.agents.runtime import AgentRuntime
from secops_api.connectors.fakes import FakeEdr
from secops_api.control.orchestrator import Orchestrator
from secops_api.control.policy import OpaHttp
from secops_api.db import tenant_session
from secops_api.evidence.vault import EvidenceVault, FakeObjectStore
from secops_api.forensics.collector import FakeVelociraptor
from secops_api.graph.store import InMemoryGraph, import_cmdb
from secops_api.llm.gateway import LLMGateway
from secops_api.response import actions as act
from secops_api.response import reactive as r

TID = UUID("11111111-1111-1111-1111-111111111111")
eng = create_engine(os.environ["SECOPS_DATABASE_URL"])
g = InMemoryGraph()
import_cmdb(g, str(TID), Path(os.environ["SECOPS_CMDB_CSV"]).read_text())
with tenant_session(TID, eng) as s:
    load(s, TID)
edr = FakeEdr({h: {} for h in ("web-1", "app-1", "dc-1")})
svc = r.Services(
    eng,
    LLMGateway(HeuristicBackend()),
    Orchestrator(OpaHttp(os.environ["SECOPS_OPA_URL"]), g),
    g,
    FakeVelociraptor(),
    EvidenceVault(FakeObjectStore()),
    act.Executor(edr, act.FakeEnvironment()),
    AgentRuntime(),
)


def alert(i: str, host: str, cmd: str, title: str, sev: int = 3) -> dict[str, Any]:
    return {
        "id": i,
        "title": title,
        "host": host,
        "user": "jdoe",
        "severity": sev,
        "signal_quality": 0.9,
        "tool": "edr",
        "events": [{"id": f"{i}-1", "text": cmd}],
    }


iocs = {"hashes": ["9f86d081884c7d65"], "domains": ["evil.example"], "users": ["jdoe"]}
r.run_incident(
    svc,
    TID,
    alert("a1", "web-1", "mimikatz.exe sekurlsa::logonpasswords", "Credential dumping on web-1", 4),
    iocs,
)
# tier-1 host: a patch needs approval, so this one waits in the approval inbox
r.run_incident(
    svc,
    TID,
    alert("a2", "app-1", "vssadmin delete shadows /all /quiet", "Shadow copy deletion on app-1", 4),
    iocs,
)
# tier-0 host: nothing automatic is allowed
r.run_incident(
    svc, TID, alert("a3", "dc-1", "powershell -enc SQBFAFgA", "Encoded PowerShell on dc-1", 3), iocs
)
r.run_incident(
    svc,
    TID,
    alert("a4", "web-1", "C:\\Veeam\\backup-agent.exe --job nightly", "Backup agent activity", 1),
    {},
)
print("seeded")

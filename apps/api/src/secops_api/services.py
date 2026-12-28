"""Which systems a tenant's work runs against: their own connectors first, then the demo stand-ins
(demo mode only), otherwise nothing. Shared by the API and the worker."""

import os
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from .connectors import registry
from .response.actions import Executor, FakeEnvironment
from .settings import get_settings


def demo_executor() -> Executor | None:
    """Stand-in tooling, or the lab's shared Wazuh. None unless demo mode is on: a server-wide EDR
    would let one customer's action land on another customer's hosts."""
    st = get_settings()
    if not st.demo_mode:
        return None
    if st.wazuh_url:
        from .connectors.wazuh import WazuhEdr

        return Executor(
            WazuhEdr(st.wazuh_url, st.wazuh_user, st.wazuh_password, verify=st.wazuh_verify_tls),
            FakeEnvironment(),
        )
    from .connectors.fakes import FakeEdr

    hosts = {"web-1", "app-1", "dc-1"}
    if csv := os.environ.get("SECOPS_CMDB_CSV"):  # every demo CMDB host is known to the EDR
        hosts |= {ln.split(",")[0] for ln in Path(csv).read_text().splitlines()[1:] if ln}
    return Executor(FakeEdr({h: {} for h in hosts}), FakeEnvironment())


def executor_for(s: Session, fallback: Executor | None) -> Executor:
    return Executor(
        registry.load(s, "edr") or (fallback.edr if fallback else None),
        registry.load(s, "response") or (fallback.env if fallback else None),
    )


def connector_or(s: Session, kind: str, fallback: Any | None) -> Any | None:
    return registry.load(s, kind) or fallback

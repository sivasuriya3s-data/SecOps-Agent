import os
import time
from uuid import uuid4

import httpx
import pytest

from secops_api.llm.langfuse import LangfuseTrace

H, PK, SK = (os.environ.get(k) for k in ("LANGFUSE_HOST", "LANGFUSE_PK", "LANGFUSE_SK"))


@pytest.mark.skipif(not H, reason="needs LANGFUSE_HOST/PK/SK")
def test_llm_call_shows_up_in_langfuse() -> None:
    case = f"case-{uuid4().hex[:8]}"
    LangfuseTrace(H, PK, SK)(  # type: ignore[arg-type]
        {"tenant_id": uuid4(), "case": case, "model": "small", "cost_usd": 0.001, "response": "{}"}
    )
    for _ in range(15):  # ingestion is async on the server
        r = httpx.get(f"{H}/api/public/observations", auth=(PK, SK), timeout=5)  # type: ignore[arg-type]
        if case in r.text:
            return
        time.sleep(2)
    raise AssertionError("generation not found in Langfuse")

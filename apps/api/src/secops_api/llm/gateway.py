"""The only place model calls are made: routing, per-tenant budgets, cost per incident,
structured-output validation, and trace hooks (Langfuse via LiteLLM callbacks)."""

import json
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Protocol, TypeVar
from uuid import UUID

from pydantic import BaseModel, ValidationError

M = TypeVar("M", bound=BaseModel)
ROUTES = {"small": "claude-haiku-5-5", "large": "claude-sonnet-5-5"}


@dataclass
class Completion:
    text: str
    cost_usd: float


class LLMBackend(Protocol):
    def complete(self, model: str, messages: list[dict[str, str]]) -> Completion: ...


class BudgetExceeded(Exception):
    pass


class OutputInvalid(Exception):
    pass


class LiteLLMBackend:
    """Real calls. Swap providers by changing the model string (e.g. sovereign/self-hosted).
    Langfuse tracing turns on when LANGFUSE_* env vars are set."""

    def __init__(self) -> None:
        import litellm

        self.litellm = litellm
        import os

        if os.environ.get("LANGFUSE_PUBLIC_KEY"):
            litellm.success_callback = ["langfuse"]

    def complete(self, model: str, messages: list[dict[str, str]]) -> Completion:
        r = self.litellm.completion(model=model, messages=messages, temperature=0)
        cost = float(self.litellm.completion_cost(completion_response=r) or 0)
        return Completion(r.choices[0].message.content, cost)


class LLMGateway:
    def __init__(
        self,
        backend: LLMBackend,
        budgets_usd: dict[str, float] | None = None,
        default_budget_usd: float = 5.0,
        on_trace: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self.backend, self.budgets, self.default = backend, budgets_usd or {}, default_budget_usd
        self.spent: dict[str, float] = defaultdict(float)
        self.by_case: dict[tuple[str, str], float] = defaultdict(float)
        self.calls: dict[tuple[str, str], list[str]] = defaultdict(list)
        self.on_trace = on_trace

    def case_cost(self, tenant: UUID, case: str) -> float:
        return self.by_case[(str(tenant), case)]

    def complete_json(
        self,
        tenant: UUID,
        case: str,
        tier: str,
        system: str,
        untrusted: dict[str, Any],
        schema: type[M],
    ) -> M:
        t = str(tenant)
        if self.spent[t] >= self.budgets.get(t, self.default):
            raise BudgetExceeded(f"tenant {t} over budget")
        model = ROUTES[tier]
        messages = [
            {"role": "system", "content": system},
            # Untrusted content is fenced; the system prompt says to treat it as data only.
            {
                "role": "user",
                "content": "<untrusted_data>\n"
                + json.dumps(untrusted)
                + "\n</untrusted_data>\nRespond with JSON only.",
            },
        ]
        last: Exception | None = None
        for _ in range(2):  # one retry on schema failure
            c = self.backend.complete(model, messages)
            self.spent[t] += c.cost_usd
            self.by_case[(t, case)] += c.cost_usd
            self.calls[(t, case)].append(tier)
            if self.on_trace:
                self.on_trace(
                    {
                        "tenant_id": t,
                        "case": case,
                        "model": model,
                        "cost_usd": c.cost_usd,
                        "response": c.text,
                    }
                )
            try:
                return schema.model_validate_json(c.text)
            except ValidationError as e:
                last = e
        raise OutputInvalid(str(last))

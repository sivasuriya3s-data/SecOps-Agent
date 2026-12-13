"""Sandboxed agent runtime: per-incident memory isolation, capability-scoped tools, step budget."""

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any
from uuid import UUID

from ..control.orchestrator import require


class StepLimit(Exception):
    pass


@dataclass
class Context:
    tenant: UUID
    case: str
    agent: str
    memory: dict[str, Any]
    max_steps: int = 20
    steps: int = 0
    tools: dict[str, Callable[..., Any]] = field(default_factory=dict)

    def call(self, tool: str, capability: str, *a: Any, **kw: Any) -> Any:
        require(self.agent, capability)  # role boundary
        self.steps += 1
        if self.steps > self.max_steps:
            raise StepLimit(f"{self.agent} exceeded {self.max_steps} steps")
        return self.tools[tool](*a, **kw)


class AgentRuntime:
    def __init__(self, tools: dict[str, Callable[..., Any]] | None = None) -> None:
        self._memory: dict[tuple[UUID, str], dict[str, Any]] = {}
        self.tools = tools or {}

    def run(
        self, tenant: UUID, case: str, agent: str, fn: Callable[[Context], Any], max_steps: int = 20
    ) -> Any:
        # Memory is keyed by (tenant, case): an agent run only ever receives its own dict.
        mem = self._memory.setdefault((tenant, case), {})
        return fn(Context(tenant, case, agent, mem, max_steps, tools=dict(self.tools)))

    def forget(self, tenant: UUID, case: str) -> None:
        self._memory.pop((tenant, case), None)

"""One interface for every vendor. Real connectors are MCP servers; tests use the fakes."""

from abc import ABC, abstractmethod
from typing import Any


class SiemConnector(ABC):
    @abstractmethod
    def search(self, query: str, limit: int = 100) -> list[dict[str, Any]]: ...


class EdrConnector(ABC):
    @abstractmethod
    def get_host(self, host: str) -> dict[str, Any] | None: ...
    @abstractmethod
    def isolate_host(self, host: str) -> bool: ...
    @abstractmethod
    def release_host(self, host: str) -> bool: ...
    @abstractmethod
    def is_isolated(self, host: str) -> bool: ...

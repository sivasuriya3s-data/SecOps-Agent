from typing import Any

from .base import EdrConnector, SiemConnector


class FakeSiem(SiemConnector):
    def __init__(self, events: list[dict[str, Any]] | None = None) -> None:
        self.events = events or []

    def search(self, query: str, limit: int = 100) -> list[dict[str, Any]]:
        return [e for e in self.events if query in str(e.values())][:limit]


class FakeEdr(EdrConnector):
    def __init__(self, hosts: dict[str, dict[str, Any]]) -> None:
        self.hosts, self._isolated = hosts, set[str]()

    def get_host(self, host: str) -> dict[str, Any] | None:
        return self.hosts.get(host)

    def isolate_host(self, host: str) -> bool:
        if host not in self.hosts:
            return False
        self._isolated.add(host)
        return True

    def release_host(self, host: str) -> bool:
        self._isolated.discard(host)
        return host in self.hosts

    def is_isolated(self, host: str) -> bool:
        return host in self._isolated

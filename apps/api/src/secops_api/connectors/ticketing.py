"""Ticketing connectors (ServiceNow, Jira) behind one interface, plus a fake for tests."""

from abc import ABC, abstractmethod

import httpx


class TicketConnector(ABC):
    @abstractmethod
    def create(self, title: str, body: str, severity: int) -> dict[str, str]: ...


class FakeTicketing(TicketConnector):
    def __init__(self) -> None:
        self.tickets: list[dict[str, str]] = []

    def create(self, title: str, body: str, severity: int) -> dict[str, str]:
        t = {"id": f"SEC-{len(self.tickets) + 1}", "system": "fake", "title": title}
        self.tickets.append(t)
        return t


class JiraConnector(TicketConnector):
    def __init__(
        self, base_url: str, user: str, token: str, project: str, client: httpx.Client | None = None
    ) -> None:
        self.c = client or httpx.Client(base_url=base_url, auth=(user, token), timeout=10)
        self.project = project

    def create(self, title: str, body: str, severity: int) -> dict[str, str]:
        r = self.c.post(
            "/rest/api/2/issue",
            json={
                "fields": {
                    "project": {"key": self.project},
                    "summary": title,
                    "description": body,
                    "issuetype": {"name": "Incident"},
                    "priority": {
                        "name": ["Low", "Medium", "High", "Highest"][min(severity, 4) - 1]
                    },
                }
            },
        )
        r.raise_for_status()
        return {"id": r.json()["key"], "system": "jira", "title": title}

    def test(self) -> None:
        self.c.get(f"/rest/api/2/project/{self.project}").raise_for_status()


class ServiceNowConnector(TicketConnector):
    def __init__(
        self, base_url: str, user: str, password: str, client: httpx.Client | None = None
    ) -> None:
        self.c = client or httpx.Client(base_url=base_url, auth=(user, password), timeout=10)

    def create(self, title: str, body: str, severity: int) -> dict[str, str]:
        r = self.c.post(
            "/api/now/table/incident",
            json={
                "short_description": title,
                "description": body,
                "urgency": str(5 - min(severity, 4)),
            },
        )
        r.raise_for_status()
        return {"id": r.json()["result"]["number"], "system": "servicenow", "title": title}

    def test(self) -> None:
        self.c.get("/api/now/table/incident", params={"sysparm_limit": 1}).raise_for_status()

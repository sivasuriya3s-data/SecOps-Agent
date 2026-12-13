import pytest
from mcp.server.fastmcp import FastMCP

from secops_api.connectors.base import EdrConnector, SiemConnector
from secops_api.connectors.fakes import FakeEdr, FakeSiem
from secops_api.connectors.mcp_server import build_server


def edr_contract(edr: EdrConnector) -> None:
    """Any EDR connector (fake or real) must pass this."""
    assert edr.get_host("nope") is None
    assert edr.isolate_host("nope") is False
    assert edr.isolate_host("h1") and edr.is_isolated("h1")
    assert edr.release_host("h1") and not edr.is_isolated("h1")


def siem_contract(siem: SiemConnector) -> None:
    assert siem.search("needle")
    assert siem.search("absent-string") == []
    assert len(siem.search("needle", limit=1)) == 1


@pytest.fixture
def fakes():  # type: ignore[no-untyped-def]
    return (FakeSiem([{"m": "needle 1"}, {"m": "needle 2"}]), FakeEdr({"h1": {"os": "win"}}))


def test_fake_edr_contract(fakes):  # type: ignore[no-untyped-def]
    edr_contract(fakes[1])


def test_fake_siem_contract(fakes):  # type: ignore[no-untyped-def]
    siem_contract(fakes[0])


def test_mcp_server_exposes_tools(fakes):  # type: ignore[no-untyped-def]
    import asyncio

    srv = build_server(*fakes)
    assert isinstance(srv, FastMCP)
    names = {t.name for t in asyncio.run(srv.list_tools())}
    assert {"search", "isolate_host", "release_host", "get_host"} <= names

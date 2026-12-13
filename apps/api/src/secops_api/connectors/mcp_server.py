"""Expose a connector as an MCP server (stdio). Real vendors plug in the same way."""

from mcp.server.fastmcp import FastMCP

from .base import EdrConnector, SiemConnector


def build_server(siem: SiemConnector, edr: EdrConnector) -> FastMCP:
    mcp = FastMCP("secops-connectors")
    mcp.tool()(siem.search)
    mcp.tool()(edr.get_host)
    mcp.tool()(edr.isolate_host)
    mcp.tool()(edr.release_host)
    return mcp

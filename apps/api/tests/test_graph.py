import os

import pytest

from secops_api.graph.store import InMemoryGraph, Neo4jGraph, import_cmdb

CMDB = """name,kind,tier,depends_on
web-1,host,2,app-1
app-1,host,1,db-1;dc-1
db-1,host,1,
dc-1,host,0,
lonely,host,3,
"""


def check(g):  # type: ignore[no-untyped-def]
    assert import_cmdb(g, "tA", CMDB) == 5
    r = g.blast_radius("tA", "web-1")
    assert r["reachable"] == ["app-1", "db-1", "dc-1"]
    assert r["tier0_reachable"] and r["max_tier_impacted"] == 0
    assert g.blast_radius("tA", "lonely")["reachable"] == []
    assert g.tier("tA", "dc-1") == 0
    assert g.tier("tB", "dc-1") is None  # tenant B sees nothing of tenant A
    assert g.blast_radius("tB", "web-1")["reachable"] == []


def test_blast_radius_in_memory() -> None:
    check(InMemoryGraph())


@pytest.mark.skipif(not os.environ.get("NEO4J_URL"), reason="needs Neo4j")
def test_blast_radius_neo4j() -> None:
    g = Neo4jGraph(os.environ["NEO4J_URL"], "neo4j", os.environ["NEO4J_PASSWORD"])
    g._run("MATCH (n) DETACH DELETE n")
    check(g)

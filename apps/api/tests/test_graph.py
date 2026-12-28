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


@pytest.mark.parametrize("kind", ["memory", "neo4j"])
def test_replace_swaps_one_tenants_inventory_and_leaves_others(kind: str) -> None:
    import os
    from uuid import uuid4

    if kind == "neo4j" and not os.environ.get("NEO4J_URL"):
        pytest.skip("needs NEO4J_URL")
    g = (
        InMemoryGraph()
        if kind == "memory"
        else Neo4jGraph(os.environ["NEO4J_URL"], "neo4j", os.environ["NEO4J_PASSWORD"])
    )
    a, b = str(uuid4()), str(uuid4())
    row = {"kind": "host", "depends_on": []}
    g.replace(b, [{**row, "name": "keep", "tier": 1}])
    g.replace(a, [{**row, "name": "old", "tier": 2}])
    g.replace(
        a,
        [{**row, "name": "web", "tier": 2, "depends_on": ["db"]}, {**row, "name": "db", "tier": 0}],
    )
    assert g.tier(a, "old") is None and g.tier(b, "keep") == 1
    assert g.neighbours(a, "web") == ["db"] and g.blast_radius(a, "web")["tier0_reachable"]
    g.replace(a, [])
    g.replace(b, [])

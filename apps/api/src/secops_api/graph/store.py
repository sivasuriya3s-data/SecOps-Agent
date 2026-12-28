"""Context graph: assets, identities, criticality tier, dependencies. Neo4j adapter + in-memory."""

import csv
import io
from collections import defaultdict, deque
from typing import Any, Protocol


class GraphStore(Protocol):
    def add_asset(self, tenant: str, name: str, tier: int, kind: str = "host") -> None: ...
    def add_edge(self, tenant: str, src: str, rel: str, dst: str) -> None: ...
    def tier(self, tenant: str, name: str) -> int | None: ...
    def blast_radius(self, tenant: str, host: str) -> dict[str, Any]: ...
    def neighbours(self, tenant: str, name: str) -> list[str]: ...
    def replace(self, tenant: str, rows: list[dict[str, Any]]) -> None: ...


class InMemoryGraph:
    def __init__(self) -> None:
        self.nodes: dict[tuple[str, str], dict[str, Any]] = {}
        self.out: dict[tuple[str, str], list[tuple[str, str]]] = defaultdict(list)

    def add_asset(self, tenant: str, name: str, tier: int, kind: str = "host") -> None:
        self.nodes[(tenant, name)] = {"tier": tier, "kind": kind}

    def add_edge(self, tenant: str, src: str, rel: str, dst: str) -> None:
        self.out[(tenant, src)].append((rel, dst))
        self.out[(tenant, dst)]  # ensure key

    def tier(self, tenant: str, name: str) -> int | None:
        n = self.nodes.get((tenant, name))
        return n["tier"] if n else None

    def neighbours(self, tenant: str, name: str) -> list[str]:
        return [d for _, d in self.out.get((tenant, name), [])]

    def replace(self, tenant: str, rows: list[dict[str, Any]]) -> None:
        """rows: name, kind, tier, depends_on (list)."""
        for k in [k for k in self.nodes if k[0] == tenant]:
            del self.nodes[k]
        for k in [k for k in self.out if k[0] == tenant]:
            del self.out[k]
        for r in rows:
            self.add_asset(tenant, r["name"], r["tier"], r["kind"])
        for r in rows:
            for d in r["depends_on"]:
                self.add_edge(tenant, r["name"], "depends_on", d)

    def blast_radius(self, tenant: str, host: str) -> dict[str, Any]:
        """Everything reachable from host over any edge (depth-limited), tenant-scoped."""
        seen, q = {host}, deque([(host, 0)])
        while q:
            cur, d = q.popleft()
            if d >= 4:
                continue
            for _, nxt in self.out.get((tenant, cur), []):
                if nxt not in seen:
                    seen.add(nxt)
                    q.append((nxt, d + 1))
        seen.discard(host)
        reach = {n: self.nodes[(tenant, n)] for n in seen if (tenant, n) in self.nodes}
        return {
            "host": host,
            "reachable": sorted(seen),
            "max_tier_impacted": min((v["tier"] for v in reach.values()), default=None),
            "tier0_reachable": any(v["tier"] == 0 for v in reach.values()),
        }


class Neo4jGraph:
    """Same interface on Neo4j; every node carries tenant. Exercised when NEO4J_URL is set."""

    def __init__(self, url: str, user: str, password: str) -> None:
        from neo4j import GraphDatabase

        self.drv = GraphDatabase.driver(url, auth=(user, password))

    def _run(self, q: str, **p: Any) -> list[Any]:
        with self.drv.session() as s:
            return list(s.run(q, **p))

    def add_asset(self, tenant: str, name: str, tier: int, kind: str = "host") -> None:
        self._run(
            "MERGE (a:Asset {tenant:$t, name:$n}) SET a.tier=$tier, a.kind=$k",
            t=tenant,
            n=name,
            tier=tier,
            k=kind,
        )

    def add_edge(self, tenant: str, src: str, rel: str, dst: str) -> None:
        self._run(
            "MERGE (a:Asset {tenant:$t,name:$s}) MERGE (b:Asset {tenant:$t,name:$d}) "
            "MERGE (a)-[:REL {type:$r}]->(b)",
            t=tenant,
            s=src,
            d=dst,
            r=rel,
        )

    def tier(self, tenant: str, name: str) -> int | None:
        r = self._run("MATCH (a:Asset {tenant:$t,name:$n}) RETURN a.tier AS tier", t=tenant, n=name)
        return r[0]["tier"] if r else None

    def neighbours(self, tenant: str, name: str) -> list[str]:
        r = self._run(
            "MATCH (:Asset {tenant:$t,name:$n})-[:REL]->(b:Asset {tenant:$t}) RETURN b.name AS n",
            t=tenant,
            n=name,
        )
        return [x["n"] for x in r]

    def replace(self, tenant: str, rows: list[dict[str, Any]]) -> None:
        """One transaction, so policy never sees a half-loaded inventory."""
        with self.drv.session() as s:
            s.run("CREATE INDEX asset_key IF NOT EXISTS FOR (a:Asset) ON (a.tenant, a.name)")
            with s.begin_transaction() as tx:
                tx.run("MATCH (a:Asset {tenant:$t}) DETACH DELETE a", t=tenant)
                tx.run(
                    "UNWIND $rows AS r CREATE (:Asset "
                    "{tenant:$t, name:r.name, tier:r.tier, kind:r.kind})",
                    t=tenant,
                    rows=rows,
                )
                tx.run(
                    "UNWIND $rows AS r UNWIND r.depends_on AS d "
                    "MATCH (a:Asset {tenant:$t,name:r.name}), (b:Asset {tenant:$t,name:d}) "
                    "CREATE (a)-[:REL {type:'depends_on'}]->(b)",
                    t=tenant,
                    rows=rows,
                )

    def blast_radius(self, tenant: str, host: str) -> dict[str, Any]:
        r = self._run(
            "MATCH (a:Asset {tenant:$t,name:$h})-[:REL*1..4]->(b:Asset {tenant:$t}) "
            "RETURN DISTINCT b.name AS n, b.tier AS tier",
            t=tenant,
            h=host,
        )
        tiers = [x["tier"] for x in r if x["tier"] is not None]
        return {
            "host": host,
            "reachable": sorted(x["n"] for x in r),
            "max_tier_impacted": min(tiers, default=None),
            "tier0_reachable": 0 in tiers,
        }


def import_cmdb(g: GraphStore, tenant: str, csv_text: str) -> int:
    """CMDB CSV: name,kind,tier,depends_on (semicolon-separated)."""
    rows = list(csv.DictReader(io.StringIO(csv_text)))
    for r in rows:
        g.add_asset(tenant, r["name"], int(r["tier"]), r.get("kind") or "host")
    for r in rows:
        for dep in filter(None, (r.get("depends_on") or "").split(";")):
            g.add_edge(tenant, r["name"], "depends_on", dep)
    return len(rows)

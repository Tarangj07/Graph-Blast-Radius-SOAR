"""All Cypher queries as Python functions.

Every query in the system lives here — no inline Cypher strings
anywhere else in the codebase.
"""

from typing import Any, Optional

from graph.db import get_driver


def _run_write(query: str, **params: Any) -> list[dict[str, Any]]:
    """Execute a write transaction and return records as dicts."""
    with get_driver().session() as session:

        def _tx(tx):
            result = tx.run(query, **params)
            return [record.data() for record in result]

        return session.execute_write(_tx)


def _run_read(query: str, **params: Any) -> list[dict[str, Any]]:
    """Execute a read transaction and return records as dicts."""
    with get_driver().session() as session:

        def _tx(tx):
            result = tx.run(query, **params)
            return [record.data() for record in result]

        return session.execute_read(_tx)


# ── Asset CRUD ────────────────────────────────────────────────

def create_asset(
    ip: str,
    hostname: str = "",
    os: str = "",
    service: str = "",
    criticality: int = 1,
    owner: str = "",
    asset_type: str = "server",
) -> dict[str, Any]:
    """Create or merge an Asset node.  MERGE is on `ip` (unique key)."""
    query = """
    MERGE (a:Asset {ip: $ip})
    ON CREATE SET
        a.hostname = $hostname,
        a.os = $os,
        a.service = $service,
        a.criticality = $criticality,
        a.owner = $owner,
        a.asset_type = $asset_type
    ON MATCH SET
        a.hostname = $hostname,
        a.os = $os,
        a.service = $service,
        a.criticality = $criticality,
        a.owner = $owner,
        a.asset_type = $asset_type
    RETURN a
    """
    records = _run_write(
        query,
        ip=ip,
        hostname=hostname,
        os=os,
        service=service,
        criticality=criticality,
        owner=owner,
        asset_type=asset_type,
    )
    return records[0]["a"] if records else {}


def get_asset(ip: str) -> Optional[dict[str, Any]]:
    """Return a single Asset by IP, or None."""
    query = "MATCH (a:Asset {ip: $ip}) RETURN a"
    records = _run_read(query, ip=ip)
    return records[0]["a"] if records else None


def update_asset(ip: str, **props: Any) -> Optional[dict[str, Any]]:
    """Update properties on an existing Asset node."""
    set_clauses = ", ".join(f"a.{k} = ${k}" for k in props)
    query = f"""
    MATCH (a:Asset {{ip: $ip}})
    SET {set_clauses}
    RETURN a
    """
    records = _run_write(query, ip=ip, **props)
    return records[0]["a"] if records else None


# ── Relationship CRUD ─────────────────────────────────────────

def create_relationship(
    from_ip: str,
    to_ip: str,
    rel_type: str,
    **props: Any,
) -> None:
    """Create a typed relationship between two Asset nodes.

    rel_type must be one of: CONNECTS_TO, AUTHENTICATES_THROUGH,
    TRUSTS, DEPENDS_ON, MEMBER_OF.
    """
    allowed = {
        "CONNECTS_TO",
        "AUTHENTICATES_THROUGH",
        "TRUSTS",
        "DEPENDS_ON",
        "MEMBER_OF",
    }
    if rel_type not in allowed:
        raise ValueError(
            f"Invalid relationship type '{rel_type}'. Must be one of {allowed}"
        )

    prop_str = ""
    if props:
        pairs = ", ".join(f"{k}: ${k}" for k in props)
        prop_str = f" {{{pairs}}}"

    query = (
        f"MATCH (a:Asset {{ip: $from_ip}}), (b:Asset {{ip: $to_ip}}) "
        f"MERGE (a)-[r:{rel_type}{prop_str}]->(b)"
    )
    _run_write(query, from_ip=from_ip, to_ip=to_ip, **props)


# ── Core blast radius query ───────────────────────────────────

def get_blast_radius(
    target_ip: str,
    max_hops: int = 3,
    limit: int = 20,
) -> list[dict[str, Any]]:
    """Compute blast radius from a target IP.

    Returns affected assets ranked by blast_score = criticality / hop_distance.
    """
    # max_hops is interpolated as a literal integer (safe — we control the value)
    query = f"""
    MATCH path = (c:Asset {{ip: $target_ip}})-[*1..{max_hops}]->(a:Asset)
    WHERE a.ip <> $target_ip
    WITH a,
         min(length(path)) AS hop_distance,
         a.criticality AS crit
    RETURN
        a.ip            AS ip,
        a.hostname      AS hostname,
        a.service       AS service,
        a.criticality   AS criticality,
        a.owner         AS owner,
        hop_distance,
        round(toFloat(crit) / hop_distance, 2) AS blast_score
    ORDER BY blast_score DESC
    LIMIT $limit
    """
    return _run_read(query, target_ip=target_ip, limit=limit)


# ── Graph exploration (for frontend) ──────────────────────────

def get_graph_for_frontend(
    target_ip: str,
    max_hops: int = 3,
) -> dict[str, list]:
    """Return nodes and links for D3 force-directed graph rendering."""
    node_query = f"""
    MATCH (c:Asset {{ip: $target_ip}})-[*0..{max_hops}]-(a:Asset)
    RETURN DISTINCT a.ip AS ip, a.hostname AS hostname,
           a.service AS service, a.criticality AS criticality,
           a.asset_type AS asset_type
    """
    link_query = f"""
    MATCH (c:Asset {{ip: $target_ip}})-[*0..{max_hops}]-(a:Asset)
    WITH c, collect(DISTINCT a) AS collected
    WITH collected + c AS nodes
    UNWIND nodes AS n1
    UNWIND nodes AS n2
    MATCH (n1)-[r]->(n2)
    RETURN DISTINCT n1.ip AS source, n2.ip AS target,
           type(r) AS rel_type
    """
    nodes = _run_read(node_query, target_ip=target_ip)
    links = _run_read(link_query, target_ip=target_ip)
    return {"nodes": nodes, "links": links}


# ── Maintenance ───────────────────────────────────────────────

def delete_all() -> None:
    """Remove all nodes and relationships.  USE WITH CAUTION."""
    _run_write("MATCH (n) DETACH DELETE n")


def count_assets() -> int:
    """Return the total number of Asset nodes."""
    records = _run_read("MATCH (a:Asset) RETURN count(a) AS cnt")
    return records[0]["cnt"] if records else 0

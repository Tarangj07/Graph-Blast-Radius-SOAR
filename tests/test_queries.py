"""Integration tests for Cypher query outputs — requires live Neo4j.

Run with:  pytest tests/test_queries.py -v --live
Skip with: pytest tests/test_queries.py -v  (skipped by default)

These tests assume the lab topology has been loaded:
    python3 -m ingestion.nmap_parser --input ingestion/sample_data/sample_nmap.xml
    python3 -m ingestion.cmdb_loader --input ingestion/sample_data/mock_cmdb.json
"""

import os
import sys

import pytest

# ── Skip guard: only run when --live flag is passed ────────────

@pytest.fixture(autouse=True)
def skip_without_live(request, live_db):
    if request.node.get_closest_marker("live") and not live_db:
        pytest.skip("Needs --live flag and running Neo4j instance")


@pytest.fixture(scope="module")
def live_db(request):
    """Return True if --live flag is set."""
    return request.config.getoption("--live", default=False)


# ── Import graph modules (only when live) ─────────────────────

@pytest.fixture(scope="module")
def queries():
    from graph.queries import (
        create_asset,
        get_asset,
        update_asset,
        create_relationship,
        get_blast_radius,
        get_graph_for_frontend,
        delete_all,
        count_assets,
    )
    return {
        "create_asset": create_asset,
        "get_asset": get_asset,
        "update_asset": update_asset,
        "create_relationship": create_relationship,
        "get_blast_radius": get_blast_radius,
        "get_graph_for_frontend": get_graph_for_frontend,
        "delete_all": delete_all,
        "count_assets": count_assets,
    }


@pytest.fixture(scope="module")
def db():
    from graph.db import get_driver, close_driver, health_check
    return {"get_driver": get_driver, "close_driver": close_driver, "health_check": health_check }


@pytest.fixture(autouse=True)
def ensure_clean_db(queries, db):
    """Clean the database before each test function."""
    if not db["health_check"]():
        pytest.skip("Neo4j is not reachable")
    queries["delete_all"]()
    yield
    queries["delete_all"]()


# ── Asset CRUD tests ───────────────────────────────────────────

@pytest.mark.live
class TestAssetCRUD:
    def test_create_and_retrieve_asset(self, queries):
        queries["create_asset"](
            ip="10.99.99.1",
            hostname="test-server",
            os="Ubuntu 22.04",
            service="Test Service",
            criticality=5,
            owner="Test Team",
            asset_type="server",
        )
        asset = queries["get_asset"]("10.99.99.1")
        assert asset is not None
        assert asset["ip"] == "10.99.99.1"
        assert asset["hostname"] == "test-server"
        assert asset["os"] == "Ubuntu 22.04"
        assert asset["service"] == "Test Service"
        assert asset["criticality"] == 5
        assert asset["owner"] == "Test Team"
        assert asset["asset_type"] == "server"

    def test_get_nonexistent_asset(self, queries):
        assert queries["get_asset"]("10.99.99.99") is None

    def test_update_asset(self, queries):
        queries["create_asset"](ip="10.99.99.2", hostname="old-name")
        queries["update_asset"]("10.99.99.2", hostname="new-name", criticality=9)
        asset = queries["get_asset"]("10.99.99.2")
        assert asset["hostname"] == "new-name"
        assert asset["criticality"] == 9

    def test_merge_upserts(self, queries):
        """Creating the same IP twice should update, not duplicate."""
        queries["create_asset"](ip="10.99.99.3", hostname="v1", criticality=1)
        queries["create_asset"](ip="10.99.99.3", hostname="v2", criticality=10)
        assert queries["count_assets"]() == 1
        asset = queries["get_asset"]("10.99.99.3")
        assert asset["hostname"] == "v2"
        assert asset["criticality"] == 10


# ── Relationship tests ─────────────────────────────────────────

@pytest.mark.live
class TestRelationships:
    def test_create_connects_to(self, queries):
        queries["create_asset"](ip="10.99.99.10", hostname="a")
        queries["create_asset"](ip="10.99.99.11", hostname="b")
        queries["create_relationship"]("10.99.99.10", "10.99.99.11", "CONNECTS_TO",
                                         port=443, protocol="tcp")
        # Verify via blast radius (should find b from a)
        results = queries["get_blast_radius"]("10.99.99.10", max_hops=1)
        assert len(results) == 1
        assert results[0]["ip"] == "10.99.99.11"

    def test_create_depends_on(self, queries):
        queries["create_asset"](ip="10.99.99.20", hostname="web")
        queries["create_asset"](ip="10.99.99.21", hostname="db")
        queries["create_relationship"]("10.99.99.20", "10.99.99.21", "DEPENDS_ON",
                                         dependency_type="db")
        results = queries["get_blast_radius"]("10.99.99.20", max_hops=1)
        assert len(results) == 1
        assert results[0]["ip"] == "10.99.99.21"

    def test_invalid_relationship_type(self, queries):
        with pytest.raises(ValueError, match="Invalid relationship type"):
            queries["create_relationship"]("10.0.0.1", "10.0.0.2", "INVALID_TYPE")

    def test_all_relationship_types(self, queries):
        """All 5 allowed relationship types should be accepted."""
        queries["create_asset"](ip="10.99.99.30", hostname="n1")
        queries["create_asset"](ip="10.99.99.31", hostname="n2")
        for rel_type in ["CONNECTS_TO", "AUTHENTICATES_THROUGH", "TRUSTS",
                         "DEPENDS_ON", "MEMBER_OF"]:
            queries["create_relationship"]("10.99.99.30", "10.99.99.31", rel_type)


# ── Blast radius query tests ───────────────────────────────────

@pytest.mark.live
class TestBlastRadius:
    def _load_lab_topology(self, queries):
        """Create the lab topology for testing."""
        assets = [
            ("192.168.10.1", "dc01", "AD Domain Controller", 10, "IT Infrastructure", "server"),
            ("192.168.10.2", "fileserver01", "File Server", 8, "IT Operations", "server"),
            ("192.168.10.3", "webserver01", "Internal Web App", 7, "Application Team", "server"),
            ("192.168.10.10", "db01", "MySQL Database", 9, "Database Team", "server"),
            ("192.168.10.20", "workstation-01", "Analyst workstation", 3, "Security Team", "workstation"),
            ("192.168.10.21", "workstation-02", "Dev workstation", 3, "Dev Team", "workstation"),
            ("192.168.10.50", "attacker", "Red Team", 1, "Red Team", "workstation"),
        ]
        for ip, hn, svc, crit, owner, atype in assets:
            queries["create_asset"](ip=ip, hostname=hn, service=svc,
                                     criticality=crit, owner=owner, asset_type=atype)

        # Relationships
        queries["create_relationship"]("192.168.10.3", "192.168.10.10", "DEPENDS_ON", dependency_type="db")
        queries["create_relationship"]("192.168.10.3", "192.168.10.1", "DEPENDS_ON", dependency_type="dns")
        queries["create_relationship"]("192.168.10.2", "192.168.10.1", "AUTHENTICATES_THROUGH", method="kerberos")
        queries["create_relationship"]("192.168.10.20", "192.168.10.1", "AUTHENTICATES_THROUGH", method="kerberos")
        queries["create_relationship"]("192.168.10.21", "192.168.10.1", "AUTHENTICATES_THROUGH", method="ntlm")
        queries["create_relationship"]("192.168.10.10", "192.168.10.1", "DEPENDS_ON", dependency_type="dns")
        # Shared-port CONNECTS_TO edges (from nmap parser logic)
        queries["create_relationship"]("192.168.10.1", "192.168.10.2", "CONNECTS_TO", port=445, protocol="tcp")
        queries["create_relationship"]("192.168.10.1", "192.168.10.20", "CONNECTS_TO", port=445, protocol="tcp")
        queries["create_relationship"]("192.168.10.1", "192.168.10.21", "CONNECTS_TO", port=3389, protocol="tcp")
        queries["create_relationship"]("192.168.10.3", "192.168.10.21", "CONNECTS_TO", port=22, protocol="tcp")

    def test_blast_radius_from_dc01(self, queries):
        """dc01 should reach multiple assets."""
        self._load_lab_topology(queries)
        results = queries["get_blast_radius"]("192.168.10.1", max_hops=3)
        ips = {r["ip"] for r in results}
        assert "192.168.10.2" in ips   # fileserver01
        assert "192.168.10.20" in ips  # workstation-01

    def test_blast_radius_from_webserver(self, queries):
        """webserver01 should reach dc01 (crit 10) and db01 (crit 9)."""
        self._load_lab_topology(queries)
        results = queries["get_blast_radius"]("192.168.10.3", max_hops=3)
        ips = {r["ip"] for r in results}
        assert "192.168.10.1" in ips   # dc01
        assert "192.168.10.10" in ips  # db01

    def test_blast_radius_score_ordering(self, queries):
        """Results should be ordered by blast_score descending."""
        self._load_lab_topology(queries)
        results = queries["get_blast_radius"]("192.168.10.3", max_hops=3)
        scores = [r["blast_score"] for r in results]
        assert scores == sorted(scores, reverse=True)

    def test_blast_radius_excludes_target(self, queries):
        """Target IP should never appear in results."""
        self._load_lab_topology(queries)
        results = queries["get_blast_radius"]("192.168.10.1", max_hops=3)
        for r in results:
            assert r["ip"] != "192.168.10.1"

    def test_blast_radius_hop_1(self, queries):
        """With max_hops=1, only directly connected assets appear."""
        self._load_lab_topology(queries)
        results = queries["get_blast_radius"]("192.168.10.1", max_hops=1)
        for r in results:
            assert r["hop_distance"] == 1

    def test_blast_radius_hop_limit(self, queries):
        """Increasing hops should find same or more assets."""
        self._load_lab_topology(queries)
        r1 = queries["get_blast_radius"]("192.168.10.1", max_hops=1)
        r2 = queries["get_blast_radius"]("192.168.10.1", max_hops=3)
        assert len(r2) >= len(r1)

    def test_blast_radius_disconnected_node(self, queries):
        """An isolated node should return empty results."""
        queries["create_asset"](ip="10.99.99.99", hostname="isolated", criticality=5)
        results = queries["get_blast_radius"]("10.99.99.99", max_hops=3)
        assert results == []

    def test_blast_radius_nonexistent_target(self, queries):
        """Querying a non-existent IP should return empty results."""
        results = queries["get_blast_radius"]("10.255.255.255", max_hops=3)
        assert results == []

    def test_blast_radius_result_fields(self, queries):
        """Each result should have all expected fields."""
        self._load_lab_topology(queries)
        results = queries["get_blast_radius"]("192.168.10.1", max_hops=3)
        expected_keys = {"ip", "hostname", "service", "criticality", "owner",
                         "hop_distance", "blast_score"}
        for r in results:
            assert expected_keys.issubset(r.keys())


# ── Graph for frontend tests ───────────────────────────────────

@pytest.mark.live
class TestGraphForFrontend:
    def test_returns_nodes_and_links(self, queries):
        queries["create_asset"](ip="10.99.99.1", hostname="a", criticality=5)
        queries["create_asset"](ip="10.99.99.2", hostname="b", criticality=3)
        queries["create_relationship"]("10.99.99.1", "10.99.99.2", "CONNECTS_TO")
        graph = queries["get_graph_for_frontend"]("10.99.99.1", max_hops=1)
        assert "nodes" in graph
        assert "links" in graph
        ips = {n["ip"] for n in graph["nodes"]}
        assert "10.99.99.1" in ips
        assert "10.99.99.2" in ips
        assert len(graph["links"]) >= 1

    def test_empty_for_isolated(self, queries):
        queries["create_asset"](ip="10.99.99.5", hostname="lonely")
        graph = queries["get_graph_for_frontend"]("10.99.99.5", max_hops=1)
        assert len(graph["links"]) == 0


# ── Maintenance tests ──────────────────────────────────────────

@pytest.mark.live
class TestMaintenance:
    def test_delete_all(self, queries):
        queries["create_asset"](ip="10.99.99.1")
        queries["create_asset"](ip="10.99.99.2")
        assert queries["count_assets"]() == 2
        queries["delete_all"]()
        assert queries["count_assets"]() == 0

    def test_count_assets(self, queries):
        assert queries["count_assets"]() == 0
        queries["create_asset"](ip="10.99.99.1")
        assert queries["count_assets"]() == 1
        queries["create_asset"](ip="10.99.99.2")
        assert queries["count_assets"]() == 2

"""Performance benchmark — blast radius query must return < 200ms on ≤ 500 nodes.

Usage:
    pytest tests/test_performance.py -v --live

Generates a synthetic graph of N nodes, runs the blast radius query,
and asserts the latency target is met.
"""

import os
import sys
import time

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


@pytest.fixture(autouse=True)
def skip_without_live(request):
    if request.node.get_closest_marker("perf") and not request.config.getoption("--live"):
        pytest.skip("Needs --live flag and running Neo4j instance")


@pytest.fixture(scope="module")
def perf_queries():
    from graph.queries import (
        create_asset,
        create_relationship,
        get_blast_radius,
        delete_all,
        count_assets,
    )
    return {
        "create_asset": create_asset,
        "create_relationship": create_relationship,
        "get_blast_radius": get_blast_radius,
        "delete_all": delete_all,
        "count_assets": count_assets,
    }


def _generate_topology(queries, n_nodes: int) -> str:
    """Create a synthetic star-like topology with N nodes.

    Node 0 is the hub; all others connect to it with random relationship types.
    Returns the hub IP.
    """
    queries["delete_all"]()

    hub_ip = "10.0.0.1"
    queries["create_asset"](ip=hub_ip, hostname="hub", criticality=5, service="Hub")
    rel_types = ["CONNECTS_TO", "DEPENDS_ON", "AUTHENTICATES_THROUGH", "TRUSTS", "MEMBER_OF"]

    for i in range(1, n_nodes):
        ip = f"10.0.{i // 256}.{i % 256}"
        queries["create_asset"](
            ip=ip,
            hostname=f"node-{i}",
            criticality=(i % 10) + 1,
            service=f"Service-{i}",
        )
        # Alternate: some connect to hub, some chain
        if i <= 50:
            queries["create_relationship"](hub_ip, ip, rel_types[i % len(rel_types)])
        else:
            # Chain: connect to a nearby earlier node
            prev_ip = f"10.0.{(i-1) // 256}.{(i-1) % 256}"
            queries["create_relationship"](prev_ip, ip, "CONNECTS_TO")

    return hub_ip


@pytest.mark.perf
class TestQueryPerformance:
    """Blast radius query latency targets."""

    # Target: query must complete in < 200ms on graphs up to 500 nodes
    TARGET_MS = 200

    def _measure_latency(self, queries, hub_ip: str, hops: int, iterations: int = 5) -> float:
        """Run the query multiple times and return the average latency in ms."""
        # Warm up
        queries["get_blast_radius"](hub_ip, max_hops=hops)

        times = []
        for _ in range(iterations):
            start = time.perf_counter()
            queries["get_blast_radius"](hub_ip, max_hops=hops)
            elapsed_ms = (time.perf_counter() - start) * 1000
            times.append(elapsed_ms)
        return sum(times) / len(times)

    def test_50_nodes(self, perf_queries):
        hub = _generate_topology(perf_queries, 50)
        avg_ms = self._measure_latency(perf_queries, hub, hops=3)
        print(f"\n  50 nodes, 3 hops: {avg_ms:.1f}ms avg")
        assert avg_ms < self.TARGET_MS, f"Query too slow: {avg_ms:.1f}ms ≥ {self.TARGET_MS}ms"

    def test_100_nodes(self, perf_queries):
        hub = _generate_topology(perf_queries, 100)
        avg_ms = self._measure_latency(perf_queries, hub, hops=3)
        print(f"\n  100 nodes, 3 hops: {avg_ms:.1f}ms avg")
        assert avg_ms < self.TARGET_MS, f"Query too slow: {avg_ms:.1f}ms ≥ {self.TARGET_MS}ms"

    def test_500_nodes(self, perf_queries):
        hub = _generate_topology(perf_queries, 500)
        avg_ms = self._measure_latency(perf_queries, hub, hops=3)
        print(f"\n  500 nodes, 3 hops: {avg_ms:.1f}ms avg")
        assert avg_ms < self.TARGET_MS, f"Query too slow: {avg_ms:.1f}ms ≥ {self.TARGET_MS}ms"

    def test_500_nodes_1_hop(self, perf_queries):
        hub = _generate_topology(perf_queries, 500)
        avg_ms = self._measure_latency(perf_queries, hub, hops=1)
        print(f"\n  500 nodes, 1 hop: {avg_ms:.1f}ms avg")
        assert avg_ms < self.TARGET_MS, f"Query too slow: {avg_ms:.1f}ms ≥ {self.TARGET_MS}ms"

    def test_500_nodes_4_hops(self, perf_queries):
        hub = _generate_topology(perf_queries, 500)
        avg_ms = self._measure_latency(perf_queries, hub, hops=4)
        print(f"\n  500 nodes, 4 hops: {avg_ms:.1f}ms avg")
        assert avg_ms < self.TARGET_MS, f"Query too slow: {avg_ms:.1f}ms ≥ {self.TARGET_MS}ms"

"""Unit tests for scoring logic and blast engine.

Uses mock data from tests/fixtures/ — no live Neo4j required.
"""

import json
import os
import pytest

from middleware.scoring import (
    classify_risk,
    compute_blast_score,
    DEFAULT_BLAST_SCORE_GATE,
    get_relationship_weight,
    rank_assets,
    requires_approval,
    total_blast_score,
)
from middleware.blast_engine import run_blast_radius

# ── Load fixtures ─────────────────────────────────────────────

FIXTURE_DIR = os.path.join(os.path.dirname(__file__), "fixtures")


def load_fixture(name: str):
    with open(os.path.join(FIXTURE_DIR, name)) as f:
        return json.load(f)


# ── compute_blast_score ────────────────────────────────────────

class TestComputeBlastScore:
    def test_critical_one_hop(self):
        assert compute_blast_score(10, 1) == 10.0

    def test_medium_two_hops(self):
        assert compute_blast_score(5, 2) == 2.5

    def test_three_hops(self):
        assert compute_blast_score(9, 3) == 3.0

    def test_very_distant(self):
        assert compute_blast_score(10, 4) == 2.5

    def test_low_criticality(self):
        assert compute_blast_score(1, 1) == 1.0

    def test_rounding(self):
        assert compute_blast_score(7, 3) == 2.33

    def test_zero_criticality(self):
        assert compute_blast_score(0, 1) == 0.0

    def test_invalid_hop_distance(self):
        with pytest.raises(ValueError, match="hop_distance must be >= 1"):
            compute_blast_score(5, 0)

    def test_negative_criticality(self):
        with pytest.raises(ValueError, match="criticality must be >= 0"):
            compute_blast_score(-1, 1)


# ── classify_risk ──────────────────────────────────────────────

class TestClassifyRisk:
    def test_low_risk(self):
        assert classify_risk(0.0) == "LOW"
        assert classify_risk(5.0) == "LOW"
        assert classify_risk(9.9) == "LOW"

    def test_medium_risk(self):
        assert classify_risk(10.0) == "MEDIUM"
        assert classify_risk(20.0) == "MEDIUM"
        assert classify_risk(29.9) == "MEDIUM"

    def test_high_risk(self):
        assert classify_risk(30.0) == "HIGH"
        assert classify_risk(50.0) == "HIGH"


# ── requires_approval ─────────────────────────────────────────

class TestRequiresApproval:
    def test_below_gate(self):
        assert requires_approval(19.9) is False

    def test_at_gate(self):
        assert requires_approval(20.0) is True

    def test_above_gate(self):
        assert requires_approval(20.1) is True

    def test_zero_score(self):
        assert requires_approval(0.0) is False

    def test_custom_gate(self):
        assert requires_approval(15.0, gate=10.0) is True
        assert requires_approval(5.0, gate=10.0) is False


# ── rank_assets ────────────────────────────────────────────────

class TestRankAssets:
    def test_sorts_descending(self):
        assets = [
            {"ip": "1.1.1.1", "blast_score": 2.0},
            {"ip": "2.2.2.2", "blast_score": 9.0},
            {"ip": "3.3.3.3", "blast_score": 5.0},
        ]
        result = rank_assets(assets, top_n=10)
        assert result[0]["ip"] == "2.2.2.2"
        assert result[1]["ip"] == "3.3.3.3"
        assert result[2]["ip"] == "1.1.1.1"

    def test_top_n_limit(self):
        assets = [{"ip": f"10.0.0.{i}", "blast_score": float(i)} for i in range(10)]
        result = rank_assets(assets, top_n=3)
        assert len(result) == 3

    def test_empty_list(self):
        assert rank_assets([], top_n=5) == []


# ── total_blast_score ─────────────────────────────────────────

class TestTotalBlastScore:
    def test_sum(self):
        assets = [
            {"blast_score": 10.0},
            {"blast_score": 5.5},
            {"blast_score": 2.25},
        ]
        assert total_blast_score(assets) == 17.75

    def test_empty(self):
        assert total_blast_score([]) == 0.0


# ── Blast engine (mocked query layer) ─────────────────────────

class TestBlastEngine:
    """Test run_blast_radius with a mocked get_blast_radius."""

    def test_basic_report(self, monkeypatch):
        fixture = load_fixture("mock_blast_radius.json")

        def mock_get_blast_radius(target_ip, max_hops=3, limit=20):
            return fixture["raw_results"]

        import middleware.blast_engine as be
        monkeypatch.setattr(be, "get_blast_radius", mock_get_blast_radius)

        result = run_blast_radius("192.168.10.1", max_hops=3)

        assert result["target_ip"] == "192.168.10.1"
        assert result["affected_count"] == 6
        assert result["total_blast_score"] > 0
        assert result["risk_level"] in ("LOW", "MEDIUM", "HIGH")
        assert isinstance(result["requires_approval"], bool)
        assert len(result["top_affected"]) <= 20

    def test_single_critical_asset(self, monkeypatch):
        fixture = load_fixture("mock_blast_radius.json")

        def mock_get_blast_radius(target_ip, max_hops=3, limit=20):
            return fixture["single_hop_critical"]

        import middleware.blast_engine as be
        monkeypatch.setattr(be, "get_blast_radius", mock_get_blast_radius)

        result = run_blast_radius("10.0.0.1", max_hops=3)

        assert result["affected_count"] == 1
        assert result["total_blast_score"] == 10.0
        assert result["risk_level"] == "MEDIUM"
        assert result["requires_approval"] is False

    def test_high_risk_requires_approval(self, monkeypatch):
        fixture = load_fixture("mock_blast_radius.json")

        def mock_get_blast_radius(target_ip, max_hops=3, limit=20):
            return fixture["high_risk_results"]

        import middleware.blast_engine as be
        monkeypatch.setattr(be, "get_blast_radius", mock_get_blast_radius)

        result = run_blast_radius("10.0.0.99", max_hops=3)

        assert result["total_blast_score"] == 30.0
        assert result["risk_level"] == "HIGH"
        assert result["requires_approval"] is True

    def test_empty_results(self, monkeypatch):
        fixture = load_fixture("mock_blast_radius.json")

        def mock_get_blast_radius(target_ip, max_hops=3, limit=20):
            return fixture["empty_results"]

        import middleware.blast_engine as be
        monkeypatch.setattr(be, "get_blast_radius", mock_get_blast_radius)

        result = run_blast_radius("10.0.0.99", max_hops=3)

        assert result["affected_count"] == 0
        assert result["total_blast_score"] == 0.0
        assert result["risk_level"] == "LOW"
        assert result["requires_approval"] is False
        assert result["top_affected"] == []

    def test_max_hops_clamped(self, monkeypatch):
        called_with = {}

        def mock_get_blast_radius(target_ip, max_hops=3, limit=20):
            called_with["max_hops"] = max_hops
            return []

        import middleware.blast_engine as be
        monkeypatch.setattr(be, "get_blast_radius", mock_get_blast_radius)

        run_blast_radius("10.0.0.1", max_hops=10)
        assert called_with["max_hops"] == 4

        run_blast_radius("10.0.0.1", max_hops=0)
        assert called_with["max_hops"] == 1


# ── Weighted blast score ───────────────────────────────────────

class TestWeightedBlastScore:
    """Tests for relationship-type-weighted scoring."""

    def test_depends_on_weighted_higher(self):
        """DEPENDS_ON should score higher than CONNECTS_TO for same asset."""
        score_dep = compute_blast_score(10, 1, "DEPENDS_ON")
        score_conn = compute_blast_score(10, 1, "CONNECTS_TO")
        assert score_dep > score_conn

    def test_member_of_weighted_lower(self):
        """MEMBER_OF should score lower than CONNECTS_TO for same asset."""
        score_mem = compute_blast_score(10, 1, "MEMBER_OF")
        score_conn = compute_blast_score(10, 1, "CONNECTS_TO")
        assert score_mem < score_conn

    def test_default_relationship_type(self):
        """Default (no rel type) should use CONNECTS_TO weight (1.0)."""
        score_default = compute_blast_score(10, 1)
        score_conn = compute_blast_score(10, 1, "CONNECTS_TO")
        assert score_default == score_conn

    def test_unknown_relationship_type(self):
        """Unknown relationship type should default to weight 1.0."""
        score_unknown = compute_blast_score(10, 1, "UNKNOWN_TYPE")
        score_conn = compute_blast_score(10, 1, "CONNECTS_TO")
        assert score_unknown == score_conn

    def test_weight_ordering(self):
        """Weights should follow: DEPENDS_ON > AUTHENTICATES_THROUGH > TRUSTS > CONNECTS_TO > MEMBER_OF."""
        w_dep = get_relationship_weight("DEPENDS_ON")
        w_auth = get_relationship_weight("AUTHENTICATES_THROUGH")
        w_trust = get_relationship_weight("TRUSTS")
        w_conn = get_relationship_weight("CONNECTS_TO")
        w_mem = get_relationship_weight("MEMBER_OF")
        assert w_dep > w_auth > w_trust > w_conn > w_mem

    def test_specific_weight_values(self):
        """Verify exact weight values."""
        assert get_relationship_weight("DEPENDS_ON") == 1.5
        assert get_relationship_weight("AUTHENTICATES_THROUGH") == 1.2
        assert get_relationship_weight("TRUSTS") == 1.1
        assert get_relationship_weight("CONNECTS_TO") == 1.0
        assert get_relationship_weight("MEMBER_OF") == 0.8

    def test_weighted_score_rounding(self):
        """Weighted scores should still be rounded to 2 decimal places."""
        score = compute_blast_score(7, 3, "DEPENDS_ON")
        assert score == 3.5  # (7 * 1.5) / 3 = 3.5

    def test_weighted_score_with_hops(self):
        """Weight amplifies but hop distance still reduces score."""
        score_1hop = compute_blast_score(10, 1, "DEPENDS_ON")
        score_2hop = compute_blast_score(10, 2, "DEPENDS_ON")
        assert score_1hop == 15.0  # (10 * 1.5) / 1
        assert score_2hop == 7.5   # (10 * 1.5) / 2

    def test_blast_engine_uses_weighted_scores(self, monkeypatch):
        """Blast engine should apply relationship-type weights when data is present."""
        raw = [
            {"ip": "10.0.0.2", "hostname": "db", "service": "DB",
             "criticality": 10, "owner": "Ops", "hop_distance": 1,
             "relationship_type": "DEPENDS_ON"},
            {"ip": "10.0.0.3", "hostname": "web", "service": "Web",
             "criticality": 10, "owner": "Ops", "hop_distance": 1,
             "relationship_type": "CONNECTS_TO"},
        ]

        def mock_get_blast_radius(target_ip, max_hops=3, limit=20):
            return raw

        import middleware.blast_engine as be
        monkeypatch.setattr(be, "get_blast_radius", mock_get_blast_radius)

        result = run_blast_radius("10.0.0.1", max_hops=3)
        # DEPENDS_ON asset should score higher than CONNECTS_TO
        top = result["top_affected"]
        assert top[0]["ip"] == "10.0.0.2"  # DEPENDS_ON → score 15.0
        assert top[0]["blast_score"] == 15.0
        assert top[1]["ip"] == "10.0.0.3"  # CONNECTS_TO → score 10.0
        assert top[1]["blast_score"] == 10.0

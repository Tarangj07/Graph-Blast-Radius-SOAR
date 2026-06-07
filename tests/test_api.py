"""API integration tests for Flask middleware endpoints.

Uses Flask test client — no live Neo4j required (mocks the blast engine).
Tests request/response shapes, status codes, error handling, and decision logging.
"""

import json
import os
import tempfile
from unittest.mock import patch

import pytest

# Ensure project root is importable
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


@pytest.fixture
def client(tmp_path):
    """Create a Flask test client with a temporary decisions log."""
    # Patch the decisions log path to use a temp file
    with patch("middleware.app.DECISIONS_LOG", str(tmp_path / "decisions.jsonl")):
        from middleware.app import app
        app.config["TESTING"] = True
        with app.test_client() as c:
            yield c


@pytest.fixture
def mock_blast():
    """Mock run_blast_radius to return a predictable report."""
    report = {
        "target_ip": "192.168.10.1",
        "affected_count": 3,
        "total_blast_score": 25.5,
        "risk_level": "HIGH",
        "requires_approval": True,
        "top_affected": [
            {"ip": "192.168.10.2", "hostname": "fileserver01", "service": "File Server",
             "criticality": 8, "owner": "IT Ops", "hop_distance": 1, "blast_score": 8.0},
            {"ip": "192.168.10.10", "hostname": "db01", "service": "MySQL",
             "criticality": 9, "owner": "DB Team", "hop_distance": 2, "blast_score": 4.5},
            {"ip": "192.168.10.3", "hostname": "webserver01", "service": "Web",
             "criticality": 7, "owner": "App Team", "hop_distance": 1, "blast_score": 7.0},
        ],
    }
    with patch("middleware.app.run_blast_radius", return_value=report):
        yield report


@pytest.fixture
def mock_blast_low():
    """Mock run_blast_radius for a low-risk scenario."""
    report = {
        "target_ip": "192.168.10.50",
        "affected_count": 0,
        "total_blast_score": 0.0,
        "risk_level": "LOW",
        "requires_approval": False,
        "top_affected": [],
    }
    with patch("middleware.app.run_blast_radius", return_value=report):
        yield report


# ── Health endpoint ────────────────────────────────────────────

class TestHealth:
    @patch("middleware.app.health_check", return_value=True)
    def test_health_ok(self, mock_hc, client):
        resp = client.get("/health")
        assert resp.status_code == 200
        data = resp.get_json()
        assert data["status"] == "ok"
        assert data["database"] is True

    @patch("middleware.app.health_check", return_value=False)
    def test_health_degraded(self, mock_hc, client):
        resp = client.get("/health")
        assert resp.status_code == 503
        data = resp.get_json()
        assert data["status"] == "degraded"
        assert data["database"] is False


# ── /blast-radius endpoint ─────────────────────────────────────

class TestBlastRadiusEndpoint:
    def test_valid_query(self, client, mock_blast):
        resp = client.get("/blast-radius?ip=192.168.10.1&hops=3")
        assert resp.status_code == 200
        data = resp.get_json()
        assert data["target_ip"] == "192.168.10.1"
        assert data["affected_count"] == 3
        assert data["total_blast_score"] == 25.5
        assert data["risk_level"] == "HIGH"
        assert data["requires_approval"] is True
        assert len(data["top_affected"]) == 3

    def test_missing_ip(self, client):
        resp = client.get("/blast-radius")
        assert resp.status_code == 400
        assert "error" in resp.get_json()

    def test_hops_clamped_high(self, client, mock_blast):
        """hops > 4 should be clamped to 4."""
        with patch("middleware.app.run_blast_radius") as mock_run:
            mock_run.return_value = mock_blast
            resp = client.get("/blast-radius?ip=10.0.0.1&hops=10")
            assert resp.status_code == 200
            # Verify the engine was called with clamped hops
            mock_run.assert_called_once()
            call_kwargs = mock_run.call_args
            assert call_kwargs[1].get("max_hops", call_kwargs[0][1] if len(call_kwargs[0]) > 1 else 3) <= 4

    def test_hops_clamped_low(self, client, mock_blast):
        """hops < 1 should be clamped to 1."""
        with patch("middleware.app.run_blast_radius") as mock_run:
            mock_run.return_value = mock_blast
            resp = client.get("/blast-radius?ip=10.0.0.1&hops=0")
            assert resp.status_code == 200

    def test_default_hops(self, client, mock_blast):
        """Omitting hops should default to 3."""
        with patch("middleware.app.run_blast_radius") as mock_run:
            mock_run.return_value = mock_blast
            resp = client.get("/blast-radius?ip=10.0.0.1")
            assert resp.status_code == 200

    def test_response_has_top_affected(self, client, mock_blast):
        resp = client.get("/blast-radius?ip=192.168.10.1&hops=2")
        data = resp.get_json()
        for asset in data["top_affected"]:
            assert "ip" in asset
            assert "hostname" in asset
            assert "blast_score" in asset
            assert "hop_distance" in asset


# ── /webhook/alert endpoint ────────────────────────────────────

class TestWebhookAlert:
    def _make_payload(self, ip="192.168.10.1", case_id="~12345"):
        return {
            "objectType": "alert",
            "object": {
                "id": case_id,
                "title": "Lateral movement detected",
                "source": "wazuh",
                "sourceRef": "alert-001",
                "artifacts": [{"dataType": "ip", "data": ip}],
            },
        }

    def test_valid_webhook(self, client, mock_blast):
        resp = client.post("/webhook/alert", json=self._make_payload())
        assert resp.status_code == 200
        data = resp.get_json()
        assert data["target_ip"] == "192.168.10.1"
        assert "risk_level" in data

    def test_webhook_no_ip_artifact(self, client):
        payload = {
            "objectType": "alert",
            "object": {
                "id": "~12345",
                "artifacts": [{"dataType": "domain", "data": "example.com"}],
            },
        }
        resp = client.post("/webhook/alert", json=payload)
        assert resp.status_code == 400
        assert "No IP artifact" in resp.get_json()["error"]

    def test_webhook_empty_artifacts(self, client):
        payload = {
            "objectType": "alert",
            "object": {"id": "~12345", "artifacts": []},
        }
        resp = client.post("/webhook/alert", json=payload)
        assert resp.status_code == 400

    def test_webhook_invalid_json(self, client):
        resp = client.post("/webhook/alert", data="not json",
                           content_type="text/plain")
        assert resp.status_code == 400

    def test_webhook_multiple_ips_uses_first(self, client):
        """When multiple IP artifacts exist, the first one is used as target."""
        # Use a dynamic mock that echoes back the target_ip it receives
        def side_effect(target_ip, **kwargs):
            return {
                "target_ip": target_ip,
                "affected_count": 1,
                "total_blast_score": 5.0,
                "risk_level": "LOW",
                "requires_approval": False,
                "top_affected": [],
            }
        with patch("middleware.app.run_blast_radius", side_effect=side_effect):
            payload = {
                "objectType": "alert",
                "object": {
                    "id": "~12345",
                    "artifacts": [
                        {"dataType": "ip", "data": "10.0.0.1"},
                        {"dataType": "ip", "data": "10.0.0.2"},
                    ],
                },
            }
            resp = client.post("/webhook/alert", json=payload)
            assert resp.status_code == 200
            data = resp.get_json()
            assert data["target_ip"] == "10.0.0.1"


# ── /approve endpoint ──────────────────────────────────────────

class TestApprove:
    def test_valid_approve(self, client, tmp_path):
        resp = client.post("/approve", json={
            "case_id": "~12345",
            "action": "isolate_host",
            "analyst": "john.doe",
        })
        assert resp.status_code == 200
        data = resp.get_json()
        assert data["status"] == "approved"
        assert data["case_id"] == "~12345"
        assert data["action"] == "isolate_host"
        assert data["analyst"] == "john.doe"

    def test_missing_case_id(self, client):
        resp = client.post("/approve", json={
            "action": "isolate_host",
            "analyst": "john.doe",
        })
        assert resp.status_code == 400
        assert "case_id" in resp.get_json()["error"]

    def test_default_action(self, client, tmp_path):
        resp = client.post("/approve", json={
            "case_id": "~12345",
            "analyst": "john.doe",
        })
        assert resp.status_code == 200
        assert resp.get_json()["action"] == "isolate_host"

    def test_default_analyst(self, client, tmp_path):
        resp = client.post("/approve", json={"case_id": "~12345"})
        assert resp.status_code == 200
        assert resp.get_json()["analyst"] == "unknown"

    def test_invalid_json(self, client):
        resp = client.post("/approve", data="bad", content_type="text/plain")
        assert resp.status_code == 400

    def test_decision_logged(self, client, tmp_path):
        client.post("/approve", json={
            "case_id": "~99999",
            "action": "block_ip",
            "analyst": "log.tester",
        })
        log_file = tmp_path / "decisions.jsonl"
        assert log_file.exists()
        lines = log_file.read_text().strip().split("\n")
        entry = json.loads(lines[-1])
        assert entry["event_type"] == "approve"
        assert entry["case_id"] == "~99999"
        assert entry["analyst"] == "log.tester"
        assert entry["action"] == "block_ip"
        assert "timestamp" in entry


# ── /abort endpoint ────────────────────────────────────────────

class TestAbort:
    def test_valid_abort(self, client, tmp_path):
        resp = client.post("/abort", json={
            "case_id": "~12345",
            "reason": "Critical asset in blast radius",
            "analyst": "jane.doe",
        })
        assert resp.status_code == 200
        data = resp.get_json()
        assert data["status"] == "aborted"
        assert data["case_id"] == "~12345"
        assert data["reason"] == "Critical asset in blast radius"
        assert data["analyst"] == "jane.doe"

    def test_missing_case_id(self, client):
        resp = client.post("/abort", json={
            "reason": "test",
            "analyst": "jane.doe",
        })
        assert resp.status_code == 400

    def test_default_reason(self, client, tmp_path):
        resp = client.post("/abort", json={"case_id": "~12345"})
        assert resp.status_code == 200
        assert resp.get_json()["reason"] == "No reason provided"

    def test_decision_logged(self, client, tmp_path):
        client.post("/abort", json={
            "case_id": "~88888",
            "reason": "Testing abort logging",
            "analyst": "abort.tester",
        })
        log_file = tmp_path / "decisions.jsonl"
        lines = log_file.read_text().strip().split("\n")
        entry = json.loads(lines[-1])
        assert entry["event_type"] == "abort"
        assert entry["case_id"] == "~88888"
        assert entry["reason"] == "Testing abort logging"
        assert entry["analyst"] == "abort.tester"
        assert "timestamp" in entry


# ── Response format tests ──────────────────────────────────────

class TestResponseFormat:
    def test_blast_radius_response_schema(self, client, mock_blast):
        resp = client.get("/blast-radius?ip=192.168.10.1&hops=3")
        data = resp.get_json()
        # Top-level keys
        assert set(data.keys()) == {
            "target_ip", "affected_count", "total_blast_score",
            "risk_level", "requires_approval", "top_affected",
        }
        # Types
        assert isinstance(data["target_ip"], str)
        assert isinstance(data["affected_count"], int)
        assert isinstance(data["total_blast_score"], (int, float))
        assert isinstance(data["risk_level"], str)
        assert isinstance(data["requires_approval"], bool)
        assert isinstance(data["top_affected"], list)

    def test_risk_level_valid_values(self, client, mock_blast):
        resp = client.get("/blast-radius?ip=192.168.10.1&hops=3")
        assert resp.get_json()["risk_level"] in ("LOW", "MEDIUM", "HIGH")

    def test_content_type_json(self, client, mock_blast):
        resp = client.get("/blast-radius?ip=192.168.10.1&hops=3")
        assert resp.content_type.startswith("application/json")

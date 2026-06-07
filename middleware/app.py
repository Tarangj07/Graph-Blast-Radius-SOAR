"""Flask middleware — bridges TheHive webhook alerts ↔ Neo4j blast radius.

Endpoints:
    POST /webhook/alert   — TheHive alert webhook receiver
    GET  /blast-radius     — Direct blast radius query for frontend
    POST /approve          — Analyst approves containment action
    POST /abort            — Analyst aborts containment action
    GET  /health           — Health check
"""

import json
import logging
import os
import sys
from datetime import datetime, timezone

from dotenv import load_dotenv
from flask import Flask, jsonify, request

load_dotenv()

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from graph.db import get_driver, close_driver, health_check
from middleware.blast_engine import run_blast_radius
from middleware.scoring import requires_approval, DEFAULT_BLAST_SCORE_GATE
from middleware.thehive_client import TheHiveClient

# ── App setup ──────────────────────────────────────────────────

app = Flask(__name__)
app.config["JSON_SORT_KEYS"] = False

LOG_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "logs")
os.makedirs(LOG_DIR, exist_ok=True)
DECISIONS_LOG = os.path.join(LOG_DIR, "decisions.jsonl")

# Logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger(__name__)

# Clients
thehive = TheHiveClient()


# ── Structured decision logging ────────────────────────────────

def log_decision(event_type: str, case_id: str, analyst: str, details: dict) -> None:
    """Append a structured decision entry to logs/decisions.jsonl."""
    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event_type": event_type,
        "case_id": case_id,
        "analyst": analyst,
        **details,
    }
    try:
        with open(DECISIONS_LOG, "a") as f:
            f.write(json.dumps(entry) + "\n")
    except OSError as e:
        logger.error("Failed to write decision log: %s", e)
    logger.info("Decision logged: %s case=%s analyst=%s", event_type, case_id, analyst)


# ── Endpoints ──────────────────────────────────────────────────

@app.route("/health", methods=["GET"])
def health():
    """Health check endpoint."""
    db_ok = health_check()
    return jsonify({"status": "ok" if db_ok else "degraded", "database": db_ok}), \
        200 if db_ok else 503


@app.route("/webhook/alert", methods=["POST"])
def webhook_alert():
    """Receive TheHive alert webhook, run blast radius, attach report to case.

    Expected body (TheHive webhook format):
    {
      "objectType": "alert",
      "object": {
        "id": "~12345",
        "title": "Lateral movement detected",
        "source": "wazuh",
        "sourceRef": "alert-001",
        "artifacts": [
          { "dataType": "ip", "data": "192.168.1.50" }
        ]
      }
    }
    """
    body = request.get_json(silent=True)
    if not body:
        return jsonify({"error": "Invalid JSON body"}), 400

    obj = body.get("object", {})
    case_id = obj.get("id")
    artifacts = obj.get("artifacts", [])

    # Extract target IP from artifacts
    target_ip = None
    for art in artifacts:
        if art.get("dataType") == "ip" and art.get("data"):
            target_ip = art["data"]
            break

    if not target_ip:
        return jsonify({"error": "No IP artifact found in alert"}), 400

    logger.info("Webhook alert received: case=%s, target_ip=%s", case_id, target_ip)

    # Run blast radius
    blast_score_gate = float(os.getenv("BLAST_SCORE_GATE", DEFAULT_BLAST_SCORE_GATE))
    report = run_blast_radius(target_ip, max_hops=3, blast_score_gate=blast_score_gate)

    # Attach report to TheHive case
    if case_id:
        thehive.add_case_observation(
            case_id=case_id,
            title=f"Blast Radius Report — {target_ip}",
            description=(
                f"Containment of **{target_ip}** would affect "
                f"**{report['affected_count']}** assets with a total "
                f"blast score of **{report['total_blast_score']}** "
                f"(risk: {report['risk_level']})."
            ),
            data=report,
        )

    return jsonify(report), 200


@app.route("/blast-radius", methods=["GET"])
def blast_radius():
    """Direct blast radius query for the frontend graph panel.

    Query params:
        ip    — Target IP address (required)
        hops  — Max traversal depth 1–4 (default 3)
    """
    target_ip = request.args.get("ip")
    if not target_ip:
        return jsonify({"error": "Missing required parameter 'ip'"}), 400

    max_hops = request.args.get("hops", 3, type=int)
    max_hops = max(1, min(max_hops, 4))

    blast_score_gate = float(os.getenv("BLAST_SCORE_GATE", DEFAULT_BLAST_SCORE_GATE))
    report = run_blast_radius(target_ip, max_hops=max_hops, blast_score_gate=blast_score_gate)
    return jsonify(report), 200


@app.route("/approve", methods=["POST"])
def approve():
    """Analyst approves a containment action.

    Expected body:
    {
      "case_id": "~12345",
      "action": "isolate_host",
      "analyst": "john.doe"
    }
    """
    body = request.get_json(silent=True)
    if not body:
        return jsonify({"error": "Invalid JSON body"}), 400

    case_id = body.get("case_id")
    action = body.get("action", "isolate_host")
    analyst = body.get("analyst", "unknown")

    if not case_id:
        return jsonify({"error": "Missing required field 'case_id'"}), 400

    log_decision("approve", case_id, analyst, {"action": action})

    # NOTE: In production, this would trigger the actual containment action
    # in TheHive here. For the prototype, we just log the decision.
    logger.info("Approval for case %s: action=%s by %s", case_id, action, analyst)

    # Optionally create a task on the case to track execution
    thehive.create_case_task(case_id, f"Execute containment: {action}")

    return jsonify({
        "status": "approved",
        "case_id": case_id,
        "action": action,
        "analyst": analyst,
    }), 200


@app.route("/abort", methods=["POST"])
def abort():
    """Analyst aborts a containment action.

    Expected body:
    {
      "case_id": "~12345",
      "reason": "Critical asset in blast radius",
      "analyst": "john.doe"
    }
    """
    body = request.get_json(silent=True)
    if not body:
        return jsonify({"error": "Invalid JSON body"}), 400

    case_id = body.get("case_id")
    reason = body.get("reason", "No reason provided")
    analyst = body.get("analyst", "unknown")

    if not case_id:
        return jsonify({"error": "Missing required field 'case_id'"}), 400

    log_decision("abort", case_id, analyst, {"reason": reason})
    logger.info("Abort for case %s: reason='%s' by %s", case_id, reason, analyst)

    return jsonify({
        "status": "aborted",
        "case_id": case_id,
        "reason": reason,
        "analyst": analyst,
    }), 200


# ── Teardown ───────────────────────────────────────────────────

@app.teardown_appcontext
def shutdown_session(exception=None):
    """Close Neo4j driver on app shutdown."""
    pass  # Driver is reused as singleton; closed on process exit


def main():
    """Entry point: `flask --app middleware/app.py run`."""
    port = int(os.getenv("FLASK_PORT", 5050))
    debug = os.getenv("FLASK_DEBUG", "false").lower() == "true"
    app.run(host="0.0.0.0", port=port, debug=debug)


if __name__ == "__main__":
    main()

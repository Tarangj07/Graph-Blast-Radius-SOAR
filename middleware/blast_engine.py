"""Core blast radius computation logic.

Orchestrates the Neo4j query layer with scoring to produce
the structured impact report returned by the API endpoints.
"""

import os
from typing import Any

from middleware.scoring import (
    classify_risk,
    compute_blast_score,
    DEFAULT_BLAST_SCORE_GATE,
    DEFAULT_TOP_N,
    get_relationship_weight,
    rank_assets,
    requires_approval,
    total_blast_score,
)
from graph.queries import get_blast_radius


def run_blast_radius(
    target_ip: str,
    max_hops: int = 3,
    blast_score_gate: float = None,
) -> dict[str, Any]:
    """Run full blast radius analysis from a target IP.

    Args:
        target_ip: IP address of the containment target.
        max_hops: Maximum graph traversal depth (1–4).
        blast_score_gate: Override for the approval gate threshold.

    Returns:
        Structured dict with keys:
            target_ip, affected_count, total_blast_score,
            risk_level, requires_approval, top_affected
    """
    if blast_score_gate is None:
        blast_score_gate = float(os.getenv("BLAST_SCORE_GATE", DEFAULT_BLAST_SCORE_GATE))

    # Clamp max_hops to sane range
    max_hops = max(1, min(max_hops, 4))

    # Query Neo4j for raw blast radius results
    raw_results = get_blast_radius(target_ip, max_hops=max_hops, limit=DEFAULT_TOP_N)

    # Compute weighted blast scores.
    # If the result includes a relationship_type (from enriched queries), use it;
    # otherwise fall back to the unweighted criticality/hop formula.
    for r in raw_results:
        rel_type = r.get("relationship_type", "CONNECTS_TO")
        r["blast_score"] = compute_blast_score(
            r["criticality"], r["hop_distance"], rel_type,
        )

    # Rank and limit
    top_affected = rank_assets(raw_results, top_n=DEFAULT_TOP_N)

    # Aggregate
    total = total_blast_score(raw_results)
    risk = classify_risk(total)
    gate = requires_approval(total, gate=blast_score_gate)

    return {
        "target_ip": target_ip,
        "affected_count": len(raw_results),
        "total_blast_score": total,
        "risk_level": risk,
        "requires_approval": gate,
        "top_affected": top_affected,
    }

"""Blast score formula and asset ranking.

Blast score = (criticality × relationship_weight) / hop_distance
- Higher score = more dangerous to touch
- Relationship weights reflect dependency criticality (DEPENDS_ON > AUTHENTICATES_THROUGH > TRUSTS > CONNECTS_TO > MEMBER_OF)
- Score threshold (gate): total blast score >= 20 → require analyst approval
"""

from typing import Any

# Risk level thresholds (total blast score)
LOW_THRESHOLD = 10.0
HIGH_THRESHOLD = 30.0

# Default approval gate
DEFAULT_BLAST_SCORE_GATE = 20.0

# Number of top affected assets to return
DEFAULT_TOP_N = 20

# Relationship type weights — higher means more critical dependency
RELATIONSHIP_WEIGHTS: dict[str, float] = {
    "DEPENDS_ON":             1.5,   # e.g. web app depends on DB — highest impact
    "AUTHENTICATES_THROUGH":  1.2,   # auth dependency — significant impact
    "TRUSTS":                 1.1,   # AD trust — moderate impact
    "CONNECTS_TO":            1.0,   # basic connectivity — baseline
    "MEMBER_OF":              0.8,   # group membership — lower impact
}


def get_relationship_weight(rel_type: str) -> float:
    """Return the weight for a given relationship type.

    Args:
        rel_type: Relationship type string (e.g. "DEPENDS_ON").

    Returns:
        Weight multiplier. Defaults to 1.0 for unknown types.
    """
    return RELATIONSHIP_WEIGHTS.get(rel_type, 1.0)


def compute_blast_score(
    criticality: int,
    hop_distance: int,
    relationship_type: str = "CONNECTS_TO",
) -> float:
    """Compute blast score for a single asset.

    Score = (criticality × relationship_weight) / hop_distance

    Args:
        criticality: Asset criticality (1–10 scale)
        hop_distance: Number of graph hops from target (≥ 1)
        relationship_type: Type of relationship (affects weight)

    Returns:
        Blast score rounded to 2 decimal places.

    Examples:
        >>> compute_blast_score(10, 1, "DEPENDS_ON")
        15.0
        >>> compute_blast_score(10, 1, "CONNECTS_TO")
        10.0
        >>> compute_blast_score(5, 2, "AUTHENTICATES_THROUGH")
        3.0
        >>> compute_blast_score(8, 3)
        2.67
    """
    if hop_distance < 1:
        raise ValueError("hop_distance must be >= 1")
    if criticality < 0:
        raise ValueError("criticality must be >= 0")
    weight = get_relationship_weight(relationship_type)
    return round((criticality * weight) / hop_distance, 2)


def classify_risk(total_blast_score: float) -> str:
    """Classify overall risk level from aggregated blast score.

    Args:
        total_blast_score: Sum of all individual blast scores.

    Returns:
        "LOW", "MEDIUM", or "HIGH"
    """
    if total_blast_score < LOW_THRESHOLD:
        return "LOW"
    elif total_blast_score < HIGH_THRESHOLD:
        return "MEDIUM"
    else:
        return "HIGH"


def requires_approval(total_blast_score: float, gate: float = DEFAULT_BLAST_SCORE_GATE) -> bool:
    """Determine if the total blast score exceeds the human-in-the-loop gate.

    Args:
        total_blast_score: Sum of all individual blast scores.
        gate: Score threshold above which analyst approval is required.

    Returns:
        True if analyst approval is required.
    """
    return total_blast_score >= gate


def rank_assets(assets: list[dict[str, Any]], top_n: int = DEFAULT_TOP_N) -> list[dict[str, Any]]:
    """Sort assets by blast_score descending and return the top N.

    Args:
        assets: List of asset dicts (must contain 'blast_score' key).
        top_n: Maximum number of assets to return.

    Returns:
        Sorted and truncated list of asset dicts.
    """
    sorted_assets = sorted(assets, key=lambda a: a.get("blast_score", 0), reverse=True)
    return sorted_assets[:top_n]


def total_blast_score(assets: list[dict[str, Any]]) -> float:
    """Sum blast scores across all affected assets.

    Args:
        assets: List of asset dicts with 'blast_score' keys.

    Returns:
        Total blast score rounded to 2 decimal places.
    """
    return round(sum(a.get("blast_score", 0) for a in assets), 2)

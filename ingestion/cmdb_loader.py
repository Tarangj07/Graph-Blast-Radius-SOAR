"""Load CMDB JSON data to update Asset nodes with criticality, owner, and type.

Usage:
    python -m ingestion.cmdb_loader --input ingestion/sample_data/mock_cmdb.json
"""

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from graph.db import get_driver, close_driver
from graph.queries import create_asset


def load_cmdb(filepath: str) -> list[dict]:
    """Load CMDB JSON file."""
    with open(filepath, "r") as f:
        return json.load(f)


def ingest_cmdb(records: list[dict]) -> None:
    """Create or update Asset nodes from CMDB records."""
    for rec in records:
        create_asset(
            ip=rec["ip"],
            hostname=rec.get("hostname", ""),
            service=rec.get("service", ""),
            criticality=rec.get("criticality", 1),
            owner=rec.get("owner", ""),
            asset_type=rec.get("asset_type", "server"),
        )
    print(f"  Updated {len(records)} Asset nodes with CMDB data.")


def main() -> None:
    parser = argparse.ArgumentParser(description="Load CMDB JSON → Neo4j")
    parser.add_argument("--input", required=True, help="Path to CMDB JSON file")
    args = parser.parse_args()

    print(f"Loading CMDB data from {args.input}...")
    records = load_cmdb(args.input)
    print(f"Found {len(records)} CMDB records.")

    try:
        ingest_cmdb(records)
        print("CMDB load complete.")
    finally:
        close_driver()


if __name__ == "__main__":
    main()

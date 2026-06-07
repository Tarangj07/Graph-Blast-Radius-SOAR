"""Parse BloodHound SharpHound JSON output and populate AD trust edges in Neo4j.

Parses the following SharpHound collector files:
  - *_computers.json    → Asset nodes (servers, workstations)
  - *_users.json        → Asset nodes (user accounts, service accounts)
  - *_groups.json       → MEMBER_OF relationships
  - *_sessions.json     → AUTHENTICATES_THROUGH relationships (user → computer sessions)
  - *_trusts.json       → TRUSTS relationships (inter-domain trusts)

Relationship types: AUTHENTICATES_THROUGH, TRUSTS, MEMBER_OF.

Usage:
    python -m ingestion.bloodhound_parser --input <bloodhound_export_directory>
"""

import argparse
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from graph.db import get_driver, close_driver
from graph.queries import create_asset, create_relationship


def load_json(filepath: str) -> list[dict]:
    """Load a BloodHound JSON export file (one JSON object per line or array)."""
    records = []
    with open(filepath, "r") as f:
        content = f.read().strip()
    # BloodHound exports can be either a JSON array or newline-delimited JSON
    if content.startswith("["):
        return json.loads(content)
    for line in content.splitlines():
        line = line.strip()
        if line:
            records.append(json.loads(line))
    return records


def ingest_computers(computers: list[dict]) -> None:
    """Ingest computer objects as Asset nodes if they don't already exist."""
    for comp in computers:
        props = comp.get("Properties", comp)
        ip = props.get("ip") or props.get("IPAddress", "")
        hostname = props.get("name") or props.get("Name", "")
        if not ip:
            continue
        existing = True  # will be merged if exists
        create_asset(
            ip=ip,
            hostname=str(hostname),
            os=str(props.get("operatingsystem", "")),
            service="AD Computer",
            asset_type="server",
        )
    print(f"  Processed {len(computers)} computer records.")


def _extract_pairs(
    items: list[dict],
    source_key: str,
    target_key: str,
    rel_type: str,
    default_method: str = "kerberos",
) -> list[tuple]:
    """Extract (source_ip, target_ip) pairs from BloodHound relationship data."""
    pairs = []
    for item in items:
        props = item.get("Properties", item)
        source = props.get(source_key, "")
        target = props.get(target_key, "")
        if source and target:
            pairs.append((str(source), str(target), rel_type, default_method))
    return pairs


def ingest_bloodhound_dir(input_dir: str) -> None:
    """Load BloodHound JSON files from a directory and ingest relationships."""
    p = Path(input_dir)
    ingested = []

    # Computers → Asset nodes
    for comp_file in p.glob("*_computers.json"):
        print(f"  Loading {comp_file.name}...")
        computers = load_json(str(comp_file))
        ingest_computers(computers)
        ingested.append(f"{len(computers)} computers")

    # Users → Asset nodes (user accounts, service accounts)
    for user_file in p.glob("*_users.json"):
        print(f"  Loading {user_file.name}...")
        users = load_json(str(user_file))
        for user in users:
            props = user.get("Properties", user)
            # Users may not have an IP; use UPN or samaccountname as identifier
            upn = props.get("name") or props.get("samaccountname") or props.get("Name", "")
            if not upn:
                continue
            # Use UPN as the "ip" field (unique identifier for user assets)
            create_asset(
                ip=str(upn),
                hostname=str(props.get("displayname", upn)),
                service=str(props.get("description", "AD User")),
                asset_type="service_account",
            )
        ingested.append(f"{len(users)} users")

    # Groups → MEMBER_OF relationships
    for grp_file in p.glob("*_groups.json"):
        print(f"  Loading {grp_file.name}...")
        groups = load_json(str(grp_file))
        for grp in groups:
            members = grp.get("Members", [])
            grp_props = grp.get("Properties", grp)
            grp_name = grp_props.get("name", "")
            for member in members:
                member_props = member.get("Properties", member)
                member_name = member_props.get("name", "")
                if grp_name and member_name:
                    create_relationship(
                        str(member_name),
                        str(grp_name),
                        "MEMBER_OF",
                    )
        ingested.append(f"{len(groups)} groups")

    # Sessions → AUTHENTICATES_THROUGH relationships
    for sess_file in p.glob("*_sessions.json"):
        print(f"  Loading {sess_file.name}...")
        sessions = load_json(str(sess_file))
        for sess in sessions:
            props = sess.get("Properties", sess)
            computer = props.get("computer", "") or props.get("ComputerName", "")
            user = props.get("user", "") or props.get("UserName", "")
            if computer and user:
                create_relationship(
                    str(computer),
                    str(user),
                    "AUTHENTICATES_THROUGH",
                    method="kerberos",
                )
        ingested.append(f"{len(sessions)} sessions")

    # Trusts → TRUSTS relationships
    for trust_file in p.glob("*_trusts.json"):
        print(f"  Loading {trust_file.name}...")
        trusts = load_json(str(trust_file))
        for trust in trusts:
            props = trust.get("Properties", trust)
            source = props.get("source", "") or props.get("SourceDomain", "")
            target = props.get("target", "") or props.get("TargetDomain", "")
            trust_type = props.get("trusttype", "") or props.get("TrustType", "")
            if source and target:
                create_relationship(
                    str(source),
                    str(target),
                    "TRUSTS",
                    trust_type=str(trust_type),
                )
        ingested.append(f"{len(trusts)} trusts")

    if not ingested:
        print("  No BloodHound JSON files found. Expected files matching:")
        print("    *_computers.json, *_groups.json, *_sessions.json, *_trusts.json")
    else:
        print(f"  Ingested: {', '.join(ingested)}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Parse BloodHound JSON → Neo4j")
    parser.add_argument("--input", required=True,
                        help="Path to BloodHound export directory")
    args = parser.parse_args()

    print(f"Parsing BloodHound data from {args.input}...")
    try:
        ingest_bloodhound_dir(args.input)
        print("Ingestion complete.")
    finally:
        close_driver()


if __name__ == "__main__":
    main()

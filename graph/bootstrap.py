"""Apply schema constraints and indexes to a fresh Neo4j database.

Usage:
    python -m graph.bootstrap
"""

import os
import sys

from graph.db import get_driver, close_driver


def bootstrap_schema(schema_file: str = None) -> None:
    """Read the .cypher schema file and execute each statement."""
    if schema_file is None:
        schema_file = os.path.join(os.path.dirname(__file__), "schema.cypher")

    with open(schema_file, "r") as f:
        raw = f.read()

    # Strip comments and split on semicolons
    statements = []
    for line in raw.splitlines():
        line = line.strip()
        if line.startswith("--") or not line:
            continue
        statements.append(line)

    full_text = " ".join(statements)
    for stmt in full_text.split(";"):
        stmt = stmt.strip()
        if not stmt:
            continue
        try:
            with get_driver().session() as session:
                session.run(stmt)
            print(f"  ✓ {stmt[:80]}...")
        except Exception as e:
            print(f"  ✗ {stmt[:80]}...  →  {e}", file=sys.stderr)


if __name__ == "__main__":
    print("Bootstrapping Neo4j schema...")
    try:
        bootstrap_schema()
        print("Schema applied successfully.")
    finally:
        close_driver()

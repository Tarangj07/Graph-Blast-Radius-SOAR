"""Neo4j driver singleton — manages the database connection lifecycle."""

import os
from typing import Optional

from dotenv import load_dotenv
from neo4j import GraphDatabase, Driver

load_dotenv()

_DRIVER: Optional[Driver] = None


def get_driver() -> Driver:
    """Return a singleton Neo4j driver instance.

    Connection parameters are read from environment variables:
    NEO4J_URI, NEO4J_USER, NEO4J_PASSWORD.
    """
    global _DRIVER
    if _DRIVER is None:
        uri = os.getenv("NEO4J_URI", "bolt://localhost:7687")
        user = os.getenv("NEO4J_USER", "neo4j")
        password = os.getenv("NEO4J_PASSWORD", "changeme")
        _DRIVER = GraphDatabase.driver(uri, auth=(user, password))
    return _DRIVER


def close_driver() -> None:
    """Close the singleton driver if it is open."""
    global _DRIVER
    if _DRIVER is not None:
        _DRIVER.close()
        _DRIVER = None


def health_check() -> bool:
    """Return True if the Neo4j instance is reachable and responsive."""
    driver = get_driver()
    try:
        driver.verify_connectivity()
        with driver.session() as session:
            result = session.run("RETURN 1 AS ok")
            record = result.single()
            return record is not None and record["ok"] == 1
    except Exception:
        return False

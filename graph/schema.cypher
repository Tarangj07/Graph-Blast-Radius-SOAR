-- ──────────────────────────────────────────────
-- Neo4j schema — run once on a fresh database
-- ──────────────────────────────────────────────

-- Constraints
CREATE CONSTRAINT asset_ip IF NOT EXISTS
  FOR (a:Asset) REQUIRE a.ip IS UNIQUE;

-- Indexes
CREATE INDEX asset_hostname IF NOT EXISTS
  FOR (a:Asset) ON (a.hostname);

CREATE INDEX asset_criticality IF NOT EXISTS
  FOR (a:Asset) ON (a.criticality);

CREATE INDEX asset_asset_type IF NOT EXISTS
  FOR (a:Asset) ON (a.asset_type);

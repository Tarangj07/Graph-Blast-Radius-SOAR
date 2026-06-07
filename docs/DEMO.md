# Demo Walkthrough — Blast Radius Predictor

> Step-by-step guide to demonstrate the full end-to-end flow: trigger alert → view blast radius → approve/abort → see decision log.

## Prerequisites

- Docker & Docker Compose running
- Neo4j accessible at `http://localhost:7474`
- Python 3.11+ with dependencies installed
- A web browser

---

## Step 1 — Start the infrastructure

```bash
# Start Neo4j (and Flask) via Docker Compose
docker-compose up -d

# Verify Neo4j is healthy
curl -s http://localhost:7474/ | head -5
```

Expected: Neo4j Browser loads at `http://localhost:7474`.

---

## Step 2 — Create the graph schema

```bash
# Run once on a fresh database
python3 -m graph.bootstrap
```

Expected output:
```
Bootstrapping Neo4j schema...
  ✓ CREATE CONSTRAINT asset_ip IF NOT EXISTS...
  ✓ CREATE INDEX asset_hostname IF NOT EXISTS...
  ✓ CREATE INDEX asset_criticality IF NOT EXISTS...
  ✓ CREATE INDEX asset_asset_type IF NOT EXISTS...
Schema applied successfully.
```

---

## Step 3 — Populate the graph with sample data

```bash
# Ingest nmap scan data (creates Asset nodes + CONNECTS_TO edges)
python3 -m ingestion.nmap_parser --input ingestion/sample_data/sample_nmap.xml

# Load CMDB data (updates criticality, owner, asset_type)
python3 -m ingestion.cmdb_loader --input ingestion/sample_data/mock_cmdb.json
```

Expected output:
```
Parsing ingestion/sample_data/sample_nmap.xml...
Found 7 live hosts.
Ingesting into Neo4j...
  Created 7 Asset nodes.
  Created 12 CONNECTS_TO relationships.
Ingestion complete.

Loading CMDB data from ingestion/sample_data/mock_cmdb.json...
Found 7 CMDB records.
  Updated 7 Asset nodes with CMDB data.
CMDB load complete.
```

---

## Step 4 — Add richer relationship data

```bash
python3 -c "
from graph.db import close_driver
from graph.queries import create_relationship

# Web server depends on DB and DNS (DC)
create_relationship('192.168.10.3', '192.168.10.10', 'DEPENDS_ON', dependency_type='db')
create_relationship('192.168.10.3', '192.168.10.1', 'DEPENDS_ON', dependency_type='dns')

# Workstations authenticate through DC
create_relationship('192.168.10.2', '192.168.10.1', 'AUTHENTICATES_THROUGH', method='kerberos')
create_relationship('192.168.10.20', '192.168.10.1', 'AUTHENTICATES_THROUGH', method='kerberos')
create_relationship('192.168.10.21', '192.168.10.1', 'AUTHENTICATES_THROUGH', method='ntlm')

# DB depends on DNS (DC)
create_relationship('192.168.10.10', '192.168.10.1', 'DEPENDS_ON', dependency_type='dns')

close_driver()
print('Relationships added.')
"
```

---

## Step 5 — Start the Flask middleware

```bash
# Terminal 1: Start Flask
flask --app middleware/app.py run --port 5050
```

Expected:
```
 * Running on http://0.0.0.0:5050
```

---

## Step 6 — Open the analyst decision panel

Open `frontend/index.html` in your browser (or serve it):

```bash
# Option A: Direct file open
open frontend/index.html

# Option B: Simple HTTP server (avoids CORS issues)
cd frontend && python3 -m http.server 8080
# Then open http://localhost:8080
```

---

## Step 7 — Demo Scenario: Attacker Isolation (Easy)

1. In the input field, enter: `192.168.10.50`
2. Select `3 hops` and click **Analyze**
3. Observe:
   - **Risk level**: LOW (green badge)
   - **Affected assets**: 1–2
   - **Total blast score**: ~1.0
   - **Approval required**: No
   - The attacker node appears at the edge of the graph with minimal connections
4. Click **✓ Approve** — the action is logged to `logs/decisions.jsonl`

**Analyst decision**: ✅ Isolate — low blast score, no critical dependencies.

---

## Step 8 — Demo Scenario: Web Server Containment (Hard)

1. Clear the input, enter: `192.168.10.3`
2. Click **Analyze**
3. Observe:
   - **Risk level**: MEDIUM/HIGH
   - **Affected assets**: 6
   - **Total blast score**: ~28.5 (above the 20.0 gate)
   - **Approval required**: YES
   - The graph shows dc01 (crit 10) and db01 (crit 9) just 1 hop away
4. Click on the **dc01** node in the graph or sidebar
5. The detail panel shows: IP, hostname, service, criticality=10, blast_score=10.0
6. Click **✗ Abort** — enter reason: "DC and DB in blast radius"

**Analyst decision**: ❌ Abort full isolation — instead, block the C2 channel at the firewall.

---

## Step 9 — Demo Scenario: Domain Controller (Critical Judgment)

1. Enter: `192.168.10.1`
2. Click **Analyze**
3. Observe:
   - **Risk level**: MEDIUM
   - **Total blast score**: ~14.5 (below the 20.0 gate!)
   - **Approval required**: No
   - But the DC is criticality 10 — the blast score understates real-world impact
4. This demonstrates a key insight: **blast score is a guide, not a replacement for analyst judgment**

**Analyst decision**: ❌ Abort — DC isolation would cripple the entire enterprise despite moderate blast score.

---

## Step 10 — Verify decision log

```bash
cat logs/decisions.jsonl
```

Expected output (JSON lines):
```json
{"timestamp": "2026-06-07T...", "event_type": "approve", "case_id": "~0", "analyst": "analyst", "action": "isolate_host"}
{"timestamp": "2026-06-07T...", "event_type": "abort", "case_id": "~0", "analyst": "analyst", "reason": "DC and DB in blast radius"}
```

---

## Step 11 — Verify via Neo4j Browser

Open `http://localhost:7474` and run:

```cypher
-- View all assets and relationships
MATCH (a:Asset) RETURN a

-- View the full graph
MATCH (a:Asset)-[r]->(b:Asset) RETURN a, r, b

-- Check blast radius from webserver01
MATCH path = (c:Asset {ip: '192.168.10.3'})-[*1..3]->(a:Asset)
WHERE a.ip <> '192.168.10.3'
RETURN a.ip, a.hostname, a.criticality, min(length(path)) AS hops
ORDER BY a.criticality DESC
```

---

## API-only demo (no frontend)

```bash
# Health check
curl http://localhost:5050/health

# Blast radius query
curl "http://localhost:5050/blast-radius?ip=192.168.10.3&hops=3" | python3 -m json.tool

# Webhook alert simulation
curl -X POST http://localhost:5050/webhook/alert \
  -H "Content-Type: application/json" \
  -d '{
    "objectType": "alert",
    "object": {
      "id": "~12345",
      "title": "Lateral movement detected",
      "source": "wazuh",
      "sourceRef": "alert-001",
      "artifacts": [{"dataType": "ip", "data": "192.168.10.3"}]
    }
  }' | python3 -m json.tool

# Approve action
curl -X POST http://localhost:5050/approve \
  -H "Content-Type: application/json" \
  -d '{"case_id": "~12345", "action": "isolate_host", "analyst": "demo.analyst"}'

# Abort action
curl -X POST http://localhost:5050/abort \
  -H "Content-Type: application/json" \
  -d '{"case_id": "~12345", "reason": "Critical assets in blast radius", "analyst": "demo.analyst"}'
```

---

## Troubleshooting

| Symptom | Fix |
|---|---|
| `Connection refused` on Neo4j | `docker-compose up -d neo4j` and wait for healthy status |
| `Writing in read access mode` error | Ensure you're using `execute_write` for MERGE queries (fixed in v2) |
| Frontend shows no data | Ensure Flask is running on port 5050; check browser console for CORS errors |
| Empty blast radius results | Verify graph data: `python3 -c "from graph.queries import count_assets; print(count_assets())"` |
| Schema not applied | Run `python3 -m graph.bootstrap` |

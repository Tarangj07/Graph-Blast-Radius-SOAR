# Graph-based Blast Radius Predictor for SOAR Decision Support

A pre-response decision-support layer for a SOAR platform. Before any containment action (IP block, host isolation, account quarantine) executes, the system queries a live Neo4j asset relationship graph to compute which other assets would be affected — ranked by a blast score — and presents the analyst with an interactive impact map for approval.

**Goal:** Reduce false containment decisions in a SOC by giving analysts full downstream scope awareness before they approve automated response actions.

**Status:** Functional prototype — M.Tech capstone project

---

## Architecture

```
SIEM alert (Wazuh)
       │
       ▼
TheHive (alert created)
       │  webhook POST /webhook/alert
       ▼
Flask middleware (middleware/app.py)
       │
       ├──► Neo4j blast radius query  ──► blast score per affected asset
       │
       ├──► Attach impact report to TheHive case (custom fields)
       │
       └──► Return JSON to analyst UI
                    │
                    ▼
          D3.js force-directed graph
          (analyst approves / modifies / aborts)
                    │
                    ▼
          TheHive action fires (or is blocked)
```

---

## Tech stack

| Component | Technology |
|---|---|
| Graph database | Neo4j 5.x/6.x Community |
| Graph driver | Official `neo4j` Python driver |
| SOAR platform | TheHive v5 |
| Middleware | Python + Flask 3.x |
| Frontend | D3.js v7 (vanilla JS, no frameworks) |
| Ingestion | nmap XML, BloodHound JSON (computers, users, groups, sessions, trusts) |
| Orchestration | Docker Compose |
| Testing | pytest (79 tests) |

---

## Blast score formula

```
blast_score = (criticality × relationship_weight) / hop_distance
```

### Parameters

| Parameter | Description |
|---|---|
| **criticality** | 1–10 scale from CMDB (10 = most critical) |
| **hop_distance** | Number of graph hops from the target asset |
| **relationship_weight** | Multiplier based on dependency type |

### Relationship weights

| Relationship | Weight | Rationale |
|---|---|---|
| `DEPENDS_ON` | 1.5 | Highest — e.g. web app depends on DB |
| `AUTHENTICATES_THROUGH` | 1.2 | Auth dependency — significant impact |
| `TRUSTS` | 1.1 | AD trust — moderate impact |
| `CONNECTS_TO` | 1.0 | Baseline — basic connectivity |
| `MEMBER_OF` | 0.8 | Lowest — group membership |

### Approval gate

Total blast score ≥ 20 → requires analyst approval before containment executes.

---

## Quick start

### Prerequisites

- Docker & Docker Compose
- Python 3.11+
- pip

### Setup

```bash
# 1. Copy and fill in environment variables
cp .env.example .env

# 2. Start Neo4j via Docker Compose
docker-compose up -d

# 3. Install Python dependencies
pip install -r requirements.txt

# 4. Create graph schema (run once on fresh DB)
python3 -m graph.bootstrap

# 5. Populate graph with sample data
python3 -m ingestion.nmap_parser --input ingestion/sample_data/sample_nmap.xml
python3 -m ingestion.cmdb_loader --input ingestion/sample_data/mock_cmdb.json

# 6. Add richer relationships (DEPENDS_ON, AUTHENTICATES_THROUGH)
python3 -c "
from graph.db import close_driver
from graph.queries import create_relationship
create_relationship('192.168.10.3', '192.168.10.10', 'DEPENDS_ON', dependency_type='db')
create_relationship('192.168.10.3', '192.168.10.1', 'DEPENDS_ON', dependency_type='dns')
create_relationship('192.168.10.2', '192.168.10.1', 'AUTHENTICATES_THROUGH', method='kerberos')
create_relationship('192.168.10.20', '192.168.10.1', 'AUTHENTICATES_THROUGH', method='kerberos')
create_relationship('192.168.10.21', '192.168.10.1', 'AUTHENTICATES_THROUGH', method='ntlm')
create_relationship('192.168.10.10', '192.168.10.1', 'DEPENDS_ON', dependency_type='dns')
close_driver()
"

# 7. Run the middleware
flask --app middleware/app.py run --port 5050

# 8. Open frontend
open frontend/index.html
```

### Verify Neo4j

Open [http://localhost:7474](http://localhost:7474) — connect with credentials from `.env`.

---

## API endpoints

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/health` | Health check (returns DB connectivity status) |
| `POST` | `/webhook/alert` | Receives TheHive alert webhook, runs blast radius, attaches report to case |
| `GET` | `/blast-radius?ip=<ip>&hops=<1-4>` | Direct blast radius query for frontend graph panel |
| `POST` | `/approve` | Analyst approves containment action (logged to JSONL) |
| `POST` | `/abort` | Analyst aborts containment action (logged to JSONL) |

---

## Demo

See [docs/DEMO.md](docs/DEMO.md) for a complete step-by-step walkthrough including:
- 3 demo scenarios (attacker isolation, web server containment, DC compromise)
- API-only demo using `curl`
- Verifying results in Neo4j Browser
- Troubleshooting guide

---

## Testing

```bash
# Run all tests (requires live Neo4j)
pytest tests/ -v --live

# Unit tests only (no live Neo4j needed)
pytest tests/test_blast_engine.py -v

# API integration tests (mocked Neo4j)
pytest tests/test_api.py -v

# Query integration tests (requires Neo4j)
pytest tests/test_queries.py -v --live

# Performance benchmarks (requires Neo4j)
pytest tests/test_performance.py -v --live
```

### Test results

| Test file | Tests | Scope |
|---|---|---|
| `test_blast_engine.py` | 37 | Unit tests: scoring, risk classification, ranking, engine orchestration (incl. weighted scores) |
| `test_api.py` | 26 | API endpoint tests: request/response validation, error handling, decision logging |
| `test_queries.py` | 21 | Neo4j integration: CRUD, relationships, blast radius queries, graph rendering data |
| `test_performance.py` | 5 | Latency benchmarks: 50/100/500 nodes at 1–4 hops, all < 200ms target |
| **Total** | **89** | |

---

## BloodHound ingestion

The BloodHound parser supports all SharpHound collector output files:

```bash
# Ingest from a directory containing SharpHound JSON exports
python3 -m ingestion.bloodhound_parser --input /path/to/bloodhound_export/
```

Supported files:
- `*_computers.json` → Asset nodes (servers, workstations)
- `*_users.json` → Asset nodes (user accounts, service accounts)
- `*_groups.json` → `MEMBER_OF` relationships
- `*_sessions.json` → `AUTHENTICATES_THROUGH` relationships
- `*_trusts.json` → `TRUSTS` relationships

---

## Research

The project includes a controlled experiment framework (Condition A: raw alert only vs Condition B: alert + blast radius panel):

```bash
# Run analysis on collected results
python3 -m research/analyse.py
```

See `research/scenarios/` for the 4 scenario definitions and `research/results.csv` for the data schema.

---

## Project structure

```
blast-radius-predictor/
├── CLAUDE.md                  # Project instructions
├── README.md                  # This file
├── plan.md                    # 8-phase development plan
├── requirements.txt           # Python dependencies
├── docker-compose.yml         # Neo4j + Flask containers
├── Dockerfile                 # Flask container image
├── .env.example               # Environment variable template
├── .gitignore
│
├── ingestion/                 # Graph population scripts
│   ├── nmap_parser.py         # nmap XML → Assets + CONNECTS_TO
│   ├── bloodhound_parser.py   # BloodHound JSON → AD trust edges
│   ├── cmdb_loader.py         # CMDB JSON → criticality scores
│   └── sample_data/
│       ├── mock_cmdb.json
│       └── sample_nmap.xml
│
├── graph/                     # Neo4j interaction layer
│   ├── schema.cypher          # Constraints + indexes
│   ├── queries.py             # All Cypher queries as Python functions
│   ├── db.py                  # Driver singleton
│   └── bootstrap.py           # Schema bootstrap script
│
├── middleware/                # Flask webhook service
│   ├── app.py                 # 5 REST endpoints + decision logging
│   ├── blast_engine.py        # Blast radius orchestration
│   ├── scoring.py             # Weighted blast score formula
│   └── thehive_client.py      # TheHive REST API wrapper
│
├── frontend/                  # Analyst decision panel (D3.js)
│   ├── index.html             # Query form, graph canvas, sidebar, actions
│   ├── graph.js               # D3 force-directed graph renderer
│   ├── api.js                 # REST API client
│   └── styles.css             # SOC dark theme
│
├── tests/
│   ├── conftest.py            # Shared config (--live flag)
│   ├── test_blast_engine.py   # 37 unit tests
│   ├── test_api.py            # 26 API integration tests
│   ├── test_queries.py        # 21 Neo4j integration tests
│   ├── test_performance.py    # 5 latency benchmarks
│   └── fixtures/
│       └── mock_blast_radius.json
│
├── research/                  # Thesis experiment scaffolding
│   ├── results.csv            # Experiment data collector
│   ├── analyse.py             # Statistical analysis + plots
│   └── scenarios/
│       ├── scenario_1_attacker_isolation.json
│       ├── scenario_2_webserver_containment.json
│       ├── scenario_3_dc_isolation.json
│       └── scenario_4_fileserver_quarantine.json
│
├── docs/
│   └── DEMO.md                # Step-by-step demo walkthrough
│
└── logs/
    └── decisions.jsonl        # Analyst approval/abort log
```

---

## Known limitations

- D3 frontend performance degrades with graphs > 50 nodes (no virtualization/canvas rendering yet)
- TheHive Bearer token auth not yet implemented (API key only)
- No real-time graph updates — page reload required to see new data
- Research experiment data collection UI not yet built (manual CSV entry)

---

## License

M.Tech capstone project.

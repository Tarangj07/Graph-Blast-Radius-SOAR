# Development Plan — Graph-based Blast Radius Predictor for SOAR

> **Project status:** Not started (only `CLAUDE.md` exists)
> **Target:** M.Tech capstone — working prototype + research data collection
> **Estimated total effort:** ~8–10 weeks part-time

---

## Phase 0 — Project scaffolding & dev environment
**Goal:** Repo skeleton, Docker Compose, env config, dependency files. Zero business logic.

### Tasks
1. **Create directory tree** — all folders from the repo structure in `CLAUDE.md` (`ingestion/`, `graph/`, `middleware/`, `frontend/`, `tests/fixtures/`, `research/`, `logs/`)
2. **Write `requirements.txt`** — pin versions: `flask>=3.0`, `neo4j>=5.0`, `python-dotenv>=1.0`, `requests>=2.31`, `pytest>=7.0`
3. **Write `.env.example`** — all env vars from `CLAUDE.md` section "Environment variables"
4. **Write `docker-compose.yml`** — two services: `neo4j` (5.x Community, ports 7474 + 7687, persistent volume) and `flask` (build from local, port 5050, env_file `.env`)
5. **Write `.gitignore`** — `.env`, `__pycache__/`, `*.pyc`, `.claude/`, `logs/*.jsonl`, `*.egg-info`
6. **Write `README.md`** — project title, one-paragraph description, architecture diagram (ASCII), setup instructions (from `CLAUDE.md`), and link to this plan
7. **Verify:** `docker-compose up -d` starts Neo4j, it's reachable at `http://localhost:7474`

### Deliverables
- Full directory structure
- `docker-compose.yml` + `.env.example` + `requirements.txt` + `.gitignore` + `README.md`
- Neo4j running in Docker

---

## Phase 1 — Neo4j graph layer
**Goal:** Schema creation, driver singleton, and all Cypher query functions. No ingestion yet — just the DB interaction layer.

### Tasks
1. **`graph/db.py`** — Neo4j driver singleton using `python-dotenv` for `NEO4J_URI`, `NEO4J_USER`, `NEO4J_PASSWORD`; expose `get_driver()` and `close_driver()`; add health-check function
2. **`graph/schema.cypher`** — constraints and indexes from `CLAUDE.md` data model section (unique constraint on `Asset.ip`, indexes on `hostname` and `criticality`)
3. **`graph/queries.py`** — Python functions wrapping Cypher:
   - `create_asset(ip, hostname, os, service, criticality, owner, asset_type)` — MERGE on `ip`
   - `create_relationship(from_ip, to_ip, rel_type, **props)` — generic relationship writer
   - `get_blast_radius(target_ip, max_hops)` — the core query from `CLAUDE.md` (criticality / hop_distance)
   - `get_asset(ip)` — single asset lookup
   - `delete_all()` — for testing
4. **Run schema** against the Docker Neo4j instance via `python -c` one-liner or a small bootstrap script
5. **Verify:** Insert a few assets and relationships manually via `get_asset` / `create_asset`, confirm in Neo4j Browser

### Deliverables
- `graph/db.py`, `graph/schema.cypher`, `graph/queries.py`
- Schema applied to running Neo4j instance
- Manual smoke test passed

---

## Phase 2 — Data ingestion scripts
**Goal:** Populate the graph from nmap XML, BloodHound JSON, and mock CMDB data.

### Tasks
1. **`ingestion/sample_data/sample_nmap.xml`** — synthetic nmap XML for the 7 lab hosts (use `nmap -oX` format; include open ports, OS guesses, hostnames)
2. **`ingestion/sample_data/mock_cmdb.json`** — JSON array of CMDB records keyed by IP with `criticality`, `owner`, `asset_type`
3. **`ingestion/nmap_parser.py`** — parse nmap XML → call `create_asset()` + `create_relationship()` for each `CONNECTS_TO` edge; CLI: `--input <file>`
4. **`ingestion/bloodhound_parser.py`** — parse BloodHound `computers.json` + `groups.json` → `AUTHENTICATES_THROUGH`, `TRUSTS`, `MEMBER_OF` edges; CLI: `--input <dir>`
5. **`ingestion/cmdb_loader.py`** — load CMDB JSON → update `criticality`, `owner`, `asset_type` on existing Asset nodes; CLI: `--input <file>`
6. **End-to-end ingestion test** — run all three parsers, verify graph in Neo4j Browser (should see 7 nodes with correct labels, multiple relationship types)

### Deliverables
- `ingestion/nmap_parser.py`, `ingestion/bloodhound_parser.py`, `ingestion/cmdb_loader.py`
- `ingestion/sample_data/sample_nmap.xml`, `ingestion/sample_data/mock_cmdb.json`
- Graph populated with lab topology

---

## Phase 3 — Blast engine & scoring
**Goal:** Core blast radius computation logic and the scoring formula.

### Tasks
1. **`middleware/scoring.py`** — implement:
   - `compute_blast_score(criticality, hop_distance)` → `criticality / hop_distance`
   - `classify_risk(total_blast_score)` → `"LOW"` / `"MEDIUM"` / `"HIGH"` based on thresholds
   - `requires_approval(total_blast_score, gate=20.0)` → boolean
   - `rank_assets(assets)` — sort by blast_score descending, return top N
2. **`middleware/blast_engine.py`** — orchestration layer:
   - `run_blast_radius(target_ip, max_hops=3)` — calls `get_blast_radius()` from `graph/queries.py`, applies scoring, returns structured dict matching the API response schema in `CLAUDE.md`
3. **Unit tests** — `tests/test_blast_engine.py`:
   - Test scoring formula with known inputs
   - Test risk classification boundaries
   - Test approval gate logic
   - Use mock data from `tests/fixtures/` (no live Neo4j)
4. **Verify:** `pytest tests/test_blast_engine.py -v` passes

### Deliverables
- `middleware/scoring.py`, `middleware/blast_engine.py`
- `tests/test_blast_engine.py` with ≥ 8 test cases
- `tests/fixtures/` with mock Neo4j responses

---

## Phase 4 — Flask middleware & TheHive integration
**Goal:** Webhook receiver, TheHive API client, and REST endpoints.

### Tasks
1. **`middleware/thehive_client.py`** — TheHive REST API wrapper:
   - `get_case(case_id)` — GET `/api/v1/case/{id}`
   - `add_case_observation(case_id, description, data)` — POST custom field / observation with blast report
   - `create_case_task(case_id, title)` — optional: create a review task
   - Auth: API key header (`Authorization: Bearer <THEHIVE_API_KEY>`)
2. **`middleware/app.py`** — Flask app with endpoints:
   - `POST /webhook/alert` — parse TheHive webhook, run blast engine, attach report, return JSON response
   - `GET /blast-radius?ip=<target_ip>&hops=<1-4>` — direct query for frontend
   - `POST /approve` — log decision, trigger containment (stub — log to stdout/JSONL)
   - `POST /abort` — log decision with reason (stub — log to stdout/JSONL)
   - Health check: `GET /health`
3. **Structured logging** — all approvals/aborts written to `logs/decisions.jsonl` (one JSON object per line)
4. **Verify:** Start Flask with `flask run`, send a test POST to `/blast-radius?ip=192.168.10.1&hops=3`, confirm JSON response

### Deliverables
- `middleware/thehive_client.py`, `middleware/app.py`
- All 4 endpoints functional
- `logs/decisions.jsonl` written on approve/abort

---

## Phase 5 — D3.js frontend
**Goal:** Interactive force-directed graph for analyst decision panel.

### Tasks
1. **`frontend/index.html`** — page layout: header (target IP, risk level, blast score summary), graph canvas, approve/abort buttons, asset detail sidebar
2. **`frontend/styles.css`** — clean SOC-style dark theme; color nodes by criticality (green → red), color edges by relationship type
3. **`frontend/api.js`** — fetch wrappers:
   - `fetchBlastRadius(ip, hops)` → GET `/blast-radius`
   - `approveAction(case_id, action, analyst)` → POST `/approve`
   - `abortAction(case_id, reason, analyst)` → POST `/abort`
4. **`frontend/graph.js`** — D3 v7 force simulation:
   - Render nodes (Asset) and links (relationships) from API response
   - Node size proportional to criticality; node color by blast_score
   - Tooltips showing IP, hostname, service, criticality, blast_score
   - Zoom + pan
   - Click node → show detail sidebar
   - Animate entrance
5. **Verify:** Open `frontend/index.html` in browser, connect to running Flask backend, graph renders with lab data

### Deliverables
- `frontend/index.html`, `frontend/styles.css`, `frontend/api.js`, `frontend/graph.js`
- Interactive graph working end-to-end with backend

---

## Phase 6 — Testing & integration
**Goal:** Full test suite, integration tests, and performance validation.

### Tasks
1. **`tests/test_queries.py`** — integration tests (gated with `--live` flag):
   - Test `get_blast_radius` returns correct hop distances
   - Test blast score ordering
   - Test with the lab topology (7 nodes)
2. **Expand `tests/test_blast_engine.py`** — edge cases: single node, disconnected graph, max hops = 1
3. **API integration tests** — use Flask test client:
   - Test `/webhook/alert` with sample TheHive payload
   - Test `/blast-radius` with valid/invalid IPs
   - Test `/approve` and `/abort` logging
4. **Performance test** — verify blast radius query returns < 200ms on 500-node graph (generate synthetic data if needed)
5. **Verify:** `pytest tests/ -v` all pass; `pytest tests/ -v --live` pass with Neo4j running

### Deliverables
- `tests/test_queries.py`, expanded `tests/test_blast_engine.py`
- API integration tests
- Performance benchmark results documented

---

## Phase 7 — Research scaffolding
**Goal:** Data collection infrastructure for the thesis experiment.

### Tasks
1. **`research/results.csv`** — CSV with columns: `session_id`, `condition` (A/B), `scenario_id`, `time_to_decision_sec`, `containment_scope`, `false_containment`, `confidence_rating`, `timestamp`
2. **`research/scenarios/`** — 4 scenario definition files (JSON) describing the alert context, target IP, and expected correct decision for each trial
3. **`research/analyse.py`** — analysis script:
   - Load `results.csv`
   - Compute mean/time per condition
   - False containment rate per condition
   - Confidence comparison
   - Output summary table + basic matplotlib charts
4. **Verify:** Run `research/analyse.py` with dummy data, confirm output

### Deliverables
- `research/results.csv` (schema)
- `research/scenarios/` (4 scenario JSONs)
- `research/analyse.py`

---

## Phase 8 — Polish, documentation & known-limitations pass
**Goal:** Address known limitations from `CLAUDE.md`, final docs, demo readiness.

### Tasks
1. **Address known limitations** (prioritized):
   - [ ] Add BloodHound user session data parsing (currently only computers + groups)
   - [ ] Implement TheHive Bearer token auth (currently API key only)
   - [ ] Add D3 performance optimization for > 50 nodes (Web Worker or canvas rendering)
   - [ ] Persist analyst decisions to file (currently stdout only — partially done in Phase 4)
   - [ ] Consider weighted blast score by relationship type (stretch goal)
2. **Update `README.md`** — add architecture diagram, API docs, screenshot of frontend
3. **Update `CLAUDE.md`** — mark completed items, update status
4. **Demo script** — write a step-by-step demo walkthrough document (`docs/DEMO.md`) showing: trigger alert → view blast radius → approve/abort → see decision log
5. **Verify:** Full end-to-end demo works: alert → webhook → blast radius → frontend → approve → decision log

### Deliverables
- Updated `README.md` + `docs/DEMO.md`
- Known limitations addressed (at least 3 of 5)
- Demo-ready prototype

---

## Dependency graph (phase ordering)

```
Phase 0 (Scaffolding)
  │
  ├──► Phase 1 (Graph layer)  ◄── must complete before Phase 2, 3, 6
  │       │
  │       ├──► Phase 2 (Ingestion)  ──► provides data for Phase 5, 6
  │       │
  │       └──► Phase 3 (Blast engine) ◄── needs Phase 1
  │               │
  │               └──► Phase 4 (Middleware) ◄── needs Phase 3
  │                       │
  │                       └──► Phase 5 (Frontend) ◄── needs Phase 2, 4
  │
  ├──► Phase 6 (Testing)  ◄── needs Phase 1, 2, 3, 4
  │
  ├──► Phase 7 (Research)  ◄── can start anytime after Phase 0
  │
  └──► Phase 8 (Polish)  ◄── needs all above
```

---

## Risk register

| Risk | Impact | Mitigation |
|---|---|---|
| Neo4j Docker networking issues on host | Blocks Phase 1+ | Test `docker-compose up` in Phase 0; use host networking if needed |
| TheHive instance unavailable for integration | Blocks Phase 4 e2e | Build with mock TheHive responses; integration test gated `--live` |
| D3 performance with large graphs | Degrades Phase 5 UX | Implement canvas rendering fallback in Phase 8 |
| BloodHound JSON format varies by collector version | Parsing errors in Phase 2 | Document expected format; add defensive parsing with warnings |
| Blast score formula needs tuning | Affects research validity | Make weights configurable; document in `research/` |

---

## Summary checklist (for tracking)

- [ ] Phase 0 — Project scaffolding & dev environment
- [ ] Phase 1 — Neo4j graph layer
- [ ] Phase 2 — Data ingestion scripts
- [ ] Phase 3 — Blast engine & scoring
- [ ] Phase 4 — Flask middleware & TheHive integration
- [ ] Phase 5 — D3.js frontend
- [ ] Phase 6 — Testing & integration
- [ ] Phase 7 — Research scaffolding
- [ ] Phase 8 — Polish, documentation & demo readiness

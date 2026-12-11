# Gooseyard Gno.land Indexer, API, Web UI & MCP Server

Downloads smart contracts (`gno.land/r/...`) and pure packages (`gno.land/p/...`) from Gno.land (via `tx-indexer` GraphQL bulk queries, Tendermint2 ABCI RPC, `genesis.json`, or local directories), parses Gno-specific AST constructs (`cur realm`, `cross(cur)`, `chain/*`), classifies packages and functions/methods, flags security footguns, tracks deployer reliability and live `MsgCall` usage, computes version diffs and semantic embeddings, exports AI blueprints, and serves a Web UI + REST API + MCP server with an autonomous 30-minute scanner.

## Build

```bash
go build -o gooseyard ./cmd/gooseyard
```

## Quick Start

### 1. Bulk-Ingest Mainnet & Compute Reliability Scores

```bash
./gooseyard crawl --source graphql --db data/gno-index.db --export data/exports
```

Every `crawl` and `reindex` updates:

- **6-Dimension Reliability & Bayesian Deployer Leaderboard** (`S`/`A`/`B`/`C`/`D`) prioritizing trusted deployers first in RPC scans and AI search.
- **Live `MsgCall` Execution Metrics** (`msg_call_count`, `unique_callers`, per-function `call_count`) via `tx-indexer`.
- **8-Rule AI Security Auditor** (`audit`): detects `origin_caller_without_assert`, `unchecked_origin_send`, `unprotected_crossing_mutation`, `unvalidated_coin_amount`, `cross_realm_reentrancy_risk`, `unbounded_iteration_dos`, `unchecked_send_coins_error`, and `mutable_global_return`, generating an Attack Surface matrix, Risk Score/Grade, and Gno checklist (`./gooseyard audit`).
- **Gno Test & Filetest Generator** (`testgen`): synthesizes idiomatic `*_test.gno` suites (`testing.SetRealm`, `testing.SetOriginSend`, `uassert.PanicsWithMessage`) and `*_filetest.gno` scaffolds plus Mainnet reference tests (`./gooseyard testgen`).
- **Cross-Realm Caller Snippets** (`cross_calls`), **Version Lineage & API Diffs** (`/v0` → `/v1` → `/v2`), and **Hybrid BM25 + Vector RRF Embeddings**.

### 2. Run the Web UI, REST API, Connected MCP Server & 30-Minute Scanner

```bash
./gooseyard serve --addr 127.0.0.1:1111 --scan-interval 30m --db data/gno-index.db
```

Endpoints exposed:

- **Web Dashboard**: `http://127.0.0.1:1111/`
- **Streamable HTTP MCP**: `http://127.0.0.1:1111/mcp`
- **REST API**:
  - `GET /api/v1/health` · `GET /api/v1/scheduler` · `GET /api/v1/stats`
  - `GET /api/v1/deployers?tier=S&limit=25` · `GET /api/v1/deployers/details?id=moul`
  - `GET /api/v1/packages` · `GET /api/v1/packages/context?pkg=gno.land/r/gnoland/wugnot&format=md|json`
  - `GET /api/v1/functions` · `GET /api/v1/functions/details?id=gno.land/r/gnoland/wugnot%23Deposit`
  - `GET|POST /api/v1/audit?pkg=...&format=md|json` (8-rule AI security audit + attack surface + checklist)
  - `GET|POST /api/v1/testgen?pkg=...&format=md|json` (unit test & filetest generator + Mainnet test snippets)
  - `POST /api/v1/verify` (syntax, indexed imports/symbols, security footguns, and hydrated `gno test`)
  - `POST /api/v1/crawl` · `POST /api/v1/score`

### 3. Stdio MCP Mode

```bash
./gooseyard mcp --api http://127.0.0.1:1111
# or directly against SQLite:
./gooseyard mcp --db data/gno-index.db
```

MCP tools exposed:

- `search_gno_functions` · `search_gno_packages`
- `get_contract_context` · `get_function_details`
- `audit_gno_contract` · `generate_gno_tests` · `verify_gno_code`
- `list_top_deployers` · `get_deployer_profile`
- `list_gno_taxonomy`

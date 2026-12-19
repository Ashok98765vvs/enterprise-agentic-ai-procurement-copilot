# Verification Report

## Measured Results (macOS Apple Silicon, Python 3.14.0 & Docker Python 3.12)

### Automated Tests & Offline Evaluation
- **`pytest -v` (`.venv`, Python 3.14.0):** **24 passed in 0.34s** (20 original tests + 4 Ollama tests covering structured JSON extraction with markdown fences, connection-error fallback, invalid-schema fallback, grounded policy summaries, zero-source skip, and policy outage fallback).
- **Synthetic scenario evaluation (`python -m evaluation.run`):**
  - `business_pass`: **8/8** exact expected outcomes (`normal`, `urgent`, `flexible`, `stock`, `budget`, `capacity`, `unknown`, `other_sku`).
  - `retrieval_hit_at_2`: **4/4** labeled smoke queries.
  - `median_ms`: **0.91 ms** (recorded in `evaluation/latest_offline_report.json`).

### Live Local Ollama Integration Tests (`qwen2.5:3b`, Ollama `0.40.14`)
Executed locally against `http://127.0.0.1:11434/api/chat` (zero paid APIs, zero external calls):
- **Extraction bug caught & fixed:** Before switching to `_OllamaDraft` (`budget_usd` + Python `Decimal` conversion), `qwen2.5:3b` returned `250000` cents instead of `2500000` for `$25,000`. After offloading USD-to-cents conversion to Python `Decimal`, all live cases matched exactly:
  - `500 industrial valves, 7 days, $25,000` → `V001`, `500`, `2500000`, `7` (**1894.3 ms**, `fallback_used: false`)
  - `60 safety sensors, 3 days, $5,500.50` → `S001`, `60`, `550050`, `3` (**605.8 ms**, `fallback_used: false`)
  - `200 drill components, 10 days, $44,000.00` → `D001`, `200`, `4400000`, `10` (**623.9 ms**, `fallback_used: false`)
- **Grounded policy summary (`What is the supplier approval policy?`):** Cited `[PROC-01]` and `[PROC-02]` (**964.6 ms**, `fallback_used: false`).
- **Zero-source skip (`zzzzxyz`):** `summary: null`, `latency_ms: 0.0`, `fallback_used: false` (Ollama not called).
- **Fallback verification (unreachable port `127.0.0.1:19999`):**
  - Interpret fell back to `offline-regex-parser` (`ConnectError`, **25.3 ms**, `fallback_used: true`).
  - Policy fell back to `extractive-offline` (`ConnectError`, **12.3 ms**, `fallback_used: true`, warning returned).

### Dual Docker Container Verification (Recorded Prior to Release Commit)
- **`procurement-copilot` (offline, `127.0.0.1:8000`):** `python:3.12-slim`, non-root `appuser`, persistent volume `procurement-demo`, Docker `HEALTHCHECK` reported `healthy`.
- **`procurement-copilot-ollama` (`MODEL_MODE=ollama`, `127.0.0.1:8001`):** `python:3.12-slim`, non-root `appuser`, cloned volume `procurement-demo-ollama` (`PRAGMA integrity_check`: `ok`, 27 existing requests preserved), reached host Ollama via `http://host.docker.internal:11434` (`200 ['qwen2.5:3b']`), Docker `HEALTHCHECK` reported `healthy`.
- End-to-end HTTP checks on `http://localhost:8001`: `/health` (`200`), `/` (`200`, telemetry badge IDs present), `/api/interpret` (`200`, `756.1 ms`, `fallback_used: false`), `/api/requests` (`201`, `pending_approval`, shortage `180`, `Atlas Demo` `$19,800.00`), `/api/policy` (`200`, `843.8 ms`, `fallback_used: false`), `/api/requests/{id}/decision` (`200`, `approved`, `order_created: false`).
- Auth/RBAC checks: unauthenticated `401`, employee approval `403`, double approval `409`, `no_purchase` and `blocked` branches verified.

### Admin Dashboard, CSV, Dynamic Mapping & Policy RAG Tests (Latest Run)
- **`pytest -v` (`.venv`, Python 3.14.0):** **28 passed in 0.48s** (24 prior + 4 new suites: admin auth/RBAC/duplicate-key guard, product & supplier CRUD + dynamic offline/Ollama SKU mapping + delete guard + audit events, atomic CSV import/export with `skip`/`upsert` and duplicate rejection, and policy CRUD + immediate RAG index refresh + historical request preservation).
- **Offline evaluation (`python -m evaluation.run`):** `business_pass: 8/8`, `retrieval_hit_at_2: 4/4`, `median_ms: 0.88`.
- **Frontend JavaScript syntax (`node --check`):** `JS_SYNTAX_OK`.
- **Isolated Docker container verification (`procurement-copilot-admin-test`, `127.0.0.1:8002`, cloned volume `procurement-demo-admin-test`):**
  - Database backups saved locally to `backups/` (gitignored & dockerignored): `copilot-offline-backup.db` (`98304` B), `copilot-ollama-backup.db` (`114688` B).
  - Preserved historical approved request `6977f7c9-789e-46b7-85a3-426c9da65808` (`200 approved`).
  - Admin RBAC enforced (`employee`/`buyer` → `403` on `/api/admin/*`, `admin` → `403` on `/decision`).
  - Dynamic SKU `G001` (`industrial gearboxes`, stock `10`) created via API → **live `qwen2.5:3b` via `host.docker.internal:11434`** extracted `{'sku': 'G001', 'quantity': 50, 'budget_cents': 500000, 'deadline_days': 5}` in **1578.2 ms** (`fallback_used: false`).
  - Supplier `Gear Demo` added/updated (`$90`, `3d`, cap `120`, approved) → workflow computed shortage `40`, total `360000` cents (`$3,600.00`) → buyer approved (`order_created: false`).
  - CSV export verified; bad CSV rejected atomically (`422`); valid upsert returned `inserted: 1, updated: 1, skipped: 0`.
  - Policy `PROC-04` (`Hazmat certification`) added → RAG index refreshed immediately to `5` policies → retrieved `['PROC-04', 'SEC-01']` with live `qwen2.5:3b` summary citing `[PROC-04]` (**758.5 ms**, `fallback_used: false`).
  - Admin audit log recorded 5 mutation events (`inventory_csv_imported`, `policy_created`, `product_created`, `supplier_created`, `supplier_updated`).

## Untested Features & Limitations
- **Live Microsoft Foundry / Azure OpenAI:** Adapter contract is mock-tested only; no live Azure endpoint, key, quota, or managed identity was tested.
- **Interactive automated browser clicks:** Automated Chrome DevTools browser verification was blocked because Chrome remote debugging (`DevToolsActivePort`) was not enabled on the machine. Frontend HTML, telemetry badge IDs, and API contracts were verified via HTTP.
- **Cloud / production deployment:** Azure Container Apps, Entra ID per-user RBAC, managed Postgres, ERP integration, idempotency keys, load testing, OpenTelemetry metrics/alerts, and security certification are **not** implemented or tested.
- **Small synthetic benchmark:** 8 workflow cases and 4 retrieval queries are regression/smoke checks, not a statistically valid LLM accuracy, hallucination-rate, or production SLA benchmark.
- **Python version note:** Local `.venv` runs Python `3.14.0`; `Dockerfile` and `.github/workflows/ci.yml` target Python `3.12`.

# Enterprise Agentic AI Procurement Copilot

**Independent personal portfolio / interview practice project.** Inspired by Jack's description of a Halliburton AI engineering role. Not affiliated with Halliburton; no company data, proprietary policies, live vendors, ERP access or purchasing authority. All records and policy text are fictional.

## What it does
An employee enters a request, reviews the extracted fields, submits it, and gets a traceable recommendation. LangGraph coordinates specialist workflow nodes, LangChain Core exposes SQL tools, FastAPI validates requests, SQLite stores inventory, supplier offers, decisions and audit events. Sparse-vector retrieval provides synthetic policy citations. A buyer can approve or reject a recommendation, but no purchase order is ever sent.

Default mode is deterministic/offline (no API key or AI usage charges). Two optional model modes draft structured intent and an unverified policy summary; neither can execute purchases or override validation:
- **Local Ollama (`MODEL_MODE=ollama`)**: calls a locally running Ollama server (`/api/chat`, tested with `qwen2.5:3b`, `stream: false`, `temperature: 0`, structured JSON schema via `format`). The model extracts `budget_usd` into an internal `_OllamaDraft` schema and Python `Decimal` deterministically converts dollars to exact integer `budget_cents` before Pydantic `Request` validation. On connection errors, timeouts, or invalid output, request extraction falls back to the offline regex parser and policy lookup falls back to extractive excerpts.
- **Microsoft Foundry / Azure OpenAI (`MODEL_MODE=azure`)**: mock-tested chat completions adapter (not live-tested).

This is a controlled agentic workflow, not a swarm of autonomous LLMs. Offline retrieval is token-based cosine ranking and extractive answers, not neural embeddings. The frontend displays live **Active model**, **Inference latency**, and **Fallback status** badges populated from `/health`, `/api/interpret`, and `/api/policy`.

## Quick start on macOS (Intel or Apple Silicon)

1. Install Python 3.12 from https://www.python.org/downloads/ and optionally VS Code from https://code.visualstudio.com/.
2. Extract the ZIP in Finder. Open Terminal and change to the extracted folder. Example:
   ```bash
   cd ~/Downloads/procurement-copilot
   python3 --version
   ```
3. If the version isn't 3.12, install it and use `python3.12` in the commands. Run:
   ```bash
   python3.12 -m venv .venv
   source .venv/bin/activate
   python -m pip install --upgrade pip
   python -m pip install -r requirements-dev.txt
   python -m pytest -q
   python -m evaluation.run
   python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
   ```
   Alternative if python3 is 3.12: `bash run.sh`.
4. Open **http://127.0.0.1:8000** in Chrome or Safari. Swagger: **http://127.0.0.1:8000/docs**.
5. Use the prefilled request, click Interpret request, review the fields, and click Analyze request. Expect shortage 180; Atlas Demo, $19,800, 5 days; pending approval. Open the trace and citations. Then approve using the buyer key. No order is created.
6. Try budget $100, a deadline of 1 day, and required quantity 100. See the blocked and no-purchase branches.
7. Stop server with Ctrl+C. Restart with `source .venv/bin/activate` then the uvicorn command. Database persists in runtime/copilot.db. To reset **demo data only**, stop the server and remove that file. Do not reset an actual production database.

First-time dependency installation requires internet. After install, offline mode uses no external service. If port 8000 is occupied, use `--port 8001` and open that port instead. If dependencies fail, verify Python version/architecture and availability of package downloads.

## Local Ollama mode (no paid APIs)
Tested on macOS with Ollama `0.40.14` and the local `qwen2.5:3b` model (`1.9 GB`, `Q4_K_M`):
```bash
ollama list                         # confirm qwen2.5:3b is installed locally
curl http://127.0.0.1:11434/api/tags # verify Ollama API is running
```
Run the upgraded Docker container alongside an existing offline container on port `8000` (using `host.docker.internal:11434` to reach Ollama on the macOS host and a separate SQLite volume to avoid lock contention):
```bash
docker build -t procurement-copilot:ollama .
docker volume create procurement-demo-ollama
docker run -d --name procurement-copilot-ollama --restart unless-stopped \
  -p 127.0.0.1:8001:8000 -v procurement-demo-ollama:/app/runtime \
  -e MODEL_MODE=ollama \
  -e OLLAMA_BASE_URL=http://host.docker.internal:11434 \
  -e OLLAMA_MODEL=qwen2.5:3b \
  procurement-copilot:ollama
```
Open **http://127.0.0.1:8001**. If Ollama stops or returns invalid JSON/schema output, the UI automatically flags **Fallback: ACTIVE** and uses the deterministic offline parser or extractive policy excerpts. Inventory, supplier eligibility, integer-cent cost calculation, policy gate validation, and human approval never call the LLM.

To run natively without Docker, set `OLLAMA_BASE_URL=http://127.0.0.1:11434` instead of `host.docker.internal`.

- **Admin Dashboard (`ADMIN_KEY`, default `demo-admin`)**: separate administrator role with FastAPI CRUD endpoints for products/inventory, supplier offers, and synthetic policies; atomic CSV import/export (`skip` or `upsert`); dynamic product `<select>` and dynamic Ollama/offline SKU mapping from SQLite; automatic RAG index refresh after policy edits; and full audit logging of every data modification. The LLM cannot modify inventory, suppliers, or policies.

## API walkthrough
```bash
curl http://127.0.0.1:8000/health
curl -X POST http://127.0.0.1:8000/api/requests \
  -H 'Content-Type: application/json' -H 'X-API-Key: demo-employee' \
  -d '{"sku":"V001","quantity":500,"budget_cents":2500000,"deadline_days":7}'
# Copy returned id, substitute it below:
curl -X POST http://127.0.0.1:8000/api/requests/REPLACE_ID/decision \
  -H 'Content-Type: application/json' -H 'X-API-Key: demo-buyer' \
  -d '{"action":"approve","reason":"Buyer reviewed recommendation"}'
```
Amounts are integer cents; structured request is authoritative. API key auth is a teaching example, not enterprise identity. Keys are shared per role; buyer sees all demo requests, employee sees employee-owned records. Do not expose default demo keys on public internet.

## Architecture
```mermaid
flowchart TD
  UI[Employee browser] --> API[FastAPI / Pydantic]
  API --> Draft[Offline parser or optional Azure LLM draft]
  Draft --> Review[Employee reviews fields]
  Review --> I[Inventory specialist / SQL tool]
  I -->|Stock sufficient or unknown| Finish[Finish]
  I -->|Shortage| S[Supplier specialist / SQL tool]
  S --> F[Finance: exact cents and eligibility]
  F --> P[Policy retrieval: sparse cosine vectors]
  P --> V[Validation: deterministic gates]
  V -->|Eligible| A[Pending buyer approval in SQLite]
  V -->|No compliant option| Block[Blocked]
  A --> B[Buyer approve or reject]
  B --> Audit[Audit log / no order]
```
LangGraph executes a bounded directed graph; each node has a focused role and passes typed state to the next. Human approval is a separate REST transaction (durable DB state), not LangGraph interrupt/checkpointer. No automatic ordering or reservation. All prices and policies are demo snapshots.

## Files
- app/graph.py: orchestration, LangChain tools, conditional branches, deterministic business checks
- app/db.py: parameterized SQL, seed data, persistence and transactional state transitions
- app/rag.py: sparse vectors, similarity rank, retrieved excerpts and policy citations
- app/llm.py: offline parser, local Ollama `/api/chat` adapter (`_OllamaDraft` + `Decimal` cents conversion + fallback telemetry), optional Azure adapter, and unverified draft summaries
- app/main.py: endpoints, role checks, audit access and timing logs
- app/models.py: strict Pydantic request schema
- app/static/index.html: interactive frontend with model, latency, and fallback telemetry badges; no JavaScript dependencies
- data/: synthetic CSV and JSON files
- tests/: API, graph, policy, security and provider mock tests
- evaluation/: labeled scenarios, retrieval tests, recorded offline run
- docs/: deployment runbook and interview guide
- Dockerfile and .github/workflows/ci.yml: container and CI templates

## Next
Read [Deployment](docs/DEPLOYMENT.md), [Interview guide](docs/INTERVIEW.md), and [Test report](docs/TEST_REPORT.md). Read code and implement one extension yourself before presenting it. Be transparent that this is a personal training project and not previous employer work.

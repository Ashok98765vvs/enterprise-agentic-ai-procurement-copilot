# From prototype to production: deployment runbook

## Stage 1: local baseline
Follow README. Verify tests and evaluation. A local successful recommendation does not prove production readiness. Check source IDs, decision access, invalid inputs and blocked paths.

## Stage 2A: local Ollama integration (live-tested on macOS with `qwen2.5:3b`)
1. Confirm Ollama is running on the macOS host and inspect installed models without downloading unneeded weights:
   ```bash
   ollama list
   curl -sS http://127.0.0.1:11434/api/tags
   ```
2. Build a dedicated image tag (`procurement-copilot:ollama`) so an existing offline container on `127.0.0.1:8000` can keep running uninterrupted.
3. Clone existing SQLite demo data (optional) into a separate persistent volume (`procurement-demo-ollama`) to preserve history without two containers sharing one SQLite file:
   ```bash
   docker volume create procurement-demo-ollama
   docker run --rm -v procurement-demo:/src:ro -v procurement-demo-ollama:/dst alpine sh -c "cp -a /src/. /dst/"
   ```
4. Start the Ollama-connected container bound strictly to loopback `127.0.0.1:8001`:
   ```bash
   docker run -d --name procurement-copilot-ollama --restart unless-stopped \
     -p 127.0.0.1:8001:8000 -v procurement-demo-ollama:/app/runtime \
     -e MODEL_MODE=ollama \
     -e OLLAMA_BASE_URL=http://host.docker.internal:11434 \
     -e OLLAMA_MODEL=qwen2.5:3b \
     procurement-copilot:ollama
   ```
   - `host.docker.internal` routes from the Docker Desktop container to Ollama on the macOS host. (On native Linux Docker Engine, add `--add-host=host.docker.internal:host-gateway` and ensure Ollama listens on the bridge interface.)
   - **Configuration variables:** `MODEL_MODE=ollama`, `OLLAMA_BASE_URL`, `OLLAMA_MODEL`, `OLLAMA_TIMEOUT_SECONDS` (default `60`).
   - **Extraction safety:** The LLM extracts `budget_usd` into `_OllamaDraft` (using Ollama's JSON schema `format` parameter and `temperature: 0`). Python `Decimal` deterministically converts USD to exact integer `budget_cents`, then Pydantic `Request` validates the result. Live testing caught `qwen2.5:3b` dropping a zero when asked to multiply `$25,000` by 100 directly; offloading arithmetic to Python eliminated that defect.
   - **Fallback behavior:** On connection errors, timeouts, or schema failures, `/api/interpret` falls back to `offline_parse` (`fallback_used: true`, `active_model: "offline-regex-parser"`) and `/api/policy` falls back to extractive excerpts (`active_model: "extractive-offline"`, `warning`). Zero-source policy queries skip Ollama altogether.
   - **Frontend telemetry:** `index.html` fetches `/health` on load and displays active model, inference latency (ms), and fallback status badges.
   - **Data & privacy:** All prompts and synthetic policy excerpts stay on the local machine; no paid APIs or external inference endpoints are used.

## Stage 2A-bis: Administrator Dashboard, Dynamic Catalog & DB-Backed Policies
- Set a strong distinct `ADMIN_KEY` (default `demo-admin`). Startup rejects duplicate keys across `EMPLOYEE_KEY`, `BUYER_KEY`, and `ADMIN_KEY` with HTTP `500` rather than silently shadowing a role.
- Separation of duties: `admin` manages products, suppliers, policies, CSV imports/exports, and RAG refresh; `admin` cannot approve buyer decisions (`403`).
- SQLite `policies` table is created and seeded non-destructively via `INSERT OR IGNORE` from `data/policies.json`, preserving all historical `requests` and `audit` rows.
- Back up SQLite volumes before testing upgrades and run new versions in an isolated container and cloned volume (`procurement-copilot-admin-test` on `127.0.0.1:8002`, volume `procurement-demo-admin-test`).
- All admin mutations write parameterized audit records (`product_created`, `product_updated`, `product_deleted`, `supplier_created`, `supplier_updated`, `supplier_deleted`, `policy_created`, `policy_updated`, `policy_deleted`, `inventory_csv_imported`, `suppliers_csv_imported`).

## Stage 2B: optional Microsoft Foundry integration (not live-tested)
Official docs: https://learn.microsoft.com/en-us/azure/ai-foundry/foundry-models/how-to/use-chat-completions
1. Use an Azure subscription that you control. Create a Foundry/Azure OpenAI resource and deploy a chat model that supports the v1 chat completions API. Choose your region/account based on actual availability.
2. In the resource, copy the Azure OpenAI endpoint, API key, and the exact model deployment name. Do not share them in chat or commit them.
3. In your local terminal, activate the venv and set:
   ```bash
   export MODEL_MODE=azure
   export AZURE_OPENAI_BASE_URL="https://YOUR-RESOURCE.openai.azure.com/openai/v1/"
   export AZURE_OPENAI_DEPLOYMENT="YOUR-DEPLOYMENT-NAME"
   read -s AZURE_OPENAI_API_KEY
   export AZURE_OPENAI_API_KEY
   python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
   ```
   When read prompts, paste key then press Enter. In zsh, 'read -s' works; do not echo the value.
4. In the browser, Interpret request sends text to the model. Review every draft. Policy lookup may show an unverified generated summary beside the authoritative source excerpts. The graph itself remains deterministic.
5. Run normal and ambiguous requests. Check invalid/no-key handling and costs. Provider errors cause a draft failure or extractive policy fallback; structured recommendation remains usable. No automatic retries are implemented: add bounded backoff for transient errors before real deployment.
6. Revert to offline using `export MODEL_MODE=offline`. Stop processes, unset credentials when done. Azure resources may incur charges; delete practice resources when no longer needed.

The adapter's HTTP request/response contract was mock-tested; no live model, tenant, deployment, quota, billing, or Azure authentication was tested. Model JSON is validated but untrusted. Do not submit sensitive data. Full Foundry Agent Service is not implemented; this adapter calls Azure OpenAI model inference only.

## Stage 3: local Docker (recipe, not executed here)
Install Docker Desktop for your Mac architecture, start it, then:
```bash
docker build -t procurement-copilot:local .
docker volume create procurement-demo
docker run --rm -p 127.0.0.1:8000:8000 \
  -v procurement-demo:/app/runtime procurement-copilot:local
```
Check /health and UI. The named volume preserves requests after stopping a container. If permissions prevent writes, use a freshly created empty named volume or adjust ownership for appuser; do not run production as root. Stop with Ctrl+C. Remove volume only for disposable demo data.

## Stage 4: version control and CI
Create a new private repository in your GitHub account, then:
```bash
git init
git add .
git commit -m "Build synthetic procurement workflow and evaluation"
git branch -M main
git remote add origin https://github.com/YOUR-USERNAME/YOUR-REPO.git
git push -u origin main
```
Review .gitignore and git status first. Do not commit keys or runtime database. CI workflow installs dependencies, runs pytest, runs synthetic evaluations, then builds the container. Check Actions for results; CI has not run on GitHub within this delivery. Use a PR for changes. For production, additionally pin trusted actions by SHA, scan dependencies/images, lock transitive dependencies, sign images and add approval gates. No automatic cloud deployment is configured.

## Stage 5: optional private Azure Container Apps sandbox
Official walkthrough: https://learn.microsoft.com/en-us/azure/container-apps/get-started-existing-container-image-portal
This is an illustrative disposable deployment route, not a production-certified setup.
1. Create a practice resource group and Azure Container Registry (ACR). Enable authentication using approved registry identity; do not make images public.
2. Build a Linux container compatible with the target platform (from an Apple Silicon Mac use a suitable target platform, e.g. linux/amd64 if required). Push a versioned image to ACR using the official registry workflow.
3. In Azure Portal, create a Container Apps environment and a Container App referencing the private registry image. Set container port 8000, resource limits and internal ingress. Restrict access to your authorized private network; use HTTPS and a controlled access path for testing. Avoid exposing the sample application to the internet.
4. Configure distinct strong EMPLOYEE_KEY and BUYER_KEY as secret-backed environment variables. Keep MODEL_MODE=offline initially. For Azure mode, use secret-backed model credentials (enterprise target: managed identity and Key Vault). Enter changed role keys manually in frontend; don't use defaults.
5. For disposable smoke tests, use a single replica and ephemeral SQLite. Requests/approvals can disappear on restart; do not store business records. Verify health, create recommendation, review logs, approve. Delete resources after practice to avoid charges.
6. Before durable use, replace SQLite with managed transactional database and migrations, use Entra ID per-user RBAC, private networking, secret management, auditable backups, least-privilege connectors, distributed traces and deployment rollback. Add a durable workflow checkpoint strategy and idempotency keys. Use separate staging and production environments.

## Security and production gates
- No actions against real systems; approval records only.
- Independent buyer identity, least privilege and per-record authorization (demo roles are not individual identities).
- Treat documents and model output as untrusted; no model-generated SQL or unrestricted tool execution.
- Inventory is read-only snapshot; approval does not reserve stock. In real workflows revalidate supplier price, inventory and policy at approval time, prevent race/double-order and use idempotent ERP calls.
- Sparse retrieval can return loosely relevant passages. Add metadata ACL filters, versioned policies, hybrid retrieval, semantic reranking, abstention thresholds and a representative labeled benchmark.
- Add load testing, timeouts and bounded retries, redacted traces, alerting, token budgets, operational runbooks, incident response, human escalation and disaster recovery. Current middleware logs status and duration but no metrics dashboard/SLO guarantee.
- Add integration tests of Azure configuration, private network, staging and actual business sign-off; mock tests alone are insufficient.

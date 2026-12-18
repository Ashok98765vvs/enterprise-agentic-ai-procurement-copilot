# Technical panel preparation

Jack described small AI pods working with finance, supply chain, HR and legal, with technical panel, director round and live coding. The following are inferred practice questions, not confirmed Halliburton interview questions.

## Demo talk track (after running and understanding the project)
"I built a personal procurement copilot to practice enterprise AI workflows. It checks inventory, compares supplier offers, retrieves procurement policy, validates cost and delivery, and requires buyer approval. I used Python, FastAPI, LangGraph and SQLite. I kept financial calculations deterministic and separated the optional model from business decisions. I tested it against synthetic scenarios and logged the approval decisions. No real orders are created."

### Questions mapped to actual code
| Question | File / concept | Short spoken answer |
|---|---|---|
| What problem did you solve? | README, data/ | I simulated a procurement request that requires checking stock, budget, suppliers and policy instead of manually comparing each source. |
| Why multiple agents? | app/graph.py | I separated responsibilities into focused nodes with explicit inputs and outputs. That makes each stage easier to test. For this demo a controlled graph is more reliable than autonomous LLM agents. |
| Why LangGraph? | builder, conditional routes | I needed a stateful workflow with branching. If stock is sufficient, the workflow finishes without calling suppliers. |
| How do tools work? | inventory_tool, supplier_tool | I defined typed LangChain tools that query SQLite with parameterized SQL. The graph invokes them directly; the model has no database or purchasing authority. |
| How does state work? | State, step | I pass structured request, inventory, offers, citations and trace between nodes. SQLite stores final requests and approvals. |
| How do you implement RAG? | app/rag.py | I convert synthetic policy sections and questions into sparse token vectors, rank them by cosine similarity, and return exact excerpts with IDs. Optional Azure mode drafts a summary. For larger documents I'd add semantic embeddings and hybrid search. |
| Why RAG instead of fine-tuning? | policies.json | I can update policies without retraining a model, and show evidence next to the response. |
| How do you prevent hallucination? | graph.validate; rag.policy_answer | I don't let the model calculate costs or authorize decisions. The output must satisfy deterministic rules and required source IDs; generated summaries are clearly unverified. |
| How do you know it is ready? | evaluation/run.py, tests/ | I test known business scenarios, retrieval hits, API errors and role permissions. Before production I'd require realistic evaluation, load tests, and stakeholder acceptance. |
| How do you handle failures? | main.create, interpret, policy | On tool failure I fail closed rather than returning a purchase recommendation. For model outages I can use structured input and extractive policy answers. I'd add bounded retry and circuit breaking for production. |
| How do you handle approval? | db.decide | A separate buyer endpoint changes pending status within a transaction, logs the reason, and blocks repeat decisions. It does not create actual orders. |
| What happens on duplicate requests? | db.save, db.decide | Repeat decisions are blocked; repeated submissions can produce multiple requests. I'd add idempotency keys and transactional reservation before integrating an ERP. |
| How do you reduce cost? | graph route, llm.py | I avoid model calls for exact calculations, branching and database lookups. I use the model only for language tasks when configured. |
| How do you secure it? | main.actor, buyer, db.get | The demo separates employee and buyer roles and uses parameterized queries. In production I'd integrate Entra ID, individual identity, least privilege and document-level ACLs. |
| How do you deploy? | Dockerfile, CI workflow | The container packages the API and frontend; CI runs tests and evaluation before building. I would deploy a versioned image to a private environment with staging and monitoring. |
| How do you use AI coding assistants? | tests/ and Git | I start with small requirements, review generated changes, run tests, and check the diff. I don't blindly trust AI-generated code. |
| Azure Foundry experience? | app/llm.py | This project includes a mock-tested Azure OpenAI v1 adapter for extraction and summarization. I haven't validated it against a live deployment unless I actually complete that step. |
| What metrics did you achieve? | evaluation/latest_offline_report.json | I can report the actual synthetic test counts and timings, not employer or production results. These are smoke checks, not a model accuracy guarantee. |

## Live coding: 45-minute practice
1. Ask clarifying questions (5 min): supported products, deadline, budget, approval, sources, constraints.
2. Build deterministic Python function to compute shortage and filter suppliers (10 min).
3. Add a FastAPI endpoint and Pydantic validation (10 min).
4. Write tests for sufficient stock, impossible budget, supplier approval and bad quantity (10 min).
5. Explain what you would add for LangGraph, retrieval, audit, security and production (10 min).

## Exercises to implement yourself
- Add a new synthetic product and supplier; update evaluation cases and verify behavior.
- Add supplier minimum order and shipping fees in integer cents. Write tests that compare landed cost.
- Add idempotency for repeated API requests, using a unique DB constraint.
- Upgrade retrieval from sparse cosine to embedding-based hybrid retrieval; compare hit@k on an expanded labeled set.
- Add transient retry/backoff to the optional model adapter; test mock 429 and timeout.
- Replace demo keys with real identity only in a private test environment.
- Learn to explain what each node accepts, emits, and why it exists.

## Suggested sprint tickets
AI-101 local setup; AI-102 DB schemas; AI-103 graph and routing; AI-104 policy retrieval; AI-105 human approval; AI-106 evaluation; AI-107 optional model draft; AI-108 container/CI; AI-109 staging deployment; AI-110 demo and design review.

## Explain limitations candidly
This is a personal portfolio, not evidence of Halliburton/Perplexity/FirstMeridian employment. The project is a production-shaped demo, not an enterprise production deployment. Do not claim autonomous LLM agents, measurable business savings, live Azure deployment or real procurement integrations from this package.

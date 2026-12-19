# MULTIAGENT backend

FastAPI service for read-only PostgreSQL and host monitoring, incident storage, five specialist agents, evidence correlation, optional Gemini report synthesis, and WebSocket events.

## Audit findings

The initial workspace contained only `Frontend/` and no Python backend, virtual environment, tests, configured PostgreSQL client/service, or backend credentials. Python 3.14 is installed on this machine (the supplied project description mentioned 3.11). This implementation is compatible with current Python 3.14 package releases. Neither platform storage nor monitored PostgreSQL is treated as connected until a real URL and live connection are supplied.

## Quick start

From the repository root in PowerShell:

```powershell
py -3.14 -m venv backend\.venv
backend\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt
Copy-Item backend\.env.example .env
# Edit .env with separate platform and read-only monitoring credentials.
backend\.venv\Scripts\python.exe -m alembic -c backend\alembic.ini upgrade head
backend\.venv\Scripts\python.exe -m uvicorn backend.main:app --reload
```

The health endpoint is `http://127.0.0.1:8000/health`; OpenAPI is at `/docs`. Without `DATABASE_URL`, health remains available while persistence endpoints return 503. Without `MONITORED_DATABASE_URL`, PostgreSQL endpoints explicitly return `status: unavailable`.

For local UI integration, start the Vite frontend on port 5173. Development API requests from loopback do not require `API_KEY`; set a key and send it as `Authorization: Bearer ...` when exposing the service beyond localhost. When configured, WebSockets accept a token in the initial authentication message after the connection is accepted (the key is not placed in the URL).

## Database separation and permissions

`DATABASE_URL` is MULTIAGENT's platform store. `MONITORED_DATABASE_URL` is the monitored source. Keep their credentials separate. The monitored role should be a dedicated login granted `CONNECT` on the target database and `pg_monitor` (or narrower equivalent statistics privileges); it must not be a superuser. No database writes or remediation SQL are issued to monitored sources.

Monitoring collects current database metadata, connection and transaction statistics, lock waits, long-running query durations, and blocking PIDs. It deliberately omits query text because statements can include sensitive literals. Missing views, extensions, access, or network connectivity produce an unavailable result instead of a fabricated metric. CPU and memory come from `psutil` host stats; PostgreSQL itself is not used to infer host resources.

## API

- `GET /health`
- `/api/v1/incidents` list/create; `GET /{id}`, `GET /{id}/details`, `PATCH /{id}`, `/investigate`, `/refresh`, `/findings`, `/report`
- `GET /api/v1/metrics`, `/agents`, `/monitoring/sources`
- `GET /api/v1/logs`, `GET /api/v1/logs/{log_id}`, `POST /api/v1/logs/analyze`, `POST /api/v1/logs/{log_id}/analyze`
- `/api/v1/database/{status,metrics,connections,queries,locks,health}` and `POST /database/investigate`
- `WS /ws/events` emits numbered monitoring, incident, agent, and report events

REST list endpoints accept `limit` and `offset` pagination. Incident status changes and investigations generate audit records. API authentication is API-key bearer auth outside local development; request rate limiting is per process and IP.

## Agents and evidence policy

The LangGraph workflow runs five specialists in parallel, builds a shared evidence pool, then runs a second cross-agent correlation phase before report synthesis. Each specialist returns validated evidence-backed findings and structured plans. If a source is missing, the specialist still reviews incident context and reports limited evidence; only an actual execution failure is marked failed. The coordinator combines agent evidence into a report with confirmed observations, hypotheses, cross-agent links, affected services, prioritized remediation, validation, rollback guidance, and remaining risks. Gemini is optional: log triage sends redacted event text, while report synthesis sends sanitized incident context and agent conclusions. Neither call sends credentials, SQL text, or raw database evidence. If Gemini is missing or returns invalid output, the evidence correlator builds a structured report from agent findings.

Recommendations are advisory. The backend does not execute destructive SQL, terminate sessions, restart services, or deploy/rollback software.

### Per-log AI triage

In **Logs**, **Get AI suggestion** returns a summary and structured troubleshooting plan for each event using the Gemini Developer API key (`GEMINI_API_KEY`). Local files, Loki, and Azure Log Analytics are normalized into the same event format. Azure uses `AZURE_LOG_ANALYTICS_WORKSPACE_ID`, `AZURE_MONITOR_TOKEN`, and a configurable Kusto query. A source is reported configured from settings only; actual availability is reported after a successful query. Before sending an event to Gemini, the backend redacts common password, token, bearer, authorization, and database-URL secrets. If the Gemini API key is unavailable or rejected, a labeled rules-based plan still provides cautious triage. Causes remain hypotheses and every change requires developer approval. **Regenerate AI suggestion** requests a fresh assessment.

### Structured incident reports

Apply Alembic head to add JSON solution-plan fields and collaborative evidence/report fields. Existing finding and report API fields remain available; new responses include shared evidence, cross-agent observations, validation steps, rollback guidance, and remaining risks. Repeated `POST /investigate` calls return the saved report; `POST /refresh` explicitly starts a new run. An active investigation is de-duplicated per incident and stale runs can be retried after 15 minutes. The AI Agents page lists only backend incidents as real investigations. Demo incidents stay labeled as sample data and are not persisted as monitored findings.

Apply all Alembic revisions with `alembic upgrade head` to create the log analysis and collaborative report schema.

## Tests

```powershell
backend\.venv\Scripts\python.exe -m pytest backend\tests -q
```

Tests use isolated local fixtures and verify source-unavailable handling. Real PostgreSQL integration and failure end-to-end tests require separately configured PostgreSQL instances and are not claimed to pass until run against those services.

## Docker

From the repository root, configure the required variables listed by `docker-compose.yml`, then run `docker compose up --build`. The compose stack includes a platform PostgreSQL service, API, Prometheus, and Loki. For production, use managed secrets, TLS, network restrictions, backups, and a dedicated least-privilege monitoring account.

## Render deployment

The repository root `render.yaml` deploys a single Docker web service containing the React build and FastAPI API, plus a managed PostgreSQL database. The frontend calls the API on the same origin. Render generates `API_KEY`; enter that value in the dashboard's **Connect API** dialog after deployment. The key is stored only in the current browser tab session and is not bundled into the frontend. Set a valid `GEMINI_API_KEY` in the Render service's environment settings; never add it to the frontend environment.

Connect this repository to Render and create a Blueprint from `render.yaml`. The included free Postgres plan is for a short demo: Render free databases expire after 30 days. Choose a paid database plan before relying on persistent incident history. The optional monitored PostgreSQL source remains unconfigured until a separate read-only connection URL is added in Render's secret settings.


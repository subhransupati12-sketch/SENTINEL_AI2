# MULTIAGENT

The React/Vite frontend lives in [`Frontend/`](Frontend/README.md). The new FastAPI, PostgreSQL, LangGraph, and Gemini backend lives in [`backend/`](backend/README.md).

The workspace initially contained the frontend only. See [`backend/PROJECT_AUDIT.md`](backend/PROJECT_AUDIT.md) for what was found, what is implemented, and which live service checks still need credentials and running infrastructure.

For a local backend setup, use the Python venv and migration instructions in `backend/README.md`. Docker Compose starts separate platform and monitored PostgreSQL databases, the API, Prometheus/node-exporter, and Loki after `.env` is configured.

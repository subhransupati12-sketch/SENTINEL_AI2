# Sentinel AI — React Log Analysis Dashboard

A frontend prototype for an Agentic AI log analysis and incident investigation project.

## Requirements
- Node.js 18 or later
- npm

## Run locally
```bash
npm install
npm run dev
```
Open the local URL printed by Vite (usually http://localhost:5173).

## Production build
```bash
npm run build
npm run preview
```

## Included features
- Overview cards and log activity chart
- Searchable log explorer and severity filters
- Incident selection, root-cause explanation and recovery recommendations
- Multi-agent workflow status
- Simulate log event button
- Demo-only incident resolution state

## Data and actions
When the backend is offline, the dashboard labels local sample data. When connected, it loads detected backend log events and persisted per-event analysis. Backend incident status changes are saved through the API; demo incident resolution stays local. Suggested changes are advisory and are never executed by the dashboard.

## Connect to the backend

The dashboard checks `GET /health`, reads PostgreSQL and infrastructure status, and listens for updates on `/ws/events`. Copy `.env.example` to `.env.local` if the backend is not at `http://localhost:8000`. For local development with backend `API_KEY` enabled, set `VITE_API_KEY` to the same local demo key; this key is included in the browser bundle, so do not use a production secret here.

In **Logs**, use **Get AI suggestion** on a detected backend log to show an incident summary, evidence, likely cause, affected services, developer instructions, validation, rollback guidance, and evidence limits. **View AI suggestion** retrieves the saved analysis; **Regenerate AI suggestion** requests a fresh one. Sample log rows cannot be submitted as live events. The **AI Agents** page displays all five specialists and their latest persisted findings. It shows real WebSocket progress through investigation, evidence sharing, correlation, and report generation. **Refresh investigation** explicitly runs the workflow again; repeated normal investigation requests return the saved result.

Start the backend using the setup steps in `../backend/README.md`, then run `npm.cmd run dev`. If the API is offline, the dashboard clearly labels itself as local sample mode.

from urllib.parse import quote

import httpx

from backend.config import get_settings

_SEVERITY = {"0": "DEBUG", "1": "INFO", "2": "WARNING", "3": "ERROR", "4": "CRITICAL"}


def collect_azure_logs(limit: int = 500) -> dict:
    """Query a configured Log Analytics workspace using a server-side bearer token."""
    settings = get_settings()
    if not settings.azure_log_analytics_workspace_id or not settings.azure_monitor_token:
        return {"status": "unavailable", "source": "azure-monitor-logs", "events": [], "reason": "Workspace ID or Azure Monitor token is not configured."}
    endpoint = f"https://api.loganalytics.azure.com/v1/workspaces/{quote(settings.azure_log_analytics_workspace_id, safe='')}/query"
    try:
        response = httpx.post(
            endpoint,
            params={"timespan": "PT15M"},
            headers={"Authorization": f"Bearer {settings.azure_monitor_token.get_secret_value()}"},
            json={"query": settings.azure_monitor_query},
            timeout=8.0,
            follow_redirects=False,
        )
        response.raise_for_status()
        tables = response.json().get("tables", [])
        events = []
        for table in tables:
            columns = [column.get("name", "") for column in table.get("columns", [])]
            for row in table.get("rows", []):
                values = dict(zip(columns, row))
                lowered = {key.lower(): value for key, value in values.items()}
                message = lowered.get("message") or lowered.get("outermessage") or lowered.get("rendereddescription")
                if message is None:
                    message = str({key: value for key, value in values.items() if key.lower() not in {"timegenerated", "timestamp"}})
                raw_level = str(lowered.get("severitylevel") or lowered.get("level") or "INFO").upper()
                events.append({
                    "source": "azure-monitor-logs",
                    "service": str(lowered.get("approlename") or lowered.get("cloudrolename") or lowered.get("service") or table.get("name") or "azure-service"),
                    "level": _SEVERITY.get(raw_level, raw_level),
                    "message": str(message),
                    "occurred_at": lowered.get("timegenerated") or lowered.get("timestamp") or lowered.get("time"),
                    "provider": "azure",
                })
                if len(events) >= min(max(limit, 1), 1000):
                    break
            if len(events) >= min(max(limit, 1), 1000):
                break
        return {"status": "available", "source": "azure-monitor-logs", "lines_scanned": len(events), "events": events}
    except Exception as exc:
        return {"status": "unavailable", "source": "azure-monitor-logs", "events": [], "reason": f"Azure Monitor query failed ({type(exc).__name__})."}

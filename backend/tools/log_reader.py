import json
import re
from datetime import datetime
from pathlib import Path
from typing import Iterator

from backend.config import get_settings
from backend.tools.azure_log_collector import collect_azure_logs
from backend.tools.log_collector import collect_loki

_LEVEL = re.compile(r"\b(CRITICAL|FATAL|ERROR|ERR|EXCEPTION|WARN(?:ING)?)\b", re.IGNORECASE)


def _entry(line: str, source: str, *, timestamp: str | None = None, service: str | None = None, level: str | None = None, provider: str | None = None, provider_event_id: str | None = None) -> dict:
    message = line.strip()
    try:
        parsed = json.loads(message)
        if isinstance(parsed, dict):
            message = str(parsed.get("message") or parsed.get("msg") or parsed.get("log") or message)
            timestamp = timestamp or parsed.get("timestamp") or parsed.get("time") or parsed.get("@timestamp")
            level = level or parsed.get("level") or parsed.get("severity")
            service = service or parsed.get("service") or parsed.get("service_name") or parsed.get("logger")
    except (json.JSONDecodeError, TypeError):
        pass
    match = _LEVEL.search(f"{level or ''} {message}")
    detected_level = str(level or (match.group(1) if match else "INFO")).upper()
    if detected_level in {"ERR", "EXCEPTION"}:
        detected_level = "ERROR"
    if detected_level == "DEFAULT":
        detected_level = "INFO"
    occurred_at = None
    if timestamp:
        try:
            occurred_at = datetime.fromisoformat(str(timestamp).replace("Z", "+00:00")).isoformat()
        except ValueError:
            occurred_at = str(timestamp)[:80]
    return {
        "source": source[:240],
        "service": str(service or Path(source).stem or "unknown")[:160],
        "level": detected_level[:24],
        "message": message[:12000],
        "occurred_at": occurred_at,
        "provider": provider,
        "provider_event_id": provider_event_id,
    }


def tail_lines(path: str | None, limit: int = 500) -> Iterator[str]:
    if not path:
        return iter(())
    log_path = Path(path).expanduser()
    if not log_path.is_file():
        return iter(())

    def read() -> Iterator[str]:
        with log_path.open("r", encoding="utf-8", errors="replace") as stream:
            yield from stream.readlines()[-max(1, min(limit, 5000)):]

    return read()


def analyze_logs(path: str | None, limit: int = 500) -> dict:
    settings = get_settings()
    collected: list[tuple[str, dict, list[dict]]] = []
    statuses: dict[str, str] = {}

    if path:
        lines = list(tail_lines(path, limit))
        statuses["local"] = "available" if lines else "unavailable"
        collected.append(("local", {"status": statuses["local"], "lines_scanned": len(lines), "reason": "Configured file has no readable recent lines."}, [_entry(line, path) for line in lines]))
    if settings.loki_url:
        data = collect_loki(settings.loki_url, settings.loki_query, limit)
        statuses["loki"] = data["status"]
        entries = [_entry(item["line"], item.get("source", "loki"), timestamp=item.get("timestamp"), service=item.get("service"), level=item.get("level"), provider="loki") for item in data.get("raw_entries", [])]
        collected.append(("loki", data, entries))
    if settings.azure_log_analytics_workspace_id or settings.azure_monitor_token:
        data = collect_azure_logs(limit=limit)
        statuses["azure"] = data["status"]
        entries = [_entry(item.get("message", ""), item.get("source", "azure-monitor-logs"), timestamp=item.get("occurred_at"), service=item.get("service"), level=item.get("level"), provider="azure", provider_event_id=item.get("provider_event_id")) for item in data.get("events", [])]
        collected.append(("azure", data, entries))

    all_entries: list[dict] = []
    scanned = 0
    for _, source_data, entries in collected:
        scanned += source_data.get("lines_scanned", len(entries))
        all_entries.extend(entries)
    unique_entries = []
    seen = set()
    for entry in all_entries:
        provider_id = entry.get("provider_event_id")
        identity = f"{entry.get('provider', '')}|{entry.get('source', '')}|{provider_id}" if provider_id else "|".join(str(entry.get(key) or "") for key in ("source", "service", "level", "occurred_at", "message"))
        if identity in seen:
            continue
        seen.add(identity)
        unique_entries.append(entry)
    errors = [entry for entry in unique_entries if entry["level"] in {"ERROR", "FATAL", "CRITICAL", "ALERT", "EMERGENCY"}]
    warnings = [entry for entry in unique_entries if entry["level"] in {"WARNING", "WARN"}]
    available_sources = [name for name, status in statuses.items() if status == "available"]
    return {
        "status": "available" if available_sources else "unavailable",
        "source": ",".join(available_sources) if available_sources else "not-configured",
        "source_statuses": statuses,
        "source_errors": {name: data.get("reason", "source unavailable") for name, data, _ in collected if data.get("status") == "unavailable"},
        "lines_scanned": scanned,
        "errors": [event["message"][:500] for event in errors[-50:]],
        "warnings": [event["message"][:500] for event in warnings[-50:]],
        "error_events": errors,
    }

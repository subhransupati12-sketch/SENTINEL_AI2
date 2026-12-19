import json
import time
from urllib.parse import urlencode
from urllib.request import urlopen


def collect_loki(url: str, query: str, limit: int = 500) -> dict:
    end = time.time_ns()
    start = end - 15 * 60 * 1_000_000_000
    params = urlencode({"query": query, "start": start, "end": end, "limit": min(max(limit, 1), 5000), "direction": "backward"})
    try:
        with urlopen(f"{url.rstrip('/')}/loki/api/v1/query_range?{params}", timeout=5) as response:
            payload = json.loads(response.read().decode("utf-8"))
        result = payload.get("data", {}).get("result", [])
        entries = [{"line": line, "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z", time.gmtime(int(stamp) / 1_000_000_000)), "source": labels.get("filename") or labels.get("job") or "loki", "service": labels.get("service") or labels.get("app") or labels.get("job"), "level": labels.get("level")} for stream in result for labels in [stream.get("stream", {})] for stamp, line in stream.get("values", [])]
        return {"status": "available", "source": "loki", "lines_scanned": len(entries), "raw_entries": entries}
    except Exception as exc:
        return {"status": "unavailable", "source": "loki", "reason": f"Loki query failed ({type(exc).__name__}).", "errors": [], "warnings": []}

import httpx


class PrometheusMonitor:
    """Read Prometheus node-exporter series; missing series remain explicitly unavailable."""
    def __init__(self, base_url: str):
        self.base_url = base_url.rstrip("/")

    def query(self, promql: str) -> float | None:
        response = httpx.get(f"{self.base_url}/api/v1/query", params={"query": promql}, timeout=5.0)
        response.raise_for_status()
        payload = response.json()
        if payload.get("status") != "success" or not payload.get("data", {}).get("result"):
            return None
        return float(payload["data"]["result"][0]["value"][1])

    def collect(self) -> dict:
        try:
            cpu = self.query('100 * (1 - avg(rate(node_cpu_seconds_total{mode="idle"}[5m])))')
            memory = self.query("100 * (1 - node_memory_MemAvailable_bytes / node_memory_MemTotal_bytes)")
            disk = self.query('100 * (1 - min(node_filesystem_avail_bytes{fstype!="tmpfs",mountpoint="/"} / node_filesystem_size_bytes{fstype!="tmpfs",mountpoint="/"}))')
            available = {"cpu_pct": cpu, "memory_pct": memory, "disk_pct": disk}
            return {"status": "available" if any(v is not None for v in available.values()) else "unavailable", "source": "prometheus:node-exporter", **available, "unavailable_metrics": [k for k, v in available.items() if v is None]}
        except Exception as exc:
            return {"status": "unavailable", "source": "prometheus", "reason": f"Prometheus query failed ({type(exc).__name__})."}

from datetime import datetime, timezone

try:
    import psutil
except ImportError:  # pragma: no cover - optional in restricted environments
    psutil = None


def collect_host_metrics() -> dict:
    if psutil is None:
        return {"status": "unavailable", "source": "host", "reason": "Install psutil to collect host metrics."}
    disk = psutil.disk_usage("/")
    net = psutil.net_io_counters()
    return {
        "status": "available", "source": "host:psutil", "collected_at": datetime.now(timezone.utc).isoformat(),
        "cpu_pct": psutil.cpu_percent(interval=0.1), "memory_pct": psutil.virtual_memory().percent,
        "disk_pct": disk.percent, "network_bytes_sent": net.bytes_sent, "network_bytes_received": net.bytes_recv,
    }

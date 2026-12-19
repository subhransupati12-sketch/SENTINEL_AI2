from backend.agents.base import BaseAgent
from backend.config import get_settings
from backend.tools.metrics_collector import collect_host_metrics
from backend.tools.prometheus_monitor import PrometheusMonitor


class InfrastructureAgent(BaseAgent):
    name = "infrastructure-agent"

    def investigate(self, incident_id: str, context: dict) -> dict:
        prometheus = get_settings().prometheus_url
        metrics = PrometheusMonitor(prometheus).collect() if prometheus else collect_host_metrics()
        if metrics["status"] != "available":
            context_text = " ".join(str(context.get(key) or "") for key in ("title", "summary", "source")).lower()
            signals = [term for term in ("cpu", "memory", "disk", "host", "resource", "oom", "latency") if term in context_text]
            statement = "Incident context mentions infrastructure signals: " + ", ".join(signals) + "; no host/Prometheus metrics were available to confirm resource pressure." if signals else "No infrastructure-specific signal was present in incident context, and host/Prometheus metrics were unavailable."
            return self.result(incident_id, execution_status="partial", data_source="incident-context;host-metrics-unavailable", findings=[statement], evidence=[{"source_status": "unavailable", "reason": "No host or Prometheus metrics were collected; resource values are not inferred."}], confidence=0.2 if signals else 0.1, recommendations=["Check host metric collection and compare CPU, memory, disk, and restart trends with the incident timestamp."])
        high = [key for key in ("cpu_pct", "memory_pct", "disk_pct") if metrics.get(key) is not None and metrics[key] >= 90]
        missing = [key for key in ("cpu_pct", "memory_pct", "disk_pct") if metrics.get(key) is None]
        findings = [f"Host resource(s) above 90%: {', '.join(high)}."] if high else ([f"No high-water breach detected in collected metrics; unavailable metric(s): {', '.join(missing)}."] if missing else ["Host CPU, memory, and disk are below the 90% high-water mark."])
        plans = []
        windows = __import__("platform").system() == "Windows"
        resource_plans = {
            "cpu_pct": {
                "problem": "Host CPU utilization exceeded the 90% high-water mark.",
                "root": "A CPU-heavy workload or concurrency increase may be saturating available cores.",
                "steps": ["Compare CPU utilization with request volume and deployment activity at the same time.", "Identify the top CPU-consuming processes or containers.", "Profile the affected service before reducing concurrency or changing capacity.", "Load-test any code or scaling change before production rollout."],
                "command": "Get-Process | Sort-Object CPU -Descending | Select-Object -First 10 ProcessName,CPU" if windows else "ps -eo pid,comm,%cpu --sort=-%cpu | head",
                "expected": "CPU returns below the high-water mark while request latency and error rate improve.",
                "verify": ["Compare CPU and request latency over the same observation window.", "Confirm queue depth and error rate do not increase after the change."],
            },
            "memory_pct": {
                "problem": "Host memory utilization exceeded the 90% high-water mark.",
                "root": "A memory-heavy workload, cache growth, or process leak may be reducing available memory.",
                "steps": ["Review per-process working set and memory trend, not a single sample alone.", "Check for restart or out-of-memory events near the incident time.", "Profile allocations and cache limits in the affected process.", "Tune cache or capacity only after validating memory headroom under expected load."],
                "command": "Get-Process | Sort-Object WorkingSet64 -Descending | Select-Object -First 10 ProcessName,WorkingSet64" if windows else "ps -eo pid,comm,rss,%mem --sort=-rss | head",
                "expected": "Available memory stabilizes and memory pressure or out-of-memory events stop increasing.",
                "verify": ["Track memory and restart/OOM events across a representative workload.", "Confirm latency and garbage-collection metrics do not regress."],
            },
            "disk_pct": {
                "problem": "Host disk utilization exceeded the 90% high-water mark.",
                "root": "Logs, temporary files, artifacts, or application data may be consuming available storage.",
                "steps": ["Identify the volume and largest directories using approved read-only tooling.", "Check log rotation, retention, and temporary-file cleanup policies.", "Archive or remove only files covered by an approved retention policy.", "Add capacity if projected usage still exceeds safe headroom."],
                "command": "Get-Volume | Select-Object DriveLetter,Size,SizeRemaining" if windows else "df -h",
                "expected": "The affected volume has adequate free space and write failures stop.",
                "verify": ["Monitor free-space trend and application write errors.", "Confirm log retention continues to meet policy after cleanup."],
            },
        }
        for metric_name in high:
            descriptor = resource_plans[metric_name]
            evidence = f"{metric_name} measured {metrics[metric_name]}%, above the configured 90% high-water mark."
            plans.append(self.plan(problem=descriptor["problem"], evidence=[evidence], affected_component=metrics.get("source", "host"), severity="HIGH", impact="Resource pressure can increase request latency and trigger application failures; affected services require correlation.", possible_root_cause=descriptor["root"], recommended_solution="Use the measured resource and workload trend to make a targeted optimization or capacity change.", implementation_steps=descriptor["steps"], commands=[descriptor["command"]], expected_result=descriptor["expected"], verification_steps=descriptor["verify"], confidence=0.8 if not missing else 0.62, risk="Capacity changes and cleanup can affect other workloads or retained data; review impact and obtain approval."))
        recommendations = [plan["recommended_solution"] for plan in plans]
        return self.result(incident_id, execution_status="partial" if missing else "completed", data_source=metrics["source"], severity="HIGH" if high else "LOW", confidence=0.8 if high and not missing else 0.45 if not high else 0.62, findings=findings, evidence=[{"type": "host_metrics", "metrics": metrics}], possible_root_causes=[resource_plans[name]["root"] for name in high], recommendations=recommendations, solution_plans=plans)

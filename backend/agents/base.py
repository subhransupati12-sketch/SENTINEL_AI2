from datetime import datetime, timezone

from backend.schemas.common import Finding, TroubleshootingPlan


_TOPICS = {
    "database": ("database", "postgres", "sql", "query", "connection pool", "connection", "deadlock", "lock wait", "transaction"),
    "infrastructure": ("cpu", "memory", "disk", "host", "resource", "oom", "out of memory"),
    "deployment": ("deploy", "deployment", "release", "version", "rollout", "rollback"),
    "dependency": ("dependency", "upstream", "health check", "health endpoint", "timeout", "connection refused", "unavailable"),
    "application": ("exception", "traceback", "error", "failed", "failure", "latency", "request"),
}


class BaseAgent:
    name = "base-agent"

    def result(self, incident_id: str, **values) -> dict:
        return Finding(agent_name=self.name, incident_id=incident_id, timestamp=datetime.now(timezone.utc), **values).model_dump(mode="json")

    def plan(self, **values) -> dict:
        return TroubleshootingPlan(**values).model_dump(mode="json")

    def collaborate(self, finding: dict, peer_findings: list[dict]) -> dict:
        """Attach only peer evidence with a concrete shared signal."""
        own_text = " ".join(str(value) for value in finding.get("findings", []))
        own_text += " " + " ".join(str(value) for value in finding.get("possible_root_causes", []))
        own_text += " " + " ".join(str(value) for value in finding.get("recommendations", []))
        own_text = own_text.lower()
        own_topics = {topic for topic, terms in _TOPICS.items() if any(term in own_text for term in terms)}
        shared, observations = [], []
        for peer in peer_findings:
            if peer.get("agent_name") == finding.get("agent_name"):
                continue
            peer_text = " ".join(str(value) for value in peer.get("findings", []))
            peer_text += " " + " ".join(str(value) for value in peer.get("possible_root_causes", []))
            peer_text = peer_text.lower()
            peer_topics = {topic for topic, terms in _TOPICS.items() if any(term in peer_text for term in terms)}
            common_topics = sorted(own_topics & peer_topics)
            if not common_topics or not peer.get("findings"):
                continue
            peer_evidence = peer.get("evidence", [])
            shared.append({"agent_name": peer["agent_name"], "topics": common_topics, "findings": peer.get("findings", [])[:6], "evidence": peer_evidence[:6]})
            observations.append(
                f"{peer['agent_name']} reported {', '.join(common_topics)}-related evidence that overlaps this agent's observations; this is a correlation lead, not proof of causation."
            )
        finding["shared_evidence"] = shared
        finding["cross_agent_observations"] = observations
        finding["collaboration_status"] = "shared" if shared else "reviewed_no_overlap"
        return finding

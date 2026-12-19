import asyncio
import inspect
import operator
from typing import Annotated, TypedDict

from langgraph.graph import END, START, StateGraph

from backend.agents.database_agent import DatabaseAgent
from backend.agents.dependency_agent import DependencyAgent
from backend.agents.deployment_agent import DeploymentAgent
from backend.agents.infrastructure_agent import InfrastructureAgent
from backend.agents.log_analysis_agent import LogAnalysisAgent
from backend.orchestrator.coordinator import generate_report
from backend.services.realtime import event_hub


class InvestigationState(TypedDict, total=False):
    incident: dict
    findings: Annotated[list[dict], operator.add]
    shared_evidence: list[dict]
    collaborated_findings: Annotated[list[dict], operator.add]
    report: dict


AGENTS = [LogAnalysisAgent(), DatabaseAgent(), InfrastructureAgent(), DeploymentAgent(), DependencyAgent()]


def build_workflow():
    graph = StateGraph(InvestigationState)

    for agent in AGENTS:
        async def run(state: InvestigationState, current=agent):
            incident = state["incident"]
            await event_hub.publish("agent.progress", {"incident_id": incident["id"], "agent_name": current.name, "stage": "investigating"})
            await event_hub.publish("agent.started", {"incident_id": incident["id"], "agent_name": current.name})
            try:
                if inspect.iscoroutinefunction(current.investigate):
                    finding = await current.investigate(incident["id"], incident)
                else:
                    finding = await asyncio.to_thread(current.investigate, incident["id"], incident)
                finding["collaboration_status"] = "investigating"
            except Exception as exc:
                finding = current.result(
                    incident["id"], execution_status="failed", data_source="agent",
                    findings=[f"Agent execution failed ({type(exc).__name__})."],
                    recommendations=["Check backend service logs and retry after correcting the execution error."],
                    collaboration_status="investigating",
                )
            await event_hub.publish("agent.finding", {
                "incident_id": incident["id"], "agent_name": current.name,
                "execution_status": finding["execution_status"], "severity": finding["severity"],
            })
            return {"findings": [finding]}

        graph.add_node(agent.name, run)
        graph.add_edge(START, agent.name)

    async def share_evidence(state: InvestigationState):
        findings = state.get("findings", [])
        pool = [{
            "agent_name": item["agent_name"],
            "execution_status": item["execution_status"],
            "findings": item.get("findings", []),
            "evidence": item.get("evidence", []),
            "possible_root_causes": item.get("possible_root_causes", []),
            "affected_components": [plan.get("affected_component") for plan in item.get("solution_plans", []) if plan.get("affected_component")],
            "confidence": item.get("confidence", 0),
        } for item in findings]
        incident_id = state["incident"]["id"]
        await event_hub.publish("investigation.stage", {"incident_id": incident_id, "stage": "sharing_evidence", "agent_count": len(findings), "evidence_items": sum(len(item["evidence"]) for item in findings)})
        return {"shared_evidence": pool}

    graph.add_node("share_evidence", share_evidence)
    graph.add_edge([agent.name for agent in AGENTS], "share_evidence")

    for agent in AGENTS:
        async def review(state: InvestigationState, current=agent):
            incident_id = state["incident"]["id"]
            await event_hub.publish("agent.progress", {"incident_id": incident_id, "agent_name": current.name, "stage": "sharing_evidence"})
            await event_hub.publish("agent.progress", {"incident_id": incident_id, "agent_name": current.name, "stage": "correlating"})
            own = next((item for item in state.get("findings", []) if item["agent_name"] == current.name), None)
            if own is None:
                own = current.result(incident_id, execution_status="failed", data_source="agent", findings=["The first investigation phase returned no finding for this agent."], recommendations=["Retry the investigation after reviewing backend errors."])
            peers = [item for item in state.get("findings", []) if item["agent_name"] != current.name]
            enriched = current.collaborate(dict(own), peers)
            await event_hub.publish("agent.progress", {"incident_id": incident_id, "agent_name": current.name, "stage": "completed", "execution_status": enriched["execution_status"], "collaboration_status": enriched["collaboration_status"]})
            return {"collaborated_findings": [enriched]}

        node_name = f"collaborate_{agent.name}"
        graph.add_node(node_name, review)
        graph.add_edge("share_evidence", node_name)

    async def aggregate(state: InvestigationState):
        findings = state.get("collaborated_findings", [])
        incident = state.get("incident", {})
        await event_hub.publish("investigation.stage", {"incident_id": incident.get("id"), "stage": "reporting"})
        return {"report": await generate_report(findings, incident)}

    graph.add_node("aggregate", aggregate)
    graph.add_edge([f"collaborate_{agent.name}" for agent in AGENTS], "aggregate")
    graph.add_edge("aggregate", END)
    return graph.compile()


workflow = build_workflow()


async def investigate(incident: dict) -> dict:
    result = await workflow.ainvoke({"incident": incident, "findings": [], "collaborated_findings": []})
    return {"findings": result["collaborated_findings"], "shared_evidence": result.get("shared_evidence", []), "report": result["report"]}

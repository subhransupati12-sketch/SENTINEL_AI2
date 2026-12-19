import React, { useEffect, useMemo, useState } from "react";
import {
  Activity, AlertTriangle, ArrowUpRight, Bot, Check,
  CheckCircle2, ChevronRight, Clock3, FileText, Filter, LayoutDashboard,
  ListFilter, Menu, RefreshCw, Search, Server, Shield, ShieldCheck, Sparkles,
  Terminal, Workflow, X
} from "lucide-react";
import {
  Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip,
  XAxis, YAxis
} from "recharts";

const initialLogs = [
  { id:"LOG-9821", time:"13:52:08", source:"auth-service", level:"CRITICAL", message:"Multiple failed login attempts detected", host:"server-01", ip:"185.22.14.9", isSample:true },
  { id:"LOG-9820", time:"13:51:42", source:"payment-api", level:"HIGH", message:"Unusual API request rate detected", host:"server-03", ip:"10.0.2.15", isSample:true },
  { id:"LOG-9819", time:"13:50:19", source:"database", level:"MEDIUM", message:"Database connection latency increased", host:"db-primary", ip:"10.0.0.8", isSample:true },
  { id:"LOG-9818", time:"13:49:55", source:"firewall", level:"CRITICAL", message:"Suspicious outbound network traffic", host:"gateway-01", ip:"91.204.18.2", isSample:true },
  { id:"LOG-9817", time:"13:48:31", source:"user-service", level:"LOW", message:"User session successfully created", host:"server-02", ip:"10.0.1.22", isSample:true },
  { id:"LOG-9816", time:"13:46:10", source:"auth-service", level:"HIGH", message:"Unusual access from unknown IP address", host:"server-01", ip:"103.88.21.4", isSample:true },
  { id:"LOG-9815", time:"13:44:02", source:"storage-api", level:"MEDIUM", message:"Storage response time above baseline", host:"storage-01", ip:"10.0.4.5", isSample:true },
];

const incidents = [
  { id:"INC-2048", title:"Brute-force login attempt", level:"CRITICAL", host:"server-01", status:"Demo sample", isSample:true, cause:"Repeated authentication failures from an unusual source IP suggest a possible credential attack. Correlate authentication logs with firewall events before confirming.", recommendation:"Review the source IP, apply a temporary block if confirmed malicious, enforce rate limiting, and reset affected credentials. Require analyst approval before making changes." },
  { id:"INC-2047", title:"Abnormal API traffic", level:"HIGH", host:"server-03", status:"Demo sample", isSample:true, cause:"A sudden increase in API requests compared with the normal baseline may indicate automated abuse or a misconfigured client.", recommendation:"Inspect request paths and client identity, apply API rate limits, and check upstream service health." },
  { id:"INC-2046", title:"Database latency spike", level:"MEDIUM", host:"db-primary", status:"Demo sample", isSample:true, cause:"Increased query latency and connection load may be related to slow queries or resource contention.", recommendation:"Inspect slow-query logs, connection pool usage, and database CPU/memory metrics." },
];

const chartData = [
  { time:"08:00", logs:1200, alerts:22 }, { time:"09:00", logs:1800, alerts:35 },
  { time:"10:00", logs:1450, alerts:18 }, { time:"11:00", logs:2400, alerts:54 },
  { time:"12:00", logs:2100, alerts:39 }, { time:"13:00", logs:2800, alerts:72 },
  { time:"14:00", logs:3200, alerts:88 },
];

const agents = [
  { key:"log-analysis-agent", name:"Log Analysis Agent", detail:"Assesses individual error entries and proposes log-specific diagnostics and actions." },
  { key:"database-investigation-agent", name:"Database Investigation Agent", detail:"Checks configured database metrics and recommends evidence-based checks." },
  { key:"infrastructure-agent", name:"Infrastructure Agent", detail:"Reviews host or Prometheus metrics for resource pressure." },
  { key:"deployment-agent", name:"Deployment Agent", detail:"Correlates configured release events with incident timing." },
  { key:"dependency-agent", name:"Dependency Agent", detail:"Checks configured service health targets for failing dependencies." },
];

function apiBaseUrl() {
  return import.meta.env.VITE_API_BASE_URL || (import.meta.env.DEV ? "http://localhost:8000" : window.location.origin);
}

function apiKey() {
  try {
    return sessionStorage.getItem("sentinel-api-key") || import.meta.env.VITE_API_KEY || "";
  } catch {
    return import.meta.env.VITE_API_KEY || "";
  }
}

function Badge({ level, children }) {
  const value = level || children;
  const cls = String(value).toLowerCase().replaceAll(" ", "-");
  return <span className={`badge ${cls}`}>{children || value}</span>;
}

function StatCard({ title, value, note, icon: Icon, tone }) {
  return <article className="stat-card">
    <div className="stat-top"><span>{title}</span><span className={`stat-icon ${tone}`}><Icon size={18}/></span></div>
    <div className="stat-value">{value}</div><div className="stat-note">{note}</div>
  </article>;
}

function AgentPlanDetails({ agent, finding, incident, loading }) {
  if (loading) return <div className="panel agent-report-detail"><div className="empty-state">Loading saved findings for this incident…</div></div>;
  if (!finding) return <div className="panel agent-report-detail"><div className="agent-report-heading"><div><div className="eyebrow">AGENT INVESTIGATION</div><h2>{agent.name}</h2><p>{incident?.id} · {incident?.title}</p></div><Badge level="info">WAITING</Badge></div><div className="empty-state">Select a backend incident and run the investigation to see this agent’s evidence-based report.</div></div>;
  const plans = finding.solution_plans || [];
  return <div className="panel agent-report-detail"><div className="agent-report-heading"><div><div className="eyebrow">AGENT INVESTIGATION</div><h2>{agent.name}</h2><p>{incident?.id} · {incident?.title}</p></div><Badge level={finding.execution_status === "completed" ? "success" : finding.execution_status === "partial" ? "warning" : "info"}>{finding.execution_status}</Badge></div>
    <div className="agent-report-meta"><span><b>Source</b>{finding.data_source || "unknown"}</span><span><b>Severity</b><Badge level={finding.severity}>{finding.severity}</Badge></span><span><b>Problems detected</b>{plans.length}</span><span><b>Investigation time</b>{finding.timestamp ? new Date(finding.timestamp).toLocaleString() : "Not recorded"}</span></div>
    {!!finding.findings?.length && <section className="agent-report-section"><h3>Problems and observations</h3><ul>{finding.findings.map((item,index)=><li key={index}>{item}</li>)}</ul></section>}
    {!!finding.evidence?.length && <section className="agent-report-section"><h3>Evidence collected</h3>{finding.evidence.map((item,index)=><pre className="agent-evidence" key={index}>{JSON.stringify(item,null,2)}</pre>)}</section>}
    {!!finding.cross_agent_observations?.length && <section className="agent-report-section"><h3>Cross-agent observations</h3><ul>{finding.cross_agent_observations.map((item,index)=><li key={index}>{item}</li>)}</ul></section>}
    {!!finding.shared_evidence?.length && <section className="agent-report-section"><h3>Shared evidence</h3>{finding.shared_evidence.map((item,index)=><article className="agent-shared-evidence" key={`${item.agent_name}-${index}`}><b>{item.agent_name}</b><small>Shared signals: {item.topics?.join(", ")}</small><ul>{item.findings?.map((value,valueIndex)=><li key={valueIndex}>{value}</li>)}</ul></article>)}</section>}
    {plans.length ? plans.map((plan,index)=><article className="agent-troubleshooting-plan" key={index}>
      <div className="agent-plan-title"><h3>{plan.problem}</h3><Badge level={plan.severity}>{plan.severity}</Badge></div>
      <div className="agent-plan-grid">
        <PlanSection title="Evidence" values={plan.evidence}/><PlanSection title="Affected service or component" text={plan.affected_component}/>
        <PlanSection title="Impact" text={plan.impact}/><PlanSection title="Possible root cause" text={plan.possible_root_cause} note={plan.root_cause_is_hypothesis ? "Hypothesis · verify against the evidence" : "Supported by collected evidence"}/>
        <PlanSection title="Technical explanation" text={plan.technical_explanation}/><PlanSection title="Files or configuration to inspect" values={plan.files_to_inspect}/>
        <PlanSection title="Recommended solution" text={plan.recommended_solution}/><PlanSection title="Implementation steps" values={plan.implementation_steps}/>
        <PlanSection title="Prevention" values={plan.prevention_recommendations}/><PlanSection title="Expected result" text={plan.expected_result}/><PlanSection title="Testing and validation" values={plan.verification_steps}/><PlanSection title="Rollback guidance" values={plan.rollback_guidance}/><PlanSection title="Evidence limitations" values={plan.evidence_limitations}/>
      </div>
      {!!plan.code_examples?.length && <section className="agent-report-section"><h4>Code examples</h4>{plan.code_examples.map((example,exampleIndex)=><pre className="agent-command" key={exampleIndex}>{example}</pre>)}</section>}
      {!!plan.commands?.length && <section className="agent-report-section"><h4>Commands or code</h4>{plan.commands.map((command,commandIndex)=><pre className="agent-command" key={commandIndex}>{command}</pre>)}</section>}
      <div className="agent-plan-footer"><span><b>Confidence</b> {Math.round((plan.confidence || 0)*100)}%</span><span><b>Risk</b> {plan.risk}</span><span className="approval-chip">{plan.requires_approval ? "Developer approval required" : "Diagnostic only"}</span></div>
    </article>) : <div className="agent-no-plan"><b>No supported solution plan from this agent.</b><p>{finding.execution_status === "unavailable" ? "This source is not configured or reachable. Review the source status and retry after it is available." : "The collected evidence did not show a problem for this agent, or did not support a specific remediation."}</p>{!!finding.recommendations?.length && <ul>{finding.recommendations.map((item,index)=><li key={index}>{item}</li>)}</ul>}</div>}
  </div>;
}

function PlanSection({ title, text, values, note }) {
  if (!text && !values?.length) return null;
  return <section className="agent-plan-section"><h4>{title}</h4>{text && <p>{text}</p>}{values?.length>0 && <ol>{values.map((item,index)=><li key={index}>{item}</li>)}</ol>}{note && <small>{note}</small>}</section>;
}

export default function App() {
  const [page, setPage] = useState("Overview");
  const [logs, setLogs] = useState(initialLogs);
  const [backendLogs, setBackendLogs] = useState([]);
  const [selectedLog, setSelectedLog] = useState(null);
  const [logAnalysisLoading, setLogAnalysisLoading] = useState(false);
  const [search, setSearch] = useState("");
  const [severity, setSeverity] = useState("All");
  const [selectedIncident, setSelectedIncident] = useState(incidents[0]);
  const [resolved, setResolved] = useState({});
  const [mobileNav, setMobileNav] = useState(false);
  const [apiKeyDialogOpen, setApiKeyDialogOpen] = useState(false);
  const [apiKeyInput, setApiKeyInput] = useState("");
  const [notice, setNotice] = useState("");
  const [backendStatus, setBackendStatus] = useState("checking");
  const [liveMetrics, setLiveMetrics] = useState(null);
  const [backendIncidents, setBackendIncidents] = useState([]);
  const [incidentDetailsLoading, setIncidentDetailsLoading] = useState(false);
  const [investigationRunning, setInvestigationRunning] = useState(false);
  const [agentRunStates, setAgentRunStates] = useState({});
  const [investigationStages, setInvestigationStages] = useState({});
  const [agentMetadata, setAgentMetadata] = useState([]);
  const [selectedAgentName, setSelectedAgentName] = useState(agents[0].key);

  useEffect(() => {
    const apiBase = apiBaseUrl();
    const token = apiKey();
    const headers = token ? { Authorization: `Bearer ${token}` } : {};
    let socket;
    let active = true;
    fetch(`${apiBase}/health`).then(response => response.ok ? response.json() : Promise.reject()).then(async health => {
      if (!active) return;
      setBackendStatus("connected");
      const [database, metrics, logRows, agentRows] = await Promise.all([
        fetch(`${apiBase}/api/v1/database/status`, { headers }).then(response => response.ok ? response.json() : null).catch(() => null),
        fetch(`${apiBase}/api/v1/metrics`, { headers }).then(response => response.ok ? response.json() : null).catch(() => null),
        fetch(`${apiBase}/api/v1/logs?limit=100`, { headers }).then(response => response.ok ? response.json() : []).catch(() => []),
        fetch(`${apiBase}/api/v1/agents`, { headers }).then(response => response.ok ? response.json() : []).catch(() => []),
      ]);
      if (!active) return;
      setLiveMetrics({ health, database, metrics });
      setAgentMetadata(agentRows);
      setBackendLogs(logRows.map(row => ({ id: row.id, time: new Date(row.occurred_at).toLocaleTimeString("en-GB"), occurredAt: row.occurred_at, source: row.source, level: row.level, message: row.message, host: row.service, analysis: row.analysis, analysis_status: row.analysis_status, persisted: true })));
      fetch(`${apiBase}/api/v1/incidents?limit=20`, { headers }).then(response => response.ok ? response.json() : []).then(rows => {
        if (!active) return;
        const items = rows.map(row => ({ ...row, isBackend: true, host: row.source, level: row.severity, cause: row.summary || "Investigation has not run yet.", recommendation: "Run the investigation and review agent evidence before taking action." }));
        setBackendIncidents(items);
        if (items.length) selectIncident(items[0]);
      }).catch(() => {});
      const wsBase = apiBase.replace(/^http/, "ws");
      socket = new WebSocket(`${wsBase}/ws/events`);
      socket.onopen = () => {
        if (token) socket.send(JSON.stringify({ token }));
        if (active) setBackendStatus("connected");
      };
      socket.onmessage = event => {
        const message = JSON.parse(event.data);
        if (message.type === "monitoring.snapshot") setLiveMetrics(current => ({ ...current, snapshot: message.data }));
        if (message.type === "incident.created") {
          const item = { ...message.data, isBackend: true, host: message.data.source, level: message.data.severity, cause: message.data.summary, recommendation: "Review the source evidence and agent findings before taking action." };
          setBackendIncidents(current => [item, ...current.filter(old => old.id !== item.id)]);
          setNotice(`Backend detected ${item.title}.`);
        }
        if (message.type === "agent.started") {
          setAgentRunStates(current => ({ ...current, [message.data.incident_id]: { ...current[message.data.incident_id], [message.data.agent_name]: "investigating" } }));
          setNotice(`${message.data.agent_name} is investigating ${message.data.incident_id}.`);
        }
        if (message.type === "agent.progress") {
          const visibleState = message.data.execution_status === "failed" ? "failed" : message.data.execution_status === "partial" ? "partial" : message.data.stage;
          setAgentRunStates(current => ({ ...current, [message.data.incident_id]: { ...current[message.data.incident_id], [message.data.agent_name]: visibleState } }));
          setInvestigationStages(current => ({ ...current, [message.data.incident_id]: message.data.stage }));
        }
        if (message.type === "investigation.stage") {
          setInvestigationStages(current => ({ ...current, [message.data.incident_id]: message.data.stage }));
        }
        if (message.type === "agent.finding") {
          setAgentRunStates(current => ({ ...current, [message.data.incident_id]: { ...current[message.data.incident_id], [message.data.agent_name]: message.data.execution_status || "completed" } }));
        }
        if (message.type === "agent.findings") {
          setBackendIncidents(current => current.map(incident => incident.id === message.data.incident_id ? { ...incident, agentFindings: message.data.findings || [] } : incident));
          setSelectedIncident(current => current.id === message.data.incident_id ? { ...current, agentFindings: message.data.findings || [] } : current);
        }
        if (message.type === "investigation.completed") {
          const { incident_id: incidentId, report } = message.data;
          setInvestigationStages(current => ({ ...current, [incidentId]: "completed" }));
          setBackendIncidents(current => current.map(incident => incident.id === incidentId ? { ...incident, report, severity: report?.severity || incident.severity, level: report?.severity || incident.level, cause: report?.probable_root_cause || incident.cause, recommendations: report?.recommendations || incident.recommendations || [], recommendation: (report?.recommendations || []).join(" ") } : incident));
          setSelectedIncident(current => current.id === incidentId ? { ...current, report, severity: report?.severity || current.severity, level: report?.severity || current.level, cause: report?.probable_root_cause || current.cause, recommendations: report?.recommendations || current.recommendations || [], recommendation: (report?.recommendations || []).join(" ") } : current);
          setNotice(`Investigation completed for ${incidentId}.`);
        }
        if (message.type === "investigation.failed") {
          setInvestigationStages(current => ({ ...current, [message.data.incident_id]: "failed" }));
          setNotice(`Investigation failed for ${message.data.incident_id}. Check the source and backend execution details before retrying.`);
        }
        if (message.type === "log.analysis.completed") {
          const row = { id: message.data.id, time: message.data.occurred_at ? new Date(message.data.occurred_at).toLocaleTimeString("en-GB") : new Date().toLocaleTimeString("en-GB"), occurredAt: message.data.occurred_at, source: message.data.source, level: message.data.level, message: message.data.message, host: message.data.service, analysis: message.data.analysis, analysis_status: message.data.analysis_status, persisted: message.data.persisted };
          setBackendLogs(current => [row, ...current.filter(log => log.id !== row.id)].slice(0, 200));
          setSelectedLog(current => current?.id === row.id ? row : current);
          setNotice(`AI triage ready for ${row.id}: suspected causes, affected services, and suggested changes are available.`);
        }
      };
      socket.onclose = () => active && setBackendStatus("offline");
      socket.onerror = () => socket.close();
    }).catch(() => active && setBackendStatus("offline"));
    return () => { active = false; socket?.close(); };
  }, []);

  const allLogs = useMemo(() => [...backendLogs, ...logs], [backendLogs, logs]);
  const filteredLogs = useMemo(() => allLogs.filter(log => {
    const normalizedLevel = ["ERROR", "ERR", "HIGH"].includes(log.level) ? "HIGH" : ["FATAL", "CRITICAL"].includes(log.level) ? "CRITICAL" : ["WARN", "WARNING", "MEDIUM"].includes(log.level) ? "MEDIUM" : "LOW";
    const matchesSeverity = severity === "All" || log.level === severity || normalizedLevel === severity;
    const haystack = `${log.id} ${log.message} ${log.source} ${log.host} ${log.ip}`.toLowerCase();
    return matchesSeverity && haystack.includes(search.toLowerCase());
  }), [allLogs, search, severity]);

  const severityCounts = useMemo(() => allLogs.reduce((counts, log) => {
    const level = ["FATAL", "CRITICAL"].includes(log.level) ? "CRITICAL" : ["ERROR", "HIGH"].includes(log.level) ? "HIGH" : ["WARNING", "WARN", "MEDIUM"].includes(log.level) ? "MEDIUM" : "LOW";
    counts[level] = (counts[level] || 0) + 1;
    return counts;
  }, {}), [allLogs]);
  const anomalies = (severityCounts.CRITICAL || 0) + (severityCounts.HIGH || 0);
  const allIncidents = backendStatus === "offline" ? incidents : backendIncidents;
  const openIncidents = backendIncidents.filter(incident => !resolved[incident.id] && incident.status !== "RESOLVED").length;
  const activeAgent = agents.find(agent => agent.key === selectedAgentName) || agents[0];
  const activeAgentFinding = selectedIncident.agentFindings?.find(finding => finding.agent_name === activeAgent.key);

  const addDemoLog = () => {
    const id = `LOG-${9822 + logs.length - initialLogs.length}`;
    const newLog = { id, time:new Date().toLocaleTimeString("en-GB"), source:"demo-service", level:"HIGH", message:"Demo event: unusual request pattern detected", host:"demo-server", ip:"10.0.9.9", isSample:true };
    setLogs(prev => [newLog, ...prev]);
    setNotice("A sample event was added to the log stream.");
    setPage("Logs");
  };

  const saveApiKey = () => {
    const value = apiKeyInput.trim();
    if (!value) return;
    try { sessionStorage.setItem("sentinel-api-key", value); } catch { setNotice("This browser session cannot store the API key."); return; }
    setApiKeyDialogOpen(false);
    window.location.reload();
  };

  const clearApiKey = () => {
    try { sessionStorage.removeItem("sentinel-api-key"); } catch { /* storage may be disabled */ }
    setApiKeyInput("");
    setApiKeyDialogOpen(false);
    window.location.reload();
  };

  const markResolved = async () => {
    const isBackendIncident = backendIncidents.some(incident => incident.id === selectedIncident.id);
    if (isBackendIncident) {
      const apiBase = apiBaseUrl();
      const token = apiKey();
      try {
        const response = await fetch(`${apiBase}/api/v1/incidents/${selectedIncident.id}`, { method: "PATCH", headers: { "Content-Type": "application/json", ...(token ? { Authorization: `Bearer ${token}` } : {}) }, body: JSON.stringify({ status: "RESOLVED" }) });
        if (!response.ok) throw new Error("The backend could not update this incident.");
        setBackendIncidents(current => current.map(incident => incident.id === selectedIncident.id ? { ...incident, status: "RESOLVED" } : incident));
        setResolved(prev => ({ ...prev, [selectedIncident.id]: true }));
        setNotice(`${selectedIncident.id} marked resolved.`);
      } catch {
        setNotice("Could not update the backend incident. Check the API connection and permissions.");
      }
      return;
    }
    setResolved(prev => ({ ...prev, [selectedIncident.id]:true }));
    setNotice(`${selectedIncident.id} marked resolved in this demo.`);
  };

  const selectIncident = async incident => {
    setSelectedIncident(incident);
    if (!incident.isBackend) return;
    setIncidentDetailsLoading(true);
    const apiBase = apiBaseUrl();
    const token = apiKey();
    const headers = token ? { Authorization: `Bearer ${token}` } : {};
    try {
      const detailsResponse = await fetch(`${apiBase}/api/v1/incidents/${encodeURIComponent(incident.id)}/details`, { headers });
      if (!detailsResponse.ok) throw new Error("Incident details could not be retrieved.");
      const details = await detailsResponse.json();
      const updates = { agentFindings: details.findings || [], report: details.report, timeline: details.timeline || [], executions: details.executions || [] };
      if (details.incident) Object.assign(updates, details.incident);
      if (details.executions?.length) {
        setAgentRunStates(current => ({ ...current, [incident.id]: Object.fromEntries(details.executions.map(item => [item.agent_name, item.status])) }));
        const active = details.executions.some(item => item.status === "running" || item.status === "waiting");
        setInvestigationStages(current => ({ ...current, [incident.id]: active ? "investigating" : details.report ? "completed" : "waiting" }));
      }
      if (details.report) {
        updates.cause = details.report.probable_root_cause;
        updates.recommendations = details.report.recommendations || [];
        updates.recommendation = updates.recommendations.join(" ");
      }
      setBackendIncidents(current => current.map(item => item.id === incident.id ? { ...item, ...updates } : item));
      setSelectedIncident(current => current.id === incident.id ? { ...current, ...updates } : current);
    } catch {
      setNotice("Could not load agent findings. Check the backend connection and API permissions.");
    } finally {
      setIncidentDetailsLoading(false);
    }
  };

  const runIncidentInvestigation = async (incidentToRun = selectedIncident, refresh = false) => {
    const apiBase = apiBaseUrl();
    const token = apiKey();
    if (!backendIncidents.some(item => item.id === incidentToRun.id)) {
      setNotice("Sample incidents are demo data. Select an incident detected or saved by the backend to run real agents.");
      return;
    }
    setInvestigationRunning(true);
    try {
      const incident = incidentToRun;
      setInvestigationStages(current => ({ ...current, [incident.id]: "starting" }));
      const endpoint = refresh ? "refresh" : "investigate";
      const response = await fetch(`${apiBase}/api/v1/incidents/${encodeURIComponent(incident.id)}/${endpoint}`, { method: "POST", headers: token ? { Authorization: `Bearer ${token}` } : {} });
      if (!response.ok) throw new Error("Investigation request failed.");
      const result = await response.json();
      if (result.status === "running") {
        setNotice(`Investigation for ${incident.id} is already running.`);
        return;
      }
      const updates = { severity: result.report.severity || incident.severity, level: result.report.severity || incident.level, cause: result.report.probable_root_cause, recommendation: result.report.recommendations.join(" "), recommendations: result.report.recommendations, report: result.report, agentFindings: result.findings || [] };
      setBackendIncidents(current => current.map(item => item.id === incident.id ? { ...item, ...updates } : item));
      setSelectedIncident(current => current.id === incident.id ? { ...current, ...updates } : current);
      setAgentRunStates(current => ({ ...current, [incident.id]: Object.fromEntries((result.findings || []).map(finding => [finding.agent_name, finding.execution_status])) }));
      setInvestigationStages(current => ({ ...current, [incident.id]: "completed" }));
      setNotice(`${refresh ? "Investigation refreshed" : "Investigation completed"} for ${incident.id}. Agent solutions are ready.`);
    } catch (error) {
      setNotice(error.message || "Could not run the backend investigation. Check the API connection and permissions.");
    } finally {
      setInvestigationRunning(false);
    }
  };

  const inspectLog = async (log, force = false) => {
    setSelectedLog(log);
    if (log.isSample) {
      setNotice("This row is labeled sample data; connect a real log source and select a backend event for an incident assessment.");
      return;
    }
    const apiBase = apiBaseUrl();
    const token = apiKey();
    const headers = token ? { Authorization: `Bearer ${token}` } : {};
    const isPersisted = log.persisted && log.id?.startsWith("LOG-");
    if (log.analysis && !force && !isPersisted) return;
    setLogAnalysisLoading(true);
    try {
      let response;
      if (isPersisted && !force) {
        response = await fetch(`${apiBase}/api/v1/logs/${encodeURIComponent(log.id)}`, { headers });
        if (!response.ok) throw new Error("Stored log analysis could not be retrieved.");
        const existing = await response.json();
        if (existing.analysis) {
          const updated = { ...log, ...existing, host: existing.service, time: existing.occurred_at ? new Date(existing.occurred_at).toLocaleTimeString("en-GB") : log.time };
          setSelectedLog(updated);
          setBackendLogs(current => [updated, ...current.filter(item => item.id !== updated.id)].slice(0, 200));
          return;
        }
      }
      const endpoint = isPersisted ? `/api/v1/logs/${encodeURIComponent(log.id)}/analyze` : "/api/v1/logs/analyze";
      response = await fetch(`${apiBase}${endpoint}`, { method: "POST", headers: { "Content-Type": "application/json", ...headers }, ...(isPersisted ? {} : { body: JSON.stringify({ source: log.source, service: log.host || log.source, level: log.level, message: log.message, occurred_at: log.occurredAt || undefined }) }) });
      if (!response.ok) throw new Error("Log analysis request failed.");
      const result = await response.json();
      const updated = { ...log, ...result, host: result.service, time: result.occurred_at ? new Date(result.occurred_at).toLocaleTimeString("en-GB") : log.time };
      setSelectedLog(updated);
      if (updated.persisted) setBackendLogs(current => [updated, ...current.filter(item => item.id !== updated.id)].slice(0, 200));
    } catch {
      setNotice("Could not generate this AI suggestion. Check the backend and Gemini API key.");
    } finally {
      setLogAnalysisLoading(false);
    }
  };

  const navItems = [
    { name:"Overview", icon:LayoutDashboard },
    { name:"Logs", icon:Terminal },
    { name:"Incidents", icon:AlertTriangle },
    { name:"AI Agents", icon:Workflow },
  ];

  return <div className="app-shell">
    <aside className={`sidebar ${mobileNav ? "open" : ""}`}>
      <div className="brand"><div className="brand-mark"><ShieldCheck size={23}/></div><div><strong>SENTINEL AI</strong><small>LOG INTELLIGENCE</small></div><button className="mobile-close" onClick={()=>setMobileNav(false)}><X size={18}/></button></div>
      <div className="workspace-label">WORKSPACE</div>
      <nav>{navItems.map(item => <button key={item.name} className={`nav-item ${page===item.name?"active":""}`} onClick={()=>{setPage(item.name);setMobileNav(false)}}><item.icon size={18}/>{item.name}{page===item.name && <ChevronRight size={15} className="nav-arrow"/>}</button>)}</nav>
      <div className="sidebar-bottom">
        <div className={`system-card ${backendStatus}`}><span className="pulse-dot"/><div><b>{backendStatus === "connected" ? "Backend reachable" : backendStatus === "checking" ? "Connecting to backend" : "Sample mode"}</b><small>{liveMetrics?.database?.status === "available" ? "PostgreSQL source connected" : backendStatus === "connected" ? "PostgreSQL source unavailable" : "Connect an API to load live data"}</small></div></div>
        <div className="user-row"><div className="avatar">SA</div><div><b>Security Analyst</b><small>Demo workspace</small></div></div>
      </div>
    </aside>

    <main className="main-area">
      <header className="topbar">
        <button className="menu-button" onClick={()=>setMobileNav(true)}><Menu size={20}/></button>
        <div className="breadcrumbs">Workspace <span>/</span> <b>{page}</b></div>
        <div className="top-actions"><button className="button secondary api-connect-button" onClick={()=>{setApiKeyInput("");setApiKeyDialogOpen(true)}}>{apiKey() ? "API key settings" : "Connect API"}</button><span className={`live-indicator ${backendStatus}`}><i/> {backendStatus === "connected" ? "API REACHABLE" : backendStatus === "checking" ? "CONNECTING" : "SAMPLE MODE"}</span><span className="top-date"><Clock3 size={14}/> {new Date().toLocaleDateString(undefined,{weekday:"short",month:"short",day:"numeric"})}</span><div className="avatar small-avatar">SA</div></div>
      </header>

      {apiKeyDialogOpen && <div className="api-key-backdrop" onMouseDown={event=>{if(event.target===event.currentTarget)setApiKeyDialogOpen(false)}}><section className="panel api-key-dialog" role="dialog" aria-modal="true" aria-labelledby="api-key-title"><div className="panel-heading"><div><div className="eyebrow">PRIVATE SESSION</div><h2 id="api-key-title">Connect to the Sentinel API</h2></div><button className="text-button" aria-label="Close" onClick={()=>setApiKeyDialogOpen(false)}><X size={16}/></button></div><p>Paste the API key from your hosting dashboard. It stays in this browser tab and is never included in the published frontend.</p><label htmlFor="sentinel-api-key">Backend API key</label><input id="sentinel-api-key" type="password" autoComplete="off" value={apiKeyInput} onChange={event=>setApiKeyInput(event.target.value)} onKeyDown={event=>event.key==="Enter"&&saveApiKey()} placeholder="Paste API key"/><div className="api-key-actions"><button className="button secondary" onClick={()=>setApiKeyDialogOpen(false)}>Cancel</button>{apiKey()&&<button className="button secondary" onClick={clearApiKey}>Disconnect</button>}<button className="button primary" onClick={saveApiKey} disabled={!apiKeyInput.trim()}>Connect</button></div></section></div>}

      <div className="content">
        <div className="page-heading">
          <div><div className="eyebrow">SECURITY OPERATIONS CENTER</div><h1>{page === "Overview" ? "Command center" : page}</h1><p>{page === "Overview" ? "Monitor system activity, detect threats and investigate incidents." : page === "Logs" ? "Search, filter and inspect incoming system events." : page === "Incidents" ? "Investigate alerts, understand root causes and review recovery actions." : "Monitor the multi-agent investigation workflow."}</p></div>
          <button className="button primary" onClick={addDemoLog}><Activity size={16}/> Simulate log event</button>
        </div>

        {notice && <div className="notice"><CheckCircle2 size={16}/>{notice}<button onClick={()=>setNotice("")}><X size={15}/></button></div>}
        <div className={`source-status ${backendStatus}`}><span><i className="pulse-dot"/>{backendStatus === "connected" ? "Backend API connected" : backendStatus === "checking" ? "Checking backend connection…" : "Backend unavailable · showing sample data"}</span><span>{liveMetrics?.database?.status === "available" ? `PostgreSQL · ${liveMetrics.database.database_name}` : "PostgreSQL source unavailable"}</span><span>{liveMetrics?.metrics?.infrastructure?.status === "available" ? `Infrastructure · ${liveMetrics.metrics.infrastructure.source}` : "Infrastructure sample or unavailable"}</span></div>

        {page === "Overview" && <>
          <section className="stats-grid">
            <StatCard title="Log events loaded" value={allLogs.length.toLocaleString()} note="Backend events and local sample logs" icon={FileText} tone="blue"/>
            <StatCard title="Anomalies detected" value={anomalies} note={backendStatus === "connected" ? "High and critical · backend + sample" : "High and critical sample events"} icon={Activity} tone="amber"/>
            <StatCard title="Critical alerts" value={severityCounts.CRITICAL || 0} note={backendStatus === "connected" ? "Includes labeled demo rows" : "Demo data · not live alerts"} icon={AlertTriangle} tone="red"/>
            <StatCard title="Resolved incidents" value={Object.values(resolved).filter(Boolean).length} note="Resolved in this session" icon={CheckCircle2} tone="green"/>
          </section>

          <section className="dashboard-grid">
            <article className="panel chart-panel">
              <div className="panel-heading"><div><h2>Log activity</h2><p>Volume and alert trends · Last 7 hours</p></div><Badge level="info">SAMPLE DATA</Badge></div>
              <div className="chart-wrap"><ResponsiveContainer width="100%" height="100%"><AreaChart data={chartData} margin={{top:10,right:8,left:-18,bottom:0}}><defs><linearGradient id="logFill" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stopColor="#38bdf8" stopOpacity={0.25}/><stop offset="100%" stopColor="#38bdf8" stopOpacity={0}/></linearGradient></defs><CartesianGrid stroke="#243247" strokeDasharray="3 3" vertical={false}/><XAxis dataKey="time" stroke="#71839a" tickLine={false} axisLine={false}/><YAxis stroke="#71839a" tickLine={false} axisLine={false}/><Tooltip contentStyle={{background:"#111d2d",border:"1px solid #2a3b52",borderRadius:10,color:"#e8f1fb"}}/><Area type="monotone" dataKey="logs" stroke="#38bdf8" strokeWidth={2.5} fill="url(#logFill)"/><Area type="monotone" dataKey="alerts" stroke="#f59e0b" strokeWidth={2} fill="transparent"/></AreaChart></ResponsiveContainer></div>
              <div className="chart-legend"><span><i className="legend-blue"/> Log volume</span><span><i className="legend-amber"/> Alerts</span></div>
            </article>
            <article className="panel severity-panel">
              <div className="panel-heading"><div><h2>Severity distribution</h2><p>Current sample alert breakdown</p></div><Shield size={17}/></div>
              {[['Critical','red'],['High','amber'],['Medium','blue'],['Low','green']].map(([label,color])=>{const value=severityCounts[label.toUpperCase()] || 0; return <div className="severity-row" key={label}><div><span>{label}</span><b>{value}</b></div><div className="progress-track"><i className={color} style={{width:`${value/Math.max(allLogs.length,1)*100}%`}}/></div></div>;})}
              <div className="severity-foot">{allLogs.length} events loaded</div>
            </article>
          </section>

          <section className="dashboard-grid lower-grid">
            <article className="panel">
              <div className="panel-heading"><div><h2>Recent security events</h2><p>Latest activity from monitored services</p></div><button className="text-button" onClick={()=>setPage("Logs")}>View all <ArrowUpRight size={14}/></button></div>
              <LogTable logs={allLogs.slice(0,5)} compact/>
            </article>
            <article className="panel">
              <div className="panel-heading"><div><h2>AI agent status</h2><p>Investigation pipeline health</p></div><Bot size={18}/></div>
              <div className="agent-mini-list">{agents.map(a=>{const state=agentRunStates[selectedIncident.id]?.[a.key] || selectedIncident.agentFindings?.find(finding=>finding.agent_name===a.key)?.execution_status || "ready"; return <div className="agent-mini" key={a.key}><span className={`agent-dot ${state==="running"?"standby-dot":state==="completed"?"active-dot":"standby-dot"}`}/><span>{a.name}</span><Badge level={state==="completed"?"success":state==="running"?"warning":"info"}>{state}</Badge></div>;})}</div>
              <button className="button secondary full-button" onClick={()=>setPage("AI Agents")}>Open agent workflow <ChevronRight size={15}/></button>
            </article>
          </section>
        </>}

        {page === "Logs" && <section className="panel">
          <div className="panel-heading"><div><h2>Log explorer</h2><p>Inspect normalized events from connected sources</p></div><Badge level="info">{filteredLogs.length} RESULTS</Badge></div>
          <div className="filter-bar"><div className="search-box"><Search size={16}/><input value={search} onChange={e=>setSearch(e.target.value)} placeholder="Search message, service, host, IP or ID..."/>{search && <button onClick={()=>setSearch("")}><X size={14}/></button>}</div><div className="select-wrap"><Filter size={15}/><select value={severity} onChange={e=>setSeverity(e.target.value)}><option>All</option><option>CRITICAL</option><option>FATAL</option><option>HIGH</option><option>ERROR</option><option>MEDIUM</option><option>WARNING</option><option>LOW</option></select></div></div>
          <LogTable logs={filteredLogs} onInspect={inspectLog}/>
          {filteredLogs.length===0 && <div className="empty-state">No logs match your search. Try a different keyword or severity.</div>}
          {selectedLog && <section className="panel log-analysis-panel">
            <div className="panel-heading"><div><div className="eyebrow">AI SUGGESTION · {selectedLog.id}</div><h2>{selectedLog.source} · {selectedLog.level}</h2><p>{selectedLog.message}</p></div><div className="log-analysis-actions"><button className="button secondary" onClick={()=>inspectLog(selectedLog,true)} disabled={logAnalysisLoading}><Sparkles size={15}/> Regenerate AI suggestion</button><button className="text-button" onClick={()=>setSelectedLog(null)}><X size={15}/> Close</button></div></div>
            {logAnalysisLoading && <p className="log-analysis-loading"><i className="pulse-dot"/> Requesting Gemini API analysis…</p>}
            {!selectedLog.analysis && !logAnalysisLoading && <div className="empty-state">No analysis is available for this event yet.</div>}
            {selectedLog.analysis && <>
              <div className="analysis-block"><div className="analysis-title"><Sparkles size={16}/> Incident summary <span className="demo-tag">{selectedLog.analysis.provider === "gemini-api" ? "GEMINI API" : "RULE FALLBACK"}</span></div><p>{selectedLog.analysis.summary}</p></div>
              <div className="analysis-block recovery-block"><div className="analysis-title"><ShieldCheck size={16}/> Suggested solution</div><p>{selectedLog.analysis.solution || selectedLog.analysis.suggested_changes?.[0]?.change || "Review the suggested changes below."}</p><small className="report-confidence">Causes are hypotheses; verify the supporting evidence before taking action.</small></div>
              {selectedLog.analysis.solution_plan && <section className="agent-troubleshooting-plan"><div className="agent-plan-title"><h3>Developer troubleshooting plan</h3><Badge level={selectedLog.analysis.solution_plan.severity}>{selectedLog.analysis.solution_plan.severity}</Badge></div><div className="agent-plan-grid"><PlanSection title="Problem" text={selectedLog.analysis.solution_plan.problem}/><PlanSection title="Affected service or component" text={selectedLog.analysis.solution_plan.affected_component}/><PlanSection title="Evidence" values={selectedLog.analysis.solution_plan.evidence}/><PlanSection title="Impact" text={selectedLog.analysis.solution_plan.impact}/><PlanSection title="Possible root cause" text={selectedLog.analysis.solution_plan.possible_root_cause} note="Hypothesis · verify against evidence"/><PlanSection title="Technical explanation" text={selectedLog.analysis.solution_plan.technical_explanation}/><PlanSection title="Recommended solution" text={selectedLog.analysis.solution_plan.recommended_solution}/><PlanSection title="Implementation steps" values={selectedLog.analysis.solution_plan.implementation_steps}/><PlanSection title="Files or configuration to inspect" values={selectedLog.analysis.solution_plan.files_to_inspect}/><PlanSection title="Prevention" values={selectedLog.analysis.solution_plan.prevention_recommendations}/><PlanSection title="Expected result" text={selectedLog.analysis.solution_plan.expected_result}/><PlanSection title="Testing and validation" values={selectedLog.analysis.solution_plan.verification_steps}/><PlanSection title="Rollback guidance" values={selectedLog.analysis.solution_plan.rollback_guidance}/><PlanSection title="Evidence limitations" values={selectedLog.analysis.solution_plan.evidence_limitations}/></div>{selectedLog.analysis.solution_plan.code_examples?.map((example,index)=><pre className="agent-command" key={`example-${index}`}>{example}</pre>)}{selectedLog.analysis.solution_plan.commands?.map((command,index)=><pre className="agent-command" key={index}>{command}</pre>)}<div className="agent-plan-footer"><span><b>Confidence</b> {Math.round((selectedLog.analysis.solution_plan.confidence||0)*100)}%</span><span><b>Risk</b> {selectedLog.analysis.solution_plan.risk}</span><span className="approval-chip">Approval required</span></div></section>}
              <div className="log-analysis-grid">
                <article><h3>Suspected causes</h3><p className="analysis-hint">Hypotheses based on this log; verify with corroborating evidence.</p>{(selectedLog.analysis.suspected_causes || []).map((cause,index)=><div className="log-insight" key={index}><b>{cause.cause}</b><p>{cause.evidence_basis}</p><small>Confidence {Math.round(cause.confidence*100)}%</small></div>)}</article>
                <article><h3>Affected services</h3><p className="analysis-hint">Directly named or inferred services; downstream impact is not assumed.</p>{(selectedLog.analysis.affected_services || []).map((service,index)=><div className="log-insight" key={index}><b>{service.service}</b><p>{service.impact}</p><small>Confidence {Math.round(service.confidence*100)}%</small></div>)}</article>
              </div>
              <article className="log-changes"><h3>Suggested changes</h3>{(selectedLog.analysis.suggested_changes || []).map((change,index)=><div className="log-insight change-insight" key={index}><b>{change.change}</b><p>{change.rationale}</p><small>Risk: {change.risk}</small><span className="approval-chip">Analyst approval required</span></div>)}</article>
            </>}
          </section>}
          <div className="table-foot">Showing {filteredLogs.length} events · Select Inspect to review or generate per-log findings. Causes remain hypotheses; proposed changes require approval.</div>
        </section>}

        {page === "Incidents" && <div className="incident-layout">
          <section className="panel incident-list"><div className="panel-heading"><div><h2>Detected incidents</h2><p>Select an incident to investigate</p></div><Badge level={openIncidents ? "warning" : "success"}>{openIncidents} OPEN</Badge></div>
            {allIncidents.map(inc=><button key={inc.id} className={`incident-item ${selectedIncident.id===inc.id?"selected":""}`} onClick={()=>selectIncident(inc)}><div className="incident-item-top"><b>{inc.id}</b><div className="incident-badges">{inc.isSample&&<span className="sample-source-tag">SAMPLE</span>}<Badge level={inc.level || inc.severity}>{inc.level || inc.severity}</Badge></div></div><strong>{inc.title}</strong><small><Server size={12}/> {inc.host} <span>·</span> {resolved[inc.id] ? "Resolved in demo" : inc.status}</small></button>)}
          </section>
          <section className="panel incident-detail"><div className="panel-heading"><div><div className="eyebrow">INCIDENT INVESTIGATION</div><h2>{selectedIncident.title}</h2><p>{selectedIncident.id} · {selectedIncident.host}</p></div><Badge level={resolved[selectedIncident.id] ? "success" : selectedIncident.level || selectedIncident.severity}>{resolved[selectedIncident.id] ? "RESOLVED" : selectedIncident.level || selectedIncident.severity}</Badge></div>
            {backendIncidents.some(incident => incident.id === selectedIncident.id) && <div className="incident-actions"><button className="button secondary" onClick={()=>runIncidentInvestigation(selectedIncident,false)} disabled={investigationRunning}><Sparkles size={15}/>{investigationRunning?"Investigating…":"Investigate incident"}</button><button className="button secondary" onClick={()=>runIncidentInvestigation(selectedIncident,true)} disabled={investigationRunning}><RefreshCw size={15}/>Refresh investigation</button><button className="text-button" onClick={()=>setPage("AI Agents")}><Bot size={15}/>Open AI Agents</button></div>}
            {backendIncidents.some(incident => incident.id === selectedIncident.id) && <div className="investigation-progress"><div className="progress-title"><b>Live investigation stages</b><span>{String(investigationStages[selectedIncident.id] || selectedIncident.status || "waiting").replaceAll("_"," ")}</span></div><div className="investigation-stage-list">{[["waiting","Waiting"],["investigating","Investigating"],["sharing_evidence","Sharing evidence"],["correlating","Correlating"],["reporting","Building report"],["completed","Completed"]].map(([key,label])=><span className={investigationStages[selectedIncident.id]===key?"active":""} key={key}>{label}</span>)}</div></div>}
            <div className="analysis-block"><div className="analysis-title"><Sparkles size={16}/> Probable cause <span className="demo-tag">{selectedIncident.report?.generated_by || (selectedIncident.cause ? "DEMO" : "PENDING")}</span></div><p>{selectedIncident.cause || "Run an investigation to collect agent evidence and identify likely causes."}</p>{selectedIncident.report?.confidence != null && <small className="report-confidence">Overall confidence {Math.round(selectedIncident.report.confidence * 100)}% · verify hypotheses against the evidence below.</small>}</div>
            {!!selectedIncident.report?.cross_agent_observations?.length && <section className="agent-report-section"><h3>Cross-agent correlations</h3><ul>{selectedIncident.report.cross_agent_observations.map((item,index)=><li key={index}>{item}</li>)}</ul></section>}
            {!!selectedIncident.report?.affected_services?.length && <section className="agent-report-section"><h3>Affected services or components</h3><ul>{selectedIncident.report.affected_services.map((item,index)=><li key={index}>{item}</li>)}</ul></section>}
            {!!selectedIncident.report?.supporting_evidence?.length && <section className="agent-report-section"><h3>Supporting evidence</h3><ul>{selectedIncident.report.supporting_evidence.map((item,index)=><li key={index}>{item}</li>)}</ul></section>}
            {!!selectedIncident.report?.contributing_factors?.length && <section className="agent-report-section"><h3>Contributing factors to verify</h3><ul>{selectedIncident.report.contributing_factors.map((item,index)=><li key={index}>{item}</li>)}</ul></section>}
            {!!selectedIncident.report?.validation_steps?.length && <section className="agent-report-section"><h3>Validation</h3><ul>{selectedIncident.report.validation_steps.map((item,index)=><li key={index}>{item}</li>)}</ul></section>}
            {!!selectedIncident.report?.rollback_guidance?.length && <section className="agent-report-section"><h3>Rollback guidance</h3><ul>{selectedIncident.report.rollback_guidance.map((item,index)=><li key={index}>{item}</li>)}</ul></section>}
            {!!selectedIncident.report?.remaining_risks?.length && <section className="agent-report-section"><h3>Remaining risks and evidence limits</h3><ul>{selectedIncident.report.remaining_risks.map((item,index)=><li key={index}>{item}</li>)}</ul></section>}
            {!!selectedIncident.timeline?.length && <section className="incident-timeline"><h3>Incident timeline</h3>{selectedIncident.timeline.slice(-8).reverse().map((item,index)=><div className="incident-timeline-item" key={`${item.event_type}-${index}`}><i/><span><b>{item.event_type.replaceAll("."," ")}</b><small>{new Date(item.created_at).toLocaleString()}</small></span></div>)}</section>}
            {incidentDetailsLoading && <div className="agent-findings-loading">Loading saved agent findings…</div>}
            {!!selectedIncident.agentFindings?.length && <section className="agent-findings"><div className="agent-findings-heading"><div><h3>Agent suggestions for the problem solver</h3><p>Review each specialist’s evidence and proposed next steps.</p></div><Badge level="info">{selectedIncident.agentFindings.length} AGENTS</Badge></div>
              {selectedIncident.agentFindings.map((finding,index)=><article className="agent-finding-card" key={`${finding.agent_name}-${index}`}><div className="agent-finding-top"><div><b>{finding.agent_name}</b><span>{finding.data_source || "source not specified"}</span></div><div className="agent-finding-meta"><Badge level={finding.execution_status === "completed" ? "success" : "warning"}>{finding.execution_status}</Badge><small>{Math.round((finding.confidence || 0) * 100)}% confidence</small></div></div>
                {!!finding.findings?.length && <div className="agent-finding-section"><strong>Evidence and observations</strong><ul>{finding.findings.map((fact,factIndex)=><li key={factIndex}>{fact}</li>)}</ul></div>}
                {!!finding.possible_root_causes?.length && <div className="agent-finding-section"><strong>Suspected causes</strong><ul>{finding.possible_root_causes.map((cause,causeIndex)=><li key={causeIndex}>{cause}</li>)}</ul></div>}
                {!!finding.recommendations?.length && <div className="agent-finding-section agent-recommendations"><strong>Suggested actions</strong><ul>{finding.recommendations.map((suggestion,suggestionIndex)=><li key={suggestionIndex}>{suggestion}</li>)}</ul></div>}
              </article>)}
            </section>}
            <div className="analysis-block recovery-block"><div className="analysis-title"><ShieldCheck size={16}/> Recommended recovery</div>{selectedIncident.recommendations?.length ? <ul className="recovery-list">{selectedIncident.recommendations.map((recommendation,index)=><li key={index}>{recommendation}</li>)}</ul> : <p>{selectedIncident.recommendation || "Agent recommendations will appear here after investigation."}</p>}</div>
            <div className="approval-note"><AlertTriangle size={16}/><span><b>Human approval required.</b> Recommendations are advisory. No production system changes are executed by this demo.</span></div>
            <button className="button success" onClick={markResolved} disabled={resolved[selectedIncident.id] || selectedIncident.status === "RESOLVED"}><Check size={16}/>{resolved[selectedIncident.id] || selectedIncident.status === "RESOLVED" ? "Marked resolved" : "Mark as resolved"}</button>
          </section>
        </div>}

        {page === "AI Agents" && <section className="panel workflow-panel">
          <div className="panel-heading"><div><h2>AI investigation workspace</h2><p>Inspect evidence-backed troubleshooting reports from the five specialist agents.</p></div><Badge level={investigationRunning?"warning":"success"}>{investigationRunning?"INVESTIGATING":"READY"}</Badge></div>
          <div className="agent-run-toolbar"><label htmlFor="agent-incident-select">Backend incident</label><select id="agent-incident-select" value={selectedIncident.isBackend ? selectedIncident.id : ""} onChange={event=>{const incident=backendIncidents.find(item=>item.id===event.target.value); if(incident) selectIncident(incident);}}><option value="">Select a detected incident…</option>{backendIncidents.map(incident=><option key={incident.id} value={incident.id}>{incident.id} · {incident.title}</option>)}</select><button className="button primary" onClick={()=>runIncidentInvestigation(selectedIncident,false)} disabled={investigationRunning || !selectedIncident.isBackend}><Sparkles size={16}/>{investigationRunning?"Agents working…":"View / run investigation"}</button><button className="button secondary" onClick={()=>runIncidentInvestigation(selectedIncident,true)} disabled={investigationRunning || !selectedIncident.isBackend}><RefreshCw size={15}/>Refresh</button></div>
          {selectedIncident.isBackend && <div className="investigation-progress"><div className="progress-title"><b>Live investigation stages</b><span>{String(investigationStages[selectedIncident.id] || selectedIncident.status || "waiting").replaceAll("_"," ")}</span></div><div className="investigation-stage-list">{[["waiting","Waiting"],["investigating","Investigating"],["sharing_evidence","Sharing evidence"],["correlating","Correlating"],["reporting","Building report"],["completed","Completed"]].map(([key,label])=><span className={investigationStages[selectedIncident.id]===key?"active":""} key={key}>{label}</span>)}</div></div>}
          {!backendIncidents.length && <div className="empty-state">No backend incidents are available. Start monitoring or select a detected incident; sample demo incidents are not treated as real agent findings.</div>}
          <div className="agent-dashboard-grid">{agents.map(agent=>{const finding=selectedIncident.agentFindings?.find(item=>item.agent_name===agent.key); const metadata=agentMetadata.find(item=>item.name===agent.key); const state=agentRunStates[selectedIncident.id]?.[agent.key] || finding?.execution_status || "waiting"; const planCount=finding?.solution_plans?.length || 0; const summary=finding?.solution_plans?.[0]?.problem || finding?.findings?.[0] || agent.detail; const displayState=String(state).replaceAll("_"," "); return <article className={`agent-profile-card ${selectedAgentName===agent.key?"selected":""}`} key={agent.key} onClick={()=>setSelectedAgentName(agent.key)}><div className="agent-profile-top"><div className="step-icon"><Bot size={18}/></div><Badge level={state==="completed"?"success":state==="partial"||state==="sharing_evidence"||state==="correlating"?"warning":state==="failed"?"critical":"info"}>{displayState}</Badge></div><h3>{agent.name}</h3><div className="agent-profile-stats"><span><b>{planCount}</b> problems</span><span><b>{finding?.severity || "—"}</b> severity</span></div><p>{metadata?.responsibility || agent.detail}</p><small>Source mode: {metadata?.source_status || "checking"} · {finding?.timestamp ? `Last run ${new Date(finding.timestamp).toLocaleString()}` : "No run yet"}</small><button className="text-button" onClick={event=>{event.stopPropagation();setSelectedAgentName(agent.key);}}>{planCount ? "View Details" : "View findings"}<ChevronRight size={14}/></button></article>;})}</div>
          <AgentPlanDetails agent={activeAgent} finding={activeAgentFinding} incident={selectedIncident} loading={incidentDetailsLoading}/>
          {selectedIncident.report?.solution_plan && <section className="workflow-note agent-solver-summary"><Sparkles size={16}/><span><b>Combined problem solver report ({selectedIncident.report.generated_by}):</b> {selectedIncident.report.solution_plan.recommended_solution} Review the complete incident plan under Incidents. Confidence {Math.round((selectedIncident.report.solution_plan.confidence||0)*100)}%.</span></section>}
        </section>}
        <footer className="footer"><span>© 2026 Sentinel AI · Incident investigation platform</span><span><i className="pulse-dot"/> {backendStatus === "connected" ? "Connected sources · recommendations require approval" : "Demo environment · sample data"}</span></footer>
      </div>
    </main>
  </div>;
}

function LogTable({ logs, compact=false, onInspect }) {
  return <div className="table-scroll"><table><thead><tr><th>EVENT ID</th><th>TIME</th><th>SOURCE / MESSAGE</th><th>HOST</th><th>SEVERITY</th>{!compact && <th>AI SUGGESTION</th>}</tr></thead><tbody>{logs.map(log=><tr key={log.id}><td className="mono">{log.id}</td><td className="time-cell">{log.time}</td><td><div className="log-message"><b>{log.source}{log.isSample&&<small className="sample-source-tag">SAMPLE</small>}</b><span>{log.message}</span></div></td><td className="host-cell">{log.host}</td><td><Badge level={log.level}>{log.level}</Badge></td>{!compact && <td><button className="text-button inspect-button" onClick={()=>onInspect?.(log)}>{log.analysis ? "View AI suggestion" : "Get AI suggestion"}<ChevronRight size={14}/></button></td>}</tr>)}</tbody></table></div>;
}



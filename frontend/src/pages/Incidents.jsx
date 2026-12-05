import { useCallback, useEffect, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Clock,
  Cpu,
  Crosshair,
  Database,
  ExternalLink,
  FileSearch,
  GitBranch,
  KeyRound,
  Mail,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldBan,
  ShieldCheck,
  UserCheck,
  X,
} from "lucide-react";
import MetricCard from "../components/MetricCard";
import StatusBadge from "../components/StatusBadge";
import {
  fetchIncidentAttackChain,
  fetchIncidentDetail,
  fetchIncidentTimeline,
  fetchIncidents,
  fetchIncidentsOverview,
  rebuildAttackChainIncidents,
  updateIncidentStatus,
} from "../services/incidentService";

const PAGE_SIZE = 15;

const SEVERITY_OPTIONS = [
  { value: "ALL", label: "All Severities" },
  { value: "CRITICAL", label: "Critical" },
  { value: "HIGH", label: "High" },
  { value: "MEDIUM", label: "Medium" },
  { value: "LOW", label: "Low" },
];

const STATUS_OPTIONS = [
  { value: "ALL", label: "All Statuses" },
  { value: "OPEN", label: "Open" },
  { value: "INVESTIGATING", label: "Investigating" },
  { value: "CONTAINED", label: "Contained" },
  { value: "RESOLVED", label: "Resolved" },
  { value: "FALSE_POSITIVE", label: "False Positive" },
];

const SOURCE_OPTIONS = [
  { value: "ALL", label: "All Sources" },
  { value: "DOCUMENT_UPLOAD", label: "Document Upload" },
  { value: "AI_ASSISTANT", label: "AI Assistant" },
  { value: "HONEYTRAP", label: "Honeytrap" },
  { value: "BASE64_PAYLOAD", label: "Base64 Payload" },
  { value: "EMAIL_ACTION", label: "Email Action" },
  { value: "SIMULATOR", label: "Attack Simulator" },
  { value: "SECURITY_PIPELINE", label: "Security Pipeline" },
];

const DATE_OPTIONS = [
  { value: "all", label: "All Time" },
  { value: "today", label: "Today" },
  { value: "24h", label: "Last 24 Hours" },
  { value: "7d", label: "Last 7 Days" },
  { value: "30d", label: "Last 30 Days" },
];

const WORKFLOW_STATUSES = [
  { value: "OPEN", label: "Open" },
  { value: "INVESTIGATING", label: "Investigating" },
  { value: "CONTAINED", label: "Contained" },
  { value: "RESOLVED", label: "Resolved" },
  { value: "FALSE_POSITIVE", label: "False Positive" },
];

function formatLocalTimestamp(iso) {
  if (!iso) return "-";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso);
  return d.toLocaleString();
}

function nodeIcon(nodeType) {
  switch (nodeType) {
    case "SOURCE":
      return FileSearch;
    case "DETECTION":
      return ShieldAlert;
    case "AI_ACTION":
      return Cpu;
    case "SENSITIVE_DATA":
      return Database;
    case "HONEYTOKEN":
      return Crosshair;
    case "APPROVAL":
      return UserCheck;
    case "EXECUTION":
      return Mail;
    case "FINAL_DECISION":
      return ShieldCheck;
    default:
      return Activity;
  }
}

export default function Incidents() {
  const navigate = useNavigate();

  const [overview, setOverview] = useState({
    total_incidents: 0,
    critical_incidents: 0,
    high_risk_incidents: 0,
    medium_risk_incidents: 0,
    low_risk_incidents: 0,
    active_investigations: 0,
    blocked_attack_attempts: 0,
    resolved_incidents: 0,
    recent_incidents: [],
  });
  const [incidents, setIncidents] = useState([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(0);

  const [severity, setSeverity] = useState("ALL");
  const [statusFilter, setStatusFilter] = useState("ALL");
  const [sourceType, setSourceType] = useState("ALL");
  const [dateRange, setDateRange] = useState("all");
  const [search, setSearch] = useState("");

  const [loading, setLoading] = useState(true);
  const [rebuilding, setRebuilding] = useState(false);
  const [feedback, setFeedback] = useState({ type: "", text: "" });

  const [selectedRef, setSelectedRef] = useState(null);
  const [detail, setDetail] = useState(null);
  const [timeline, setTimeline] = useState([]);
  const [attackChain, setAttackChain] = useState(null);
  const [loadingDetail, setLoadingDetail] = useState(false);

  const [selectedNodeId, setSelectedNodeId] = useState(null);
  const [highlightedEventUid, setHighlightedEventUid] = useState(null);
  const timelineRefs = useRef({});

  const [editStatus, setEditStatus] = useState("OPEN");
  const [editNotes, setEditNotes] = useState("");
  const [savingStatus, setSavingStatus] = useState(false);

  const loadListAndOverview = useCallback(async () => {
    setLoading(true);
    try {
      const [ovRes, listRes] = await Promise.all([
        fetchIncidentsOverview(),
        fetchIncidents({
          severity,
          status: statusFilter,
          sourceType,
          dateRange,
          search,
          limit: PAGE_SIZE,
          offset: page * PAGE_SIZE,
        }),
      ]);
      setOverview(ovRes || {});
      const items = listRes?.incidents || [];
      setIncidents(items);
      setTotal(listRes?.total || 0);
      setSelectedRef((prev) => {
        if (prev && items.some((i) => i.incident_reference === prev)) {
          return prev;
        }
        return items.length > 0 ? items[0].incident_reference : null;
      });
    } catch (err) {
      setFeedback({
        type: "error",
        text: err.response?.data?.detail || "Failed to load reconstructed security incidents.",
      });
    } finally {
      setLoading(false);
    }
  }, [severity, statusFilter, sourceType, dateRange, search, page]);

  const loadIncidentWorkspace = useCallback(async (incidentRef) => {
    if (!incidentRef) {
      setDetail(null);
      setTimeline([]);
      setAttackChain(null);
      return;
    }
    setLoadingDetail(true);
    setSelectedNodeId(null);
    setHighlightedEventUid(null);
    try {
      const [detRes, tlRes, chainRes] = await Promise.all([
        fetchIncidentDetail(incidentRef),
        fetchIncidentTimeline(incidentRef),
        fetchIncidentAttackChain(incidentRef),
      ]);
      setDetail(detRes);
      setTimeline(tlRes?.events || []);
      setAttackChain(chainRes);
      setEditStatus(detRes?.status || "OPEN");
      setEditNotes(detRes?.analyst_notes || "");
    } catch (err) {
      setFeedback({
        type: "error",
        text: err.response?.data?.detail || "Failed to load incident investigation details.",
      });
    } finally {
      setLoadingDetail(false);
    }
  }, []);

  useEffect(() => {
    loadListAndOverview();
  }, [loadListAndOverview]);

  useEffect(() => {
    loadIncidentWorkspace(selectedRef);
  }, [selectedRef, loadIncidentWorkspace]);

  const handleRebuild = async () => {
    if (rebuilding) return;
    setRebuilding(true);
    setFeedback({ type: "", text: "" });
    try {
      const res = await rebuildAttackChainIncidents();
      await loadListAndOverview();
      if (selectedRef) {
        await loadIncidentWorkspace(selectedRef);
      }
      setFeedback({
        type: "success",
        text: `Attack chain reconstruction finished: ${res.reconstructed_count} new, ${res.updated_count} updated (${res.total_incidents} total incidents).`,
      });
    } catch (err) {
      setFeedback({
        type: "error",
        text: err.response?.data?.detail || "Incident rebuild failed.",
      });
    } finally {
      setRebuilding(false);
    }
  };

  const handleSaveStatus = async (e) => {
    e.preventDefault();
    if (!detail || savingStatus) return;
    setSavingStatus(true);
    setFeedback({ type: "", text: "" });
    try {
      const updated = await updateIncidentStatus(detail.incident_reference, {
        status: editStatus,
        analyst_notes: editNotes.trim() || null,
      });
      setDetail(updated);
      await loadListAndOverview();
      setFeedback({
        type: "success",
        text: `Incident ${updated.incident_reference} status updated to ${updated.status}. Security decisions & approvals remain unchanged.`,
      });
    } catch (err) {
      setFeedback({
        type: "error",
        text: err.response?.data?.detail || "Failed to update incident status.",
      });
    } finally {
      setSavingStatus(false);
    }
  };

  const handleChainNodeClick = (node) => {
    setSelectedNodeId(node.node_id);
    if (node.audit_event_uid) {
      setHighlightedEventUid(node.audit_event_uid);
      const targetEl = timelineRefs.current[node.audit_event_uid];
      if (targetEl) {
        try {
          targetEl.scrollIntoView({ behavior: "smooth", block: "nearest" });
        } catch {
          // Ignore non-browser scroll error
        }
      }
    }
  };

  const selectedChainNode =
    attackChain?.nodes?.find((n) => n.node_id === selectedNodeId) || null;
  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));

  return (
    <div className="page-container">
      <div
        className="page-header"
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "flex-start",
          gap: 16,
          flexWrap: "wrap",
        }}
      >
        <div>
          <h1 className="page-title">Incident Investigation &amp; Attack Chains</h1>
          <p className="page-subtitle">
            Evidence-based chronological attack chain reconstruction correlating scans, AI proposals, honeytokens, approvals, and outbound actions.
          </p>
        </div>

        <button
          type="button"
          className="btn btn-primary"
          onClick={handleRebuild}
          disabled={rebuilding}
        >
          <RefreshCw size={14} className={rebuilding ? "spin" : ""} />
          <span>{rebuilding ? "Reconstructing..." : "Rebuild Attack Chains"}</span>
        </button>
      </div>

      {feedback.text ? (
        <div
          className={`honeytrap-alert ${feedback.type === "error" ? "error" : "success"}`}
          role="status"
        >
          {feedback.type === "error" ? <AlertTriangle size={16} /> : <CheckCircle2 size={16} />}
          <span>{feedback.text}</span>
          <button
            type="button"
            className="honeytrap-alert-close"
            onClick={() => setFeedback({ type: "", text: "" })}
            aria-label="Dismiss notification"
          >
            <X size={14} />
          </button>
        </div>
      ) : null}

      {/* A. Incident Overview Metrics */}
      <div className="honeytrap-metrics-grid">
        <MetricCard
          icon={GitBranch}
          iconColor="blue"
          value={overview.total_incidents ?? 0}
          title="Total Incidents"
        />
        <MetricCard
          icon={AlertTriangle}
          iconColor="red"
          value={overview.critical_incidents ?? 0}
          title="Critical Incidents"
        />
        <MetricCard
          icon={ShieldAlert}
          iconColor="orange"
          value={overview.high_risk_incidents ?? 0}
          title="High-Risk Incidents"
        />
        <MetricCard
          icon={Clock}
          iconColor="orange"
          value={overview.active_investigations ?? 0}
          title="Active Investigations"
        />
        <MetricCard
          icon={ShieldBan}
          iconColor="red"
          value={overview.blocked_attack_attempts ?? 0}
          title="Blocked Attack Chains"
        />
        <MetricCard
          icon={ShieldCheck}
          iconColor="green"
          value={overview.resolved_incidents ?? 0}
          title="Contained / Resolved"
        />
      </div>

      {/* B. Filters Bar */}
      <div className="audit-filters-bar card" style={{ marginBottom: 16 }}>
        <div className="audit-search-wrap">
          <Search size={15} className="header-search-icon" />
          <input
            type="text"
            className="header-search-input"
            style={{ backgroundColor: "#ffffff" }}
            placeholder="Search incident ref (INC-...), session ID, request ID, or title..."
            value={search}
            onChange={(e) => {
              setSearch(e.target.value);
              setPage(0);
            }}
            aria-label="Search incidents"
          />
        </div>

        <select
          className="select-control"
          value={severity}
          onChange={(e) => {
            setSeverity(e.target.value);
            setPage(0);
          }}
          aria-label="Filter by severity"
        >
          {SEVERITY_OPTIONS.map((o) => (
            <option key={o.value} value={o.value}>
              {o.label}
            </option>
          ))}
        </select>

        <select
          className="select-control"
          value={statusFilter}
          onChange={(e) => {
            setStatusFilter(e.target.value);
            setPage(0);
          }}
          aria-label="Filter by status"
        >
          {STATUS_OPTIONS.map((o) => (
            <option key={o.value} value={o.value}>
              {o.label}
            </option>
          ))}
        </select>

        <select
          className="select-control"
          value={sourceType}
          onChange={(e) => {
            setSourceType(e.target.value);
            setPage(0);
          }}
          aria-label="Filter by source type"
        >
          {SOURCE_OPTIONS.map((o) => (
            <option key={o.value} value={o.value}>
              {o.label}
            </option>
          ))}
        </select>

        <select
          className="select-control"
          value={dateRange}
          onChange={(e) => {
            setDateRange(e.target.value);
            setPage(0);
          }}
          aria-label="Filter by date range"
        >
          {DATE_OPTIONS.map((o) => (
            <option key={o.value} value={o.value}>
              {o.label}
            </option>
          ))}
        </select>
      </div>

      {/* Main Split Workspace: Left = Incident List, Right = Chain & Investigation */}
      <div className="incident-soc-layout">
        <section className="card">
          <div className="honeytrap-card-head">
            <h2 className="honeytrap-card-title">
              <ShieldAlert size={16} /> Reconstructed Incidents ({total})
            </h2>
          </div>

          {loading ? (
            <div className="honeytrap-empty-state">Reconstructing &amp; loading incidents...</div>
          ) : incidents.length === 0 ? (
            <div className="honeytrap-empty-state">
              No reconstructed security incidents match the selected filters.
            </div>
          ) : (
            <div className="incident-list-stack">
              {incidents.map((inc) => {
                const isSelected = selectedRef === inc.incident_reference;
                return (
                  <button
                    key={inc.incident_reference}
                    type="button"
                    className={`incident-row-card ${isSelected ? "selected" : ""}`}
                    onClick={() => setSelectedRef(inc.incident_reference)}
                  >
                    <div className="incident-row-top">
                      <span className="incident-ref-code">{inc.incident_reference}</span>
                      <div style={{ display: "inline-flex", gap: 6, flexWrap: "wrap" }}>
                        <StatusBadge status={inc.severity} />
                        <StatusBadge status={inc.status} />
                        <StatusBadge status={inc.final_decision} />
                      </div>
                    </div>
                    <div className="incident-row-title">{inc.title}</div>
                    <div className="incident-row-meta">
                      <span>Source: {inc.source_type}</span>
                      <span>• {inc.event_count} events</span>
                      <span>• Last: {formatLocalTimestamp(inc.last_seen_at)}</span>
                    </div>
                  </button>
                );
              })}
            </div>
          )}

          <div className="audit-pagination" style={{ paddingLeft: 0, paddingRight: 0 }}>
            <span>
              Page {page + 1} of {totalPages}
            </span>
            <div style={{ display: "flex", gap: 8 }}>
              <button
                type="button"
                className="select-control"
                disabled={page === 0}
                onClick={() => setPage((p) => Math.max(0, p - 1))}
              >
                Previous
              </button>
              <button
                type="button"
                className="select-control"
                disabled={page + 1 >= totalPages}
                onClick={() => setPage((p) => p + 1)}
              >
                Next
              </button>
            </div>
          </div>
        </section>

        {/* C & D. Investigation Detail + Interactive Attack Chain */}
        <section className="card" aria-label="Incident Investigation Workspace">
          {loadingDetail ? (
            <div className="honeytrap-empty-state">Loading incident attack chain...</div>
          ) : !detail ? (
            <div className="honeytrap-empty-state">
              Select a reconstructed incident on the left to inspect its attack chain, related records, and evidence timeline.
            </div>
          ) : (
            <div style={{ display: "flex", flexDirection: "column", gap: 18 }}>
              {/* Incident Header */}
              <div className="incident-detail-head">
                <div>
                  <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                    <span className="incident-ref-code">{detail.incident_reference}</span>
                    <StatusBadge status={detail.severity} />
                    <StatusBadge status={detail.status} />
                    <StatusBadge status={detail.final_decision} />
                  </div>
                  <h2 style={{ margin: "6px 0 4px", fontSize: 17, fontWeight: 700, color: "#0f172a" }}>
                    {detail.title}
                  </h2>
                  <p style={{ margin: 0, fontSize: 13, color: "#475569", lineHeight: 1.5 }}>
                    {detail.description || "No summary description recorded."}
                  </p>
                </div>
              </div>

              {/* D. Attack Chain Visualization */}
              <div className="attack-chain-box">
                <div className="attack-chain-head">
                  <div style={{ display: "flex", alignItems: "center", gap: 7, fontWeight: 700, fontSize: 14, color: "#0f172a" }}>
                    <GitBranch size={16} color="#2865B9" />
                    <span>Attack Chain Visualization</span>
                  </div>
                  <span style={{ fontSize: 12, color: "#64748b" }}>
                    Click any node to highlight corresponding evidence below
                  </span>
                </div>

                {attackChain && !attackChain.is_complete && attackChain.incomplete_reason ? (
                  <div className="incident-incomplete-banner">
                    <AlertTriangle size={15} />
                    <div>
                      <strong>Incomplete Evidence Chain:</strong> {attackChain.incomplete_reason}
                    </div>
                  </div>
                ) : null}

                <div className="attack-chain-flow">
                  {(attackChain?.nodes || []).map((node, idx) => {
                    const Icon = nodeIcon(node.node_type);
                    const incomingEdge = idx > 0 ? attackChain?.edges?.[idx - 1] : null;
                    const isNodeSelected = selectedNodeId === node.node_id;
                    return (
                      <div key={node.node_id} className="attack-chain-step-wrap">
                        {incomingEdge ? (
                          <div
                            className={`attack-chain-connector ${
                              incomingEdge.confidence === "INFERRED" ? "inferred" : "confirmed"
                            }`}
                            title={incomingEdge.reason || incomingEdge.relationship_type}
                          >
                            <ArrowRight size={16} />
                            <span>{incomingEdge.confidence}</span>
                          </div>
                        ) : null}

                        <button
                          type="button"
                          className={`attack-chain-node state-${node.visual_state.toLowerCase()} ${
                            isNodeSelected ? "selected" : ""
                          }`}
                          onClick={() => handleChainNodeClick(node)}
                        >
                          <div className="attack-chain-node-top">
                            <span className="attack-chain-node-type">
                              <Icon size={13} />
                              <span>{node.node_type.replace(/_/g, " ")}</span>
                            </span>
                            <StatusBadge status={node.visual_state} />
                          </div>
                          <div className="attack-chain-node-title">{node.label}</div>
                          {node.subtitle ? (
                            <div className="attack-chain-node-sub">{node.subtitle}</div>
                          ) : null}
                          {node.risk_score !== null && node.risk_score !== undefined ? (
                            <div className="attack-chain-node-score">Risk: {node.risk_score}/100</div>
                          ) : null}
                        </button>
                      </div>
                    );
                  })}
                </div>

                {selectedChainNode ? (
                  <div className="attack-chain-inspector">
                    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                      <strong>
                        Node {selectedChainNode.sequence}: {selectedChainNode.label}
                      </strong>
                      {selectedChainNode.link_route ? (
                        <button
                          type="button"
                          className="btn-secondary-sm"
                          onClick={() => navigate(selectedChainNode.link_route)}
                        >
                          <ExternalLink size={12} />
                          <span>Open Source Record</span>
                        </button>
                      ) : null}
                    </div>
                    {selectedChainNode.detail ? (
                      <div style={{ marginTop: 4, fontSize: 12.5, color: "#334155" }}>
                        {selectedChainNode.detail}
                      </div>
                    ) : null}
                  </div>
                ) : null}
              </div>

              {/* C. Investigation Metadata & Linked Artifacts */}
              <div className="sim-result-grid">
                <div>
                  <div className="sim-result-label">Attack Source</div>
                  <div className="sim-result-value">
                    {detail.source_type} ({detail.source_reference || "-"})
                  </div>
                </div>
                <div>
                  <div className="sim-result-label">Affected Sessions</div>
                  <div className="sim-result-value" style={{ fontFamily: "monospace", fontSize: 12 }}>
                    {detail.affected_sessions?.length
                      ? detail.affected_sessions.join(", ")
                      : detail.primary_session_id || "-"}
                  </div>
                </div>
                <div>
                  <div className="sim-result-label">First Seen</div>
                  <div className="sim-result-value">{formatLocalTimestamp(detail.first_seen_at)}</div>
                </div>
                <div>
                  <div className="sim-result-label">Last Activity</div>
                  <div className="sim-result-value">{formatLocalTimestamp(detail.last_seen_at)}</div>
                </div>
              </div>

              {/* Related Entities Cards */}
              <div className="incident-artifacts-grid">
                {detail.related_documents?.length > 0 ? (
                  <div className="incident-artifact-box">
                    <div className="sim-result-label">
                      Related Documents ({detail.related_documents.length})
                    </div>
                    {detail.related_documents.map((doc) => (
                      <div key={doc.scan_uid} className="incident-artifact-item">
                        <div>
                          <strong>{doc.original_filename}</strong> ({doc.document_type}) · Score {doc.risk_score}/100
                        </div>
                        <button
                          type="button"
                          className="honeytrap-link-btn"
                          onClick={() => navigate("/scanner")}
                        >
                          {doc.scan_uid}
                        </button>
                      </div>
                    ))}
                  </div>
                ) : null}

                {detail.related_tool_calls?.length > 0 ? (
                  <div className="incident-artifact-box">
                    <div className="sim-result-label">
                      Related Tool Calls ({detail.related_tool_calls.length})
                    </div>
                    {detail.related_tool_calls.map((tc) => (
                      <div key={tc.action_id} className="incident-artifact-item">
                        <div>
                          <code>{tc.tool_name}</code> → {tc.resource || "-"} ({tc.risk_score}/100)
                        </div>
                        <StatusBadge status={tc.decision} />
                      </div>
                    ))}
                  </div>
                ) : null}

                {detail.related_honeytokens?.length > 0 ? (
                  <div className="incident-artifact-box">
                    <div className="sim-result-label">
                      Related Honeytokens ({detail.related_honeytokens.length})
                    </div>
                    {detail.related_honeytokens.map((ht) => (
                      <div key={ht.incident_uid} className="incident-artifact-item">
                        <div>
                          <strong>{ht.matched_token_name}</strong> ({ht.incident_type})
                        </div>
                        <button
                          type="button"
                          className="honeytrap-link-btn"
                          onClick={() => navigate("/honeytrap")}
                        >
                          {ht.incident_uid}
                        </button>
                      </div>
                    ))}
                  </div>
                ) : null}

                {detail.related_approvals?.length > 0 ? (
                  <div className="incident-artifact-box">
                    <div className="sim-result-label">
                      Related Approval Requests ({detail.related_approvals.length})
                    </div>
                    {detail.related_approvals.map((ap) => (
                      <div key={ap.approval_id} className="incident-artifact-item">
                        <div>
                          <button
                            type="button"
                            className="honeytrap-link-btn"
                            onClick={() => navigate(`/approvals?approvalId=${ap.approval_id}`)}
                          >
                            Approval #{ap.approval_id}
                          </button>{" "}
                          ({ap.risk_level})
                        </div>
                        <StatusBadge status={ap.status} />
                      </div>
                    ))}
                  </div>
                ) : null}

                {detail.related_email_executions?.length > 0 ? (
                  <div className="incident-artifact-box">
                    <div className="sim-result-label">
                      Related Email Executions ({detail.related_email_executions.length})
                    </div>
                    {detail.related_email_executions.map((em) => (
                      <div key={em.execution_uid} className="incident-artifact-item">
                        <div>
                          <strong>{em.original_recipient}</strong> — {em.subject}
                        </div>
                        <StatusBadge status={em.execution_status} />
                      </div>
                    ))}
                  </div>
                ) : null}
              </div>

              {/* Analyst Investigation Workflow */}
              <form onSubmit={handleSaveStatus} className="incident-status-form">
                <div className="honeytrap-field-row">
                  <label className="honeytrap-field">
                    <span>Investigation Status</span>
                    <select
                      value={editStatus}
                      onChange={(e) => setEditStatus(e.target.value)}
                    >
                      {WORKFLOW_STATUSES.map((s) => (
                        <option key={s.value} value={s.value}>
                          {s.label}
                        </option>
                      ))}
                    </select>
                  </label>
                  <label className="honeytrap-field">
                    <span>Analyst Investigation Notes</span>
                    <input
                      type="text"
                      maxLength={2000}
                      placeholder="Record containment verification or root-cause notes..."
                      value={editNotes}
                      onChange={(e) => setEditNotes(e.target.value)}
                    />
                  </label>
                </div>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
                  <span style={{ fontSize: 12, color: "#64748b" }}>
                    Updating incident workflow status never overrides security decisions or approval safeguards.
                  </span>
                  <button type="submit" className="btn btn-primary" disabled={savingStatus}>
                    {savingStatus ? "Updating..." : "Update Incident Status"}
                  </button>
                </div>
              </form>

              {/* Chronological Evidence Timeline */}
              <div>
                <div className="sim-result-label" style={{ marginBottom: 10 }}>
                  Chronological Evidence Timeline ({timeline.length} events)
                </div>

                {timeline.length === 0 ? (
                  <div className="honeytrap-empty-inline">
                    No correlated audit events recorded for this incident.
                  </div>
                ) : (
                  <ol className="incident-timeline">
                    {timeline.map((ev) => {
                      const isHi = highlightedEventUid === ev.event_uid;
                      return (
                        <li
                          key={ev.audit_event_id}
                          ref={(el) => {
                            if (el) timelineRefs.current[ev.event_uid] = el;
                          }}
                          className={`incident-timeline-card ${isHi ? "highlighted" : ""}`}
                        >
                          <div className="incident-tl-top">
                            <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                              <strong>
                                {ev.sequence_number}. {ev.event_type}
                              </strong>
                              <span className="audit-event-count-pill">{ev.component}</span>
                              <StatusBadge status={ev.relationship_confidence} />
                            </div>
                            <span style={{ fontSize: 11.5, color: "#64748b" }}>
                              {formatLocalTimestamp(ev.timestamp)}
                            </span>
                          </div>

                          <div className="incident-tl-badges">
                            <StatusBadge status={ev.severity} />
                            <StatusBadge status={ev.decision} />
                            {ev.risk_score !== null && ev.risk_score !== undefined ? (
                              <span className="audit-event-count-pill">Risk {ev.risk_score}/100</span>
                            ) : null}
                            {ev.related_record_id ? (
                              <span className="audit-event-count-pill">{ev.related_record_id}</span>
                            ) : null}
                            {ev.link_route ? (
                              <button
                                type="button"
                                className="honeytrap-link-btn"
                                onClick={() => navigate(ev.link_route)}
                              >
                                Open Record ({ev.event_uid})
                              </button>
                            ) : null}
                          </div>

                          {ev.description ? (
                            <p className="incident-tl-desc">{ev.description}</p>
                          ) : null}
                          {ev.relationship_reason ? (
                            <div className="incident-tl-reason">
                              Link ({ev.relationship_type}): {ev.relationship_reason}
                            </div>
                          ) : null}
                          {ev.evidence_preview && Object.keys(ev.evidence_preview).length > 0 ? (
                            <pre className="sim-code-block" style={{ marginTop: 6, maxHeight: 110 }}>
                              {JSON.stringify(ev.evidence_preview, null, 2)}
                            </pre>
                          ) : null}
                        </li>
                      );
                    })}
                  </ol>
                )}
              </div>
            </div>
          )}
        </section>
      </div>
    </div>
  );
}

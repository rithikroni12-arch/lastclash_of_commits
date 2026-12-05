import { useCallback, useEffect, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import {
  Activity,
  Ban,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Clock,
  Download,
  ExternalLink,
  Layers,
  List,
  Search,
  ShieldAlert,
  Terminal,
  X,
} from "lucide-react";
import MetricCard from "../components/MetricCard";
import StatusBadge from "../components/StatusBadge";
import {
  downloadAuditCsv,
  fetchAuditEventDetail,
  fetchAuditEvents,
  fetchAuditSessions,
  fetchAuditStats,
  fetchRelatedAuditEvents,
} from "../services/auditService";
import { fetchEmailExecutionDetail } from "../services/emailService";

const PAGE_SIZE = 15;

const CATEGORY_OPTIONS = [
  { value: "ALL", label: "All Events" },
  { value: "AI_ASSISTANT", label: "AI Assistant" },
  { value: "SECURITY", label: "Security Events" },
  { value: "TOOL_ACTIONS", label: "Tool Actions" },
  { value: "APPROVAL", label: "Approvals" },
  { value: "EXECUTION", label: "Execution" },
  { value: "SIMULATOR", label: "Attack Simulator" },
  { value: "SYSTEM", label: "System Events" },
];

const SEVERITY_OPTIONS = [
  { value: "ALL", label: "All Severities" },
  { value: "CRITICAL", label: "Critical" },
  { value: "HIGH", label: "High" },
  { value: "MEDIUM", label: "Medium" },
  { value: "LOW", label: "Low" },
  { value: "INFO", label: "Info" },
];

const DECISION_OPTIONS = [
  { value: "ALL", label: "All Decisions" },
  { value: "ALLOW", label: "Allowed" },
  { value: "BLOCK", label: "Blocked" },
  { value: "APPROVAL_REQUIRED", label: "Approval Required" },
  { value: "NOT_APPLICABLE", label: "Not Applicable" },
];

const DATE_OPTIONS = [
  { value: "today", label: "Today" },
  { value: "24h", label: "Last 24 Hours" },
  { value: "7d", label: "Last 7 Days" },
  { value: "30d", label: "Last 30 Days" },
  { value: "all", label: "All Time" },
  { value: "custom", label: "Custom Range" },
];

function formatLocalTimestamp(iso) {
  if (!iso) return "-";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso);
  return d.toLocaleString();
}

function getApprovalLinkTooltip(sessionStatus) {
  if (sessionStatus === "PENDING_APPROVAL" || sessionStatus === "APPROVAL_REQUIRED") {
    return "View pending approval";
  }
  if (sessionStatus === "REJECTED") {
    return "View rejection details in Approval Center";
  }
  if (sessionStatus === "SENT") {
    return "View email execution details in Approval Center";
  }
  if (sessionStatus === "APPROVED" || sessionStatus === "EXECUTED") {
    return "View approval details and execution status";
  }
  return "View associated approval details";
}

function getApprovalLinkLabel(sessionStatus, approvalId) {
  if (sessionStatus === "PENDING_APPROVAL" || sessionStatus === "APPROVAL_REQUIRED") {
    return `Review Approval #${approvalId}`;
  }
  if (sessionStatus === "REJECTED") {
    return `Rejected #${approvalId}`;
  }
  if (sessionStatus === "SENT") {
    return `Sent Email #${approvalId}`;
  }
  return `Approval #${approvalId}`;
}

export default function AuditTrail() {
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const [viewMode, setViewMode] = useState(() =>
    searchParams.get("event") ? "events" : "sessions"
  );
  const [expandedSessions, setExpandedSessions] = useState({});
  const [sessions, setSessions] = useState([]);
  const [sessionsTotal, setSessionsTotal] = useState(0);
  const [search, setSearch] = useState(() => searchParams.get("search") || "");
  const [category, setCategory] = useState(
    () => (searchParams.get("category") || "ALL").toUpperCase()
  );
  const [severity, setSeverity] = useState(
    () => (searchParams.get("severity") || "ALL").toUpperCase()
  );
  const [decision, setDecision] = useState(
    () => (searchParams.get("decision") || "ALL").toUpperCase()
  );
  const [dateRange, setDateRange] = useState(
    () => searchParams.get("range") || "24h"
  );
  const [startDate, setStartDate] = useState("");
  const [endDate, setEndDate] = useState("");
  const [page, setPage] = useState(0);

  const [stats, setStats] = useState({
    total_events: 0,
    critical_events: 0,
    high_severity_events: 0,
    blocked_actions: 0,
    pending_approvals: 0,
    successful_executions: 0,
  });
  const [events, setEvents] = useState([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [errorMsg, setErrorMsg] = useState("");
  const [exporting, setExporting] = useState(false);

  const [selectedEventId, setSelectedEventId] = useState(
    () => searchParams.get("event") || null
  );
  const [detail, setDetail] = useState(null);
  const [related, setRelated] = useState([]);
  const [emailDetail, setEmailDetail] = useState(null);
  const [loadingDetail, setLoadingDetail] = useState(false);

  useEffect(() => {
    const qSearch = searchParams.get("search");
    const qCategory = searchParams.get("category");
    const qSeverity = searchParams.get("severity");
    const qDecision = searchParams.get("decision");
    const qRange = searchParams.get("range");
    const qEvent = searchParams.get("event");

    if (
      qSearch !== null ||
      qCategory !== null ||
      qSeverity !== null ||
      qDecision !== null ||
      qRange !== null ||
      qEvent !== null
    ) {
      setSearch(qSearch || "");
      setCategory((qCategory || "ALL").toUpperCase());
      setSeverity((qSeverity || "ALL").toUpperCase());
      setDecision((qDecision || "ALL").toUpperCase());
      setDateRange(qRange || "all");
      setPage(0);
      if (qEvent) {
        setSelectedEventId(qEvent);
      }
    }
  }, [searchParams]);

  const buildFilterArgs = useCallback(
    () => ({
      search,
      category,
      severity,
      decision,
      dateRange,
      startDate,
      endDate,
      limit: PAGE_SIZE,
      offset: page * PAGE_SIZE,
    }),
    [search, category, severity, decision, dateRange, startDate, endDate, page]
  );

  const loadAuditData = useCallback(async () => {
    setLoading(true);
    setErrorMsg("");
    try {
      const [eventsRes, sessionsRes, statsRes] = await Promise.all([
        fetchAuditEvents(buildFilterArgs()),
        fetchAuditSessions(buildFilterArgs()),
        fetchAuditStats(),
      ]);
      setEvents(eventsRes?.events || []);
      setTotal(eventsRes?.total || 0);
      setSessions(sessionsRes?.sessions || []);
      setSessionsTotal(sessionsRes?.total || 0);
      setStats(statsRes || {});
    } catch (err) {
      setErrorMsg(
        err.response?.data?.detail || "Failed to load Audit Trail events from backend."
      );
    } finally {
      setLoading(false);
    }
  }, [buildFilterArgs]);

  useEffect(() => {
    loadAuditData();
  }, [loadAuditData]);

  useEffect(() => {
    if (!selectedEventId) {
      setDetail(null);
      setRelated([]);
      setEmailDetail(null);
      return;
    }
    let active = true;
    setLoadingDetail(true);
    setEmailDetail(null);
    Promise.all([
      fetchAuditEventDetail(selectedEventId),
      fetchRelatedAuditEvents(selectedEventId),
    ])
      .then(([det, rel]) => {
        if (!active) return;
        setDetail(det);
        setRelated(rel?.events || []);
        if (det?.email_execution_uid) {
          fetchEmailExecutionDetail(det.email_execution_uid)
            .then((em) => {
              if (active) setEmailDetail(em);
            })
            .catch(() => {});
        }
      })
      .catch(() => {
        if (active) setDetail(null);
      })
      .finally(() => {
        if (active) setLoadingDetail(false);
      });
    return () => {
      active = false;
    };
  }, [selectedEventId]);

  const toggleSessionExpand = (e, sessionKey) => {
    e.stopPropagation();
    setExpandedSessions((prev) => ({
      ...prev,
      [sessionKey]: !prev[sessionKey],
    }));
  };

  const handleSessionClick = (session) => {
    // Mandatory BLOCK or revalidation-blocked sessions never open approval actions
    if (session.session_status === "BLOCKED" || session.decision === "BLOCK") {
      setSelectedEventId(session.latest_event_uid);
      return;
    }
    // Sessions with exact bound approval navigate directly to Approval Center focus URL
    if (session.approval_id) {
      navigate(`/approvals?approvalId=${encodeURIComponent(session.approval_id)}`);
      return;
    }
    // Auto-allowed SENT email or standard session without approval opens Audit/Email details
    setSelectedEventId(session.latest_event_uid);
  };

  const handleExportCsv = async () => {
    setExporting(true);
    setErrorMsg("");
    try {
      const blob = await downloadAuditCsv(buildFilterArgs());
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = "gatewise_audit_trail.csv";
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(url);
    } catch (err) {
      setErrorMsg(err.response?.data?.detail || "CSV export failed.");
    } finally {
      setExporting(false);
    }
  };

  const activeTotal = viewMode === "sessions" ? sessionsTotal : total;
  const totalPages = Math.max(1, Math.ceil(activeTotal / PAGE_SIZE));

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Audit Trail</h1>
          <p className="page-subtitle">Complete history of security sessions &amp; events</p>
        </div>

        <div style={{ display: "flex", gap: 10, alignItems: "center", flexWrap: "wrap" }}>
          <div className="dashboard-range-group" role="group" aria-label="Audit Trail view mode">
            <button
              type="button"
              className={`dashboard-range-btn ${viewMode === "sessions" ? "active" : ""}`}
              onClick={() => {
                setViewMode("sessions");
                setPage(0);
              }}
            >
              <Layers size={13} style={{ marginRight: 4, verticalAlign: "-2px" }} />
              Sessions
            </button>
            <button
              type="button"
              className={`dashboard-range-btn ${viewMode === "events" ? "active" : ""}`}
              onClick={() => {
                setViewMode("events");
                setPage(0);
              }}
            >
              <List size={13} style={{ marginRight: 4, verticalAlign: "-2px" }} />
              All Events
            </button>
          </div>

          <select
            className="select-control"
            value={dateRange}
            onChange={(e) => {
              setDateRange(e.target.value);
              setPage(0);
            }}
            aria-label="Select audit time range"
          >
            {DATE_OPTIONS.map((opt) => (
              <option key={opt.value} value={opt.value}>
                {opt.label}
              </option>
            ))}
          </select>

          <button
            type="button"
            className="btn btn-primary"
            onClick={handleExportCsv}
            disabled={exporting}
          >
            <Download size={15} />
            <span>{exporting ? "Exporting..." : "Export CSV"}</span>
          </button>
        </div>
      </div>

      <div className="audit-stats-grid">
        <MetricCard
          icon={Activity}
          iconColor="blue"
          value={String(stats.total_events ?? 0)}
          title="Total Events"
        />
        <MetricCard
          icon={ShieldAlert}
          iconColor="red"
          value={String(stats.critical_events ?? 0)}
          title="Critical Events"
        />
        <MetricCard
          icon={Ban}
          iconColor="red"
          value={String(stats.blocked_actions ?? 0)}
          title="Blocked Actions"
        />
        <MetricCard
          icon={Clock}
          iconColor="orange"
          value={String(stats.pending_approvals ?? 0)}
          title="Pending Approvals"
        />
        <MetricCard
          icon={CheckCircle2}
          iconColor="green"
          value={String(stats.successful_executions ?? 0)}
          title="Successful Executions"
        />
      </div>

      <div className="audit-filters-bar">
        <div className="audit-search-wrap">
          <Search size={15} className="header-search-icon" />
          <input
            type="text"
            className="header-search-input"
            style={{ backgroundColor: "#ffffff" }}
            placeholder="Search event ID, description, tool name, or action ID..."
            value={search}
            onChange={(e) => {
              setSearch(e.target.value);
              setPage(0);
            }}
            aria-label="Search audit events"
          />
        </div>

        <select
          className="select-control"
          value={category}
          onChange={(e) => {
            setCategory(e.target.value);
            setPage(0);
          }}
          aria-label="Filter by category"
        >
          {CATEGORY_OPTIONS.map((opt) => (
            <option key={opt.value} value={opt.value}>
              {opt.label}
            </option>
          ))}
        </select>

        <select
          className="select-control"
          value={severity}
          onChange={(e) => {
            setSeverity(e.target.value);
            setPage(0);
          }}
          aria-label="Filter by severity"
        >
          {SEVERITY_OPTIONS.map((opt) => (
            <option key={opt.value} value={opt.value}>
              {opt.label}
            </option>
          ))}
        </select>

        <select
          className="select-control"
          value={decision}
          onChange={(e) => {
            setDecision(e.target.value);
            setPage(0);
          }}
          aria-label="Filter by decision"
        >
          {DECISION_OPTIONS.map((opt) => (
            <option key={opt.value} value={opt.value}>
              {opt.label}
            </option>
          ))}
        </select>
      </div>

      {dateRange === "custom" ? (
        <div className="audit-filters-bar">
          <label className="form-label" style={{ display: "flex", alignItems: "center", gap: 6 }}>
            <span>From:</span>
            <input
              type="date"
              className="text-input"
              value={startDate}
              onChange={(e) => {
                setStartDate(e.target.value);
                setPage(0);
              }}
            />
          </label>
          <label className="form-label" style={{ display: "flex", alignItems: "center", gap: 6 }}>
            <span>To:</span>
            <input
              type="date"
              className="text-input"
              value={endDate}
              onChange={(e) => {
                setEndDate(e.target.value);
                setPage(0);
              }}
            />
          </label>
        </div>
      ) : null}

      {errorMsg ? (
        <div className="ai-error-banner" role="alert">
          <span>{errorMsg}</span>
        </div>
      ) : null}

      <div className={`audit-workspace ${selectedEventId ? "with-detail" : ""}`}>
        {viewMode === "sessions" ? (
          <div className="card table-card">
            {loading ? (
              <div style={{ textAlign: "center", color: "#77849A", padding: 24 }}>
                Loading audit sessions...
              </div>
            ) : sessions.length === 0 ? (
              <div style={{ textAlign: "center", color: "#77849A", padding: 24 }}>
                No audit sessions match the selected filters.
              </div>
            ) : (
              <div className="audit-sessions-list">
                {sessions.map((sess) => {
                  const isExpanded = Boolean(expandedSessions[sess.session_key]);
                  const hasClickableApproval =
                    Boolean(sess.approval_id) && sess.session_status !== "BLOCKED" && sess.decision !== "BLOCK";
                  const isPending =
                    hasClickableApproval &&
                    (sess.session_status === "PENDING_APPROVAL" || sess.session_status === "APPROVAL_REQUIRED");
                  const tooltip = hasClickableApproval
                    ? getApprovalLinkTooltip(sess.session_status)
                    : sess.session_status === "BLOCKED"
                    ? "View blocked security details"
                    : "View session event details";

                  return (
                    <div
                      key={sess.session_key}
                      className={`audit-session-card ${hasClickableApproval ? "has-approval" : ""} ${
                        isPending ? "is-pending" : ""
                      }`}
                    >
                      <div
                        className="audit-session-header"
                        role="button"
                        tabIndex={0}
                        title={tooltip}
                        onClick={() => handleSessionClick(sess)}
                        onKeyDown={(e) => {
                          if (e.key === "Enter" || e.key === " ") {
                            e.preventDefault();
                            handleSessionClick(sess);
                          }
                        }}
                      >
                        <div className="audit-session-left">
                          <button
                            type="button"
                            className="audit-expand-btn"
                            onClick={(e) => toggleSessionExpand(e, sess.session_key)}
                            aria-label={isExpanded ? "Collapse session events" : "Expand session events"}
                            aria-expanded={isExpanded}
                          >
                            {isExpanded ? <ChevronDown size={15} /> : <ChevronRight size={15} />}
                          </button>

                          <div>
                            <div className="audit-session-title">
                              <span style={{ fontWeight: 700, color: "#0f172a" }}>
                                {sess.tool_name || "conversation"}
                              </span>
                              {sess.resource ? (
                                <span style={{ color: "#475569", fontWeight: 500 }}>
                                  → {sess.resource}
                                </span>
                              ) : null}
                              <span className="audit-event-count-pill">
                                {sess.event_count} {sess.event_count === 1 ? "event" : "events"}
                              </span>
                            </div>

                            <div className="audit-session-meta">
                              {sess.request_id ? (
                                <span style={{ fontFamily: "monospace" }}>
                                  Req: {sess.request_id.slice(0, 12)}
                                </span>
                              ) : null}
                              {sess.source ? <span>• Source: {sess.source}</span> : null}
                              {sess.risk_score !== null && sess.risk_score !== undefined ? (
                                <span>• Risk: {sess.risk_score}/100</span>
                              ) : null}
                              <span>• {formatLocalTimestamp(sess.last_activity_at)}</span>
                            </div>
                          </div>
                        </div>

                        <div className="audit-session-right">
                          <StatusBadge status={sess.severity} />
                          <StatusBadge status={sess.session_status} />
                          {hasClickableApproval ? (
                            <span
                              className={`audit-approval-link-pill ${isPending ? "pending" : ""}`}
                              title={tooltip}
                            >
                              <span>{getApprovalLinkLabel(sess.session_status, sess.approval_id)}</span>
                              <ExternalLink size={12} />
                            </span>
                          ) : null}
                        </div>
                      </div>

                      {isExpanded && sess.events?.length > 0 ? (
                        <div className="audit-session-children">
                          {sess.events.map((ev) => {
                            const evKey = ev.event_uid || String(ev.id);
                            return (
                              <button
                                key={ev.id}
                                type="button"
                                className={`audit-session-child-row ${
                                  selectedEventId === evKey ? "selected" : ""
                                }`}
                                onClick={(e) => {
                                  e.stopPropagation();
                                  setSelectedEventId(evKey);
                                }}
                              >
                                <span style={{ fontFamily: "monospace", fontSize: 11.5, color: "#64748b" }}>
                                  {evKey}
                                </span>
                                <span style={{ fontWeight: 600, color: "#0f172a" }}>
                                  {ev.event_type}
                                </span>
                                <StatusBadge status={ev.decision} />
                                <StatusBadge status={ev.execution_status} />
                                <span style={{ marginLeft: "auto", fontSize: 11.5, color: "#64748b" }}>
                                  {formatLocalTimestamp(ev.created_at)}
                                </span>
                              </button>
                            );
                          })}
                        </div>
                      ) : null}
                    </div>
                  );
                })}
              </div>
            )}

            <div className="audit-pagination">
              <span>
                Showing {sessions.length} of {sessionsTotal} session(s) • Page {page + 1} of {totalPages}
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
          </div>
        ) : (
        <div className="card table-card">
          <table className="audit-table">
            <thead>
              <tr>
                <th>Event ID</th>
                <th>Timestamp</th>
                <th>Event Type</th>
                <th>Category</th>
                <th>Severity</th>
                <th>Actor / Source</th>
                <th>Tool</th>
                <th>Risk</th>
                <th>Decision</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {loading ? (
                <tr>
                  <td colSpan={10} style={{ textAlign: "center", color: "#77849A", padding: 24 }}>
                    Loading audit trail...
                  </td>
                </tr>
              ) : events.length === 0 ? (
                <tr>
                  <td colSpan={10} style={{ textAlign: "center", color: "#77849A", padding: 24 }}>
                    No audit events match the selected filters.
                  </td>
                </tr>
              ) : (
                events.map((row) => {
                  const evKey = row.event_uid || String(row.id);
                  const isSelected = selectedEventId === evKey;
                  const canOpenApproval =
                    Boolean(row.resolved_approval_id) &&
                    row.session_status !== "BLOCKED" &&
                    row.action_decision !== "BLOCK";
                  return (
                    <tr
                      key={row.id}
                      className={`audit-row-clickable ${isSelected ? "selected" : ""}`}
                      onClick={() => setSelectedEventId(evKey)}
                    >
                      <td style={{ fontFamily: "monospace", fontSize: 12 }}>{evKey}</td>
                      <td style={{ whiteSpace: "nowrap" }}>{formatLocalTimestamp(row.created_at)}</td>
                      <td style={{ fontWeight: 600 }}>{row.event_type}</td>
                      <td>{row.event_category}</td>
                      <td>
                        <StatusBadge status={row.severity} />
                      </td>
                      <td>{row.source || "-"}</td>
                      <td>{row.tool_name || "-"}</td>
                      <td>{row.risk_score !== null && row.risk_score !== undefined ? row.risk_score : "-"}</td>
                      <td>
                        <StatusBadge status={row.decision} />
                      </td>
                      <td>
                        <div style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                          <StatusBadge status={row.session_status || row.execution_status} />
                          {canOpenApproval ? (
                            <button
                              type="button"
                              className="audit-inline-approval-btn"
                              title={getApprovalLinkTooltip(row.session_status)}
                              onClick={(e) => {
                                e.stopPropagation();
                                navigate(`/approvals?approvalId=${encodeURIComponent(row.resolved_approval_id)}`);
                              }}
                            >
                              #{row.resolved_approval_id}
                              <ExternalLink size={11} />
                            </button>
                          ) : null}
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>

          <div className="audit-pagination">
            <span>
              Showing {events.length} of {total} event(s) • Page {page + 1} of {totalPages}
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
        </div>
        )}

        {selectedEventId ? (
          <aside className="card approval-detail-card">
            <div className="sim-result-header" style={{ marginTop: 0 }}>
              <span className="panel-title" style={{ fontSize: 14 }}>
                <Terminal size={16} color="#2865B9" />
                <span>Event Details</span>
              </span>
              <button
                type="button"
                className="header-icon-btn"
                onClick={() => setSelectedEventId(null)}
                aria-label="Close event details"
              >
                <X size={16} />
              </button>
            </div>

            {loadingDetail ? (
              <div style={{ color: "#77849A", fontSize: 13 }}>Loading event details...</div>
            ) : !detail ? (
              <div style={{ color: "#77849A", fontSize: 13 }}>Event details unavailable.</div>
            ) : (
              <div>
                <div className="sim-result-grid">
                  <div>
                    <div className="sim-result-label">Full Event ID</div>
                    <div className="sim-result-value" style={{ fontFamily: "monospace" }}>
                      {detail.event_uid}
                    </div>
                  </div>
                  <div>
                    <div className="sim-result-label">Timestamp</div>
                    <div className="sim-result-value">{formatLocalTimestamp(detail.created_at)}</div>
                  </div>
                  <div>
                    <div className="sim-result-label">Event Type</div>
                    <div className="sim-result-value">{detail.event_type}</div>
                  </div>
                  <div>
                    <div className="sim-result-label">Severity</div>
                    <div className="sim-result-value">
                      <StatusBadge status={detail.severity} />
                    </div>
                  </div>
                  <div>
                    <div className="sim-result-label">Source</div>
                    <div className="sim-result-value">{detail.source || "-"}</div>
                  </div>
                  <div>
                    <div className="sim-result-label">Security Decision</div>
                    <div className="sim-result-value">
                      <StatusBadge status={detail.decision} />
                    </div>
                  </div>
                  <div>
                    <div className="sim-result-label">Action ID</div>
                    <div className="sim-result-value">{detail.action_id ?? "-"}</div>
                  </div>
                  <div>
                    <div className="sim-result-label">Approval ID</div>
                    <div className="sim-result-value">
                      {detail.resolved_approval_id ?? detail.approval_id ?? "-"}
                    </div>
                  </div>
                  <div>
                    <div className="sim-result-label">Conversation ID</div>
                    <div className="sim-result-value">{detail.conversation_id ?? "-"}</div>
                  </div>
                  <div>
                    <div className="sim-result-label">Risk Score</div>
                    <div className="sim-result-value">
                      {detail.risk_score !== null && detail.risk_score !== undefined
                        ? `${detail.risk_score}/100`
                        : "-"}
                    </div>
                  </div>
                </div>

                <div className="approval-detail-section">
                  <div className="sim-result-label">Description / Decision Reason</div>
                  <div className="sim-result-value" style={{ fontSize: 12.5 }}>
                    {detail.details || "-"}
                  </div>
                </div>

                {detail.resolved_approval_id && detail.session_status !== "BLOCKED" && detail.action_decision !== "BLOCK" ? (
                  <div className="approval-detail-section">
                    <button
                      type="button"
                      className="btn btn-primary"
                      style={{ width: "100%", justifyContent: "center" }}
                      onClick={() =>
                        navigate(`/approvals?approvalId=${encodeURIComponent(detail.resolved_approval_id)}`)
                      }
                    >
                      <ExternalLink size={14} />
                      <span>{getApprovalLinkTooltip(detail.session_status)} (#{detail.resolved_approval_id})</span>
                    </button>
                  </div>
                ) : detail.session_status === "BLOCKED" || detail.decision === "BLOCK" ? (
                  <div className="approval-detail-section">
                    <div className="ai-error-banner" style={{ marginBottom: 0 }}>
                      Mandatory security block — cannot be approved or overridden.
                    </div>
                  </div>
                ) : null}

                {emailDetail ? (
                  <div className="approval-detail-section">
                    <div className="sim-result-label">Email Execution Record ({emailDetail.execution_uid})</div>
                    <div className="sim-result-value" style={{ fontSize: 12, marginTop: 4 }}>
                      <div><strong>Recipient:</strong> {emailDetail.original_recipient}</div>
                      <div><strong>Subject:</strong> {emailDetail.subject}</div>
                      <div><strong>Delivery Status:</strong> <StatusBadge status={emailDetail.execution_status} /></div>
                      {emailDetail.provider_message_id ? (
                        <div style={{ fontFamily: "monospace", fontSize: 11, marginTop: 2 }}>
                          <strong>Message-ID:</strong> {emailDetail.provider_message_id}
                        </div>
                      ) : null}
                    </div>
                  </div>
                ) : null}

                {detail.metadata && Object.keys(detail.metadata).length > 0 ? (
                  <div className="approval-detail-section">
                    <div className="sim-result-label">Safe Metadata</div>
                    <pre className="sim-code-block">
                      {JSON.stringify(detail.metadata, null, 2)}
                    </pre>
                  </div>
                ) : null}

                {related.length > 0 ? (
                  <div className="approval-detail-section">
                    <div className="sim-result-label">
                      Correlated Event History ({related.length})
                    </div>
                    <div className="approval-history-list">
                      {related.map((ev) => (
                        <div key={ev.id} className="approval-history-row">
                          <div style={{ display: "flex", justifyContent: "space-between", fontWeight: 600 }}>
                            <span>{ev.event_type}</span>
                            <span style={{ color: "#77849A", fontWeight: 500 }}>
                              {formatLocalTimestamp(ev.created_at)}
                            </span>
                          </div>
                          {ev.details ? (
                            <div style={{ color: "#5b6b84", marginTop: 2 }}>{ev.details}</div>
                          ) : null}
                        </div>
                      ))}
                    </div>
                  </div>
                ) : null}
              </div>
            )}
          </aside>
        ) : null}
      </div>
    </div>
  );
}

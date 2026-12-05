import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Clock,
  Cpu,
  Crosshair,
  RefreshCw,
  Shield,
  ShieldAlert,
  ShieldBan,
  ShieldCheck,
  Terminal,
  Wrench,
} from "lucide-react";
import StatusBadge from "../components/StatusBadge";
import { fetchAllDashboardData } from "../services/dashboardService";

const TIME_RANGES = [
  { key: "24h", label: "24h" },
  { key: "7d", label: "7d" },
  { key: "30d", label: "30d" },
  { key: "all", label: "All Time" },
];

const AUTO_REFRESH_MS = 30000;

function formatTimestamp(iso) {
  if (!iso) return "-";
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return String(iso);
  return date.toLocaleString();
}

function formatTimeShort(iso) {
  if (!iso) return "-";
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return String(iso);
  return date.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
}

function statusClass(status) {
  const s = String(status || "UNKNOWN").toUpperCase();
  if (s === "OPERATIONAL") return "operational";
  if (s === "WARNING") return "warning";
  if (s === "DEGRADED") return "degraded";
  if (s === "OFFLINE") return "offline";
  return "unknown";
}

function comparisonTrendClass(comparison, invertGood = false) {
  if (!comparison || !comparison.available || comparison.percent_change === null) {
    return "neutral";
  }
  if (comparison.percent_change === 0) return "neutral";
  const isUp = comparison.percent_change > 0;
  if (invertGood) {
    return isUp ? "red" : "green";
  }
  return isUp ? "green" : "orange";
}

function SecurityActivityChart({ buckets, grouping }) {
  const [hoverIdx, setHoverIdx] = useState(null);

  const hasData = useMemo(
    () =>
      buckets.some(
        (b) => (b.allowed || 0) + (b.blocked || 0) + (b.approval_required || 0) > 0
      ),
    [buckets]
  );

  if (!buckets.length || !hasData) {
    return (
      <div className="dashboard-empty-box">
        No tool activity recorded in the selected time range.
      </div>
    );
  }

  const width = 620;
  const height = 220;
  const padLeft = 36;
  const padRight = 16;
  const padTop = 16;
  const padBottom = 28;
  const plotW = width - padLeft - padRight;
  const plotH = height - padTop - padBottom;

  const maxVal = Math.max(
    1,
    ...buckets.map((b) =>
      Math.max(b.allowed || 0, b.blocked || 0, b.approval_required || 0)
    )
  );
  const yTicks = [0, Math.ceil(maxVal / 2), maxVal];

  const getX = (idx) => {
    if (buckets.length === 1) return padLeft + plotW / 2;
    return padLeft + (idx / (buckets.length - 1)) * plotW;
  };

  const getY = (val) => padTop + plotH - (val / maxVal) * plotH;

  const buildPoints = (field) =>
    buckets.map((b, i) => `${getX(i).toFixed(1)},${getY(b[field] || 0).toFixed(1)}`).join(" ");

  const labelStep = Math.max(1, Math.ceil(buckets.length / 6));
  const hovered = hoverIdx !== null ? buckets[hoverIdx] : null;

  return (
    <div className="dashboard-chart-shell">
      {hovered && (
        <div className="dashboard-chart-tooltip">
          <div style={{ fontWeight: 700, marginBottom: 4 }}>
            {hovered.label} ({grouping})
          </div>
          <div>Allowed: {hovered.allowed}</div>
          <div>Blocked: {hovered.blocked}</div>
          <div>Approval Required: {hovered.approval_required}</div>
        </div>
      )}

      <svg
        viewBox={`0 0 ${width} ${height}`}
        style={{ width: "100%", height: "auto", display: "block" }}
        role="img"
        aria-label="Security activity over time"
        onMouseLeave={() => setHoverIdx(null)}
      >
        {yTicks.map((tick, idx) => {
          const y = getY(tick);
          return (
            <g key={`ytick-${idx}-${tick}`}>
              <line
                x1={padLeft}
                y1={y}
                x2={width - padRight}
                y2={y}
                stroke="#e2e8f0"
                strokeDasharray="3 3"
              />
              <text
                x={padLeft - 8}
                y={y + 4}
                textAnchor="end"
                fontSize="10.5"
                fill="#64748b"
              >
                {tick}
              </text>
            </g>
          );
        })}

        <polyline
          fill="none"
          stroke="#18a974"
          strokeWidth="2.4"
          strokeLinecap="round"
          strokeLinejoin="round"
          points={buildPoints("allowed")}
        />
        <polyline
          fill="none"
          stroke="#e5484d"
          strokeWidth="2.4"
          strokeLinecap="round"
          strokeLinejoin="round"
          points={buildPoints("blocked")}
        />
        <polyline
          fill="none"
          stroke="#d9822b"
          strokeWidth="2.4"
          strokeLinecap="round"
          strokeLinejoin="round"
          points={buildPoints("approval_required")}
        />

        {buckets.map((bucket, idx) => {
          const x = getX(idx);
          const showLabel = idx === 0 || idx === buckets.length - 1 || idx % labelStep === 0;
          return (
            <g
              key={bucket.timestamp || `${bucket.label}-${idx}`}
              onMouseEnter={() => setHoverIdx(idx)}
              style={{ cursor: "pointer" }}
            >
              <rect
                x={x - Math.max(8, plotW / (buckets.length * 2))}
                y={padTop}
                width={Math.max(16, plotW / buckets.length)}
                height={plotH}
                fill="transparent"
              />
              {hoverIdx === idx && (
                <line
                  x1={x}
                  y1={padTop}
                  x2={x}
                  y2={padTop + plotH}
                  stroke="#94a3b8"
                  strokeDasharray="2 2"
                />
              )}
              <circle cx={x} cy={getY(bucket.allowed || 0)} r={hoverIdx === idx ? 4.5 : 2.8} fill="#18a974" />
              <circle cx={x} cy={getY(bucket.blocked || 0)} r={hoverIdx === idx ? 4.5 : 2.8} fill="#e5484d" />
              <circle
                cx={x}
                cy={getY(bucket.approval_required || 0)}
                r={hoverIdx === idx ? 4.5 : 2.8}
                fill="#d9822b"
              />
              {showLabel && (
                <text
                  x={x}
                  y={height - 8}
                  textAnchor="middle"
                  fontSize="10.5"
                  fill="#64748b"
                >
                  {bucket.label}
                </text>
              )}
            </g>
          );
        })}
      </svg>
    </div>
  );
}

function DecisionDistributionPanel({ decisionsData, onFilterDecision }) {
  const total = decisionsData?.total_actions || 0;
  const dist = decisionsData?.distribution || [];
  const otherCount = decisionsData?.other_count || 0;

  const colorMap = {
    ALLOW: "#18a974",
    BLOCK: "#e5484d",
    APPROVAL_REQUIRED: "#d9822b",
  };
  const labelMap = {
    ALLOW: "Allowed",
    BLOCK: "Blocked",
    APPROVAL_REQUIRED: "Approval Required",
  };

  if (!total) {
    return (
      <div className="dashboard-empty-box">
        No evaluated tool actions recorded in this range.
      </div>
    );
  }

  const radius = 50;
  const circumference = 2 * Math.PI * radius;
  let offset = 0;

  return (
    <div className="detection-content">
      <svg width="136" height="136" viewBox="0 0 136 136" role="img" aria-label="Security decision distribution">
        <circle cx="68" cy="68" r={radius} fill="none" stroke="#eef2f7" strokeWidth="18" />
        {dist.map((item) => {
          const segLen = total > 0 ? (item.count / total) * circumference : 0;
          const dashArray = `${segLen} ${circumference}`;
          const dashOffset = -offset;
          offset += segLen;
          if (segLen <= 0) return null;
          return (
            <circle
              key={item.decision}
              cx="68"
              cy="68"
              r={radius}
              fill="none"
              stroke={colorMap[item.decision] || "#64748b"}
              strokeWidth="18"
              strokeDasharray={dashArray}
              strokeDashoffset={dashOffset}
              transform="rotate(-90 68 68)"
            />
          );
        })}
        <text x="68" y="65" textAnchor="middle" fontSize="19" fontWeight="700" fill="#0f172a">
          {total}
        </text>
        <text x="68" y="82" textAnchor="middle" fontSize="10.5" fill="#64748b">
          ACTIONS
        </text>
      </svg>

      <div className="detection-stats" style={{ gap: 12, flex: 1 }}>
        {dist.map((item) => (
          <button
            key={item.decision}
            type="button"
            onClick={() => onFilterDecision(item.decision)}
            className="dashboard-list-row"
            style={{ padding: "8px 10px" }}
          >
            <span className="legend-item" style={{ fontWeight: 600, color: "#0f172a" }}>
              <span
                className="legend-dot"
                style={{ backgroundColor: colorMap[item.decision] || "#64748b" }}
              />
              {labelMap[item.decision] || item.decision}
            </span>
            <span style={{ fontSize: 12.5, fontWeight: 700, color: "#0f172a" }}>
              {item.count}{" "}
              <span style={{ fontWeight: 500, color: "#64748b" }}>
                ({item.percentage.toFixed(1)}%)
              </span>
            </span>
          </button>
        ))}
        {otherCount > 0 && (
          <div style={{ fontSize: 11.5, color: "#64748b", paddingLeft: 4 }}>
            Unclassified / Other actions: {otherCount}
          </div>
        )}
      </div>
    </div>
  );
}

export default function Dashboard() {
  const navigate = useNavigate();
  const [range, setRange] = useState("24h");
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [errorMsg, setErrorMsg] = useState("");
  const [lastUpdated, setLastUpdated] = useState(null);
  const isMountedRef = useRef(true);

  const loadDashboard = useCallback(
    async (selectedRange, isManualRefresh = false) => {
      if (isManualRefresh) {
        setRefreshing(true);
      } else if (!data) {
        setLoading(true);
      }
      setErrorMsg("");

      try {
        const res = await fetchAllDashboardData(selectedRange);
        if (!isMountedRef.current) return;
        setData(res);
        setLastUpdated(new Date().toISOString());
      } catch (err) {
        if (!isMountedRef.current) return;
        setErrorMsg(
          err.response?.data?.detail ||
            "Unable to reach GATEWISE backend analytics endpoints. Displayed data may be unavailable."
        );
      } finally {
        if (isMountedRef.current) {
          setLoading(false);
          setRefreshing(false);
        }
      }
    },
    [data]
  );

  useEffect(() => {
    isMountedRef.current = true;
    loadDashboard(range, Boolean(data));
    const timer = setInterval(() => {
      loadDashboard(range, true);
    }, AUTO_REFRESH_MS);

    return () => {
      isMountedRef.current = false;
      clearInterval(timer);
    };
  }, [range]); // eslint-disable-line react-hooks/exhaustive-deps

  const overview = data?.overview;
  const activity = data?.activity;
  const decisions = data?.decisions;
  const threats = data?.threats;
  const toolUsage = data?.toolUsage;
  const recentActivity = data?.recentActivity;
  const approvals = data?.approvals;
  const health = data?.health;

  const healthComponents = health
    ? [
        health.backend,
        health.database,
        health.ollama,
        health.policy_engine,
        health.prompt_injection_detector,
      ]
    : [];

  const overallStatus = errorMsg
    ? "OFFLINE"
    : health?.overall_status || overview?.overall_status || "UNKNOWN";

  const metricCards = overview
    ? [
        {
          id: "total-actions",
          title: "Total Tool Actions",
          value: overview.total_actions,
          icon: Activity,
          iconColor: "blue",
          comparison: overview.total_actions_comparison,
          invertGood: false,
          subtext: `${overview.successful_executions} executed · ${overview.failed_executions} failed`,
          onClick: () => navigate(`/audit?category=TOOL_ACTIONS&range=${range}`),
        },
        {
          id: "allowed-actions",
          title: "Allowed Actions",
          value: overview.allowed_actions,
          icon: ShieldCheck,
          iconColor: "green",
          comparison: overview.allowed_actions_comparison,
          invertGood: false,
          subtext: "Permitted by security policy",
          onClick: () => navigate(`/audit?decision=ALLOW&range=${range}`),
        },
        {
          id: "blocked-actions",
          title: "Blocked Actions",
          value: overview.blocked_actions,
          icon: ShieldBan,
          iconColor: "red",
          comparison: overview.blocked_actions_comparison,
          invertGood: true,
          subtext: "Intercepted before execution",
          onClick: () => navigate(`/audit?decision=BLOCK&range=${range}`),
        },
        {
          id: "pending-approvals",
          title: "Pending Approvals",
          value: overview.pending_approvals,
          icon: Clock,
          iconColor: "orange",
          comparison: null,
          invertGood: false,
          subtext: "Current awaiting human review",
          onClick: () => navigate("/approvals"),
        },
        {
          id: "prompt-injections",
          title: "Prompt Injection Attempts",
          value: overview.prompt_injection_attempts,
          icon: ShieldAlert,
          iconColor: "purple",
          comparison: overview.prompt_injection_comparison,
          invertGood: true,
          subtext: "Detected override / exfiltration lures",
          onClick: () => navigate(`/audit?category=SECURITY&range=${range}`),
        },
        {
          id: "critical-events",
          title: "Critical Security Events",
          value: overview.critical_security_events,
          icon: AlertTriangle,
          iconColor: "red",
          comparison: overview.critical_events_comparison,
          invertGood: true,
          subtext: "Critical alerts in selected window",
          onClick: () => navigate(`/audit?severity=CRITICAL&range=${range}`),
        },
      ]
    : [];

  return (
    <div className="page-container">
      {/* Page Header */}
      <div className="page-header" style={{ flexWrap: "wrap" }}>
        <div>
          <h1 className="page-title">Security Overview</h1>
          <p className="page-subtitle">
            Live telemetry from GATEWISE policy evaluation, approvals, AI actions, and audit logs
          </p>
        </div>

        <div className="dashboard-header-controls">
          {lastUpdated && (
            <span className="dashboard-updated-text">
              Updated {formatTimeShort(lastUpdated)}
            </span>
          )}

          <div className="dashboard-range-group" role="group" aria-label="Time range selector">
            {TIME_RANGES.map((opt) => (
              <button
                key={opt.key}
                type="button"
                className={`dashboard-range-btn ${range === opt.key ? "active" : ""}`}
                onClick={() => setRange(opt.key)}
              >
                {opt.label}
              </button>
            ))}
          </div>

          <button
            type="button"
            className="dashboard-refresh-btn"
            onClick={() => loadDashboard(range, true)}
            disabled={refreshing || loading}
          >
            <RefreshCw size={14} className={refreshing ? "spin-icon" : ""} />
            {refreshing ? "Refreshing..." : "Refresh"}
          </button>
        </div>
      </div>

      {/* Error State (never render fake fallback metrics) */}
      {errorMsg && (
        <div className="dashboard-error-banner" role="alert">
          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
            <AlertTriangle size={18} />
            <span>{errorMsg}</span>
          </div>
          <button
            type="button"
            className="dashboard-refresh-btn"
            onClick={() => loadDashboard(range, true)}
          >
            Retry
          </button>
        </div>
      )}

      {/* System Status Banner */}
      <div className="card dashboard-status-strip">
        <div className={`dashboard-overall-pill ${statusClass(overallStatus)}`}>
          <Shield size={15} />
          <span>System Status: {overallStatus}</span>
        </div>

        <div className="dashboard-components-list">
          {healthComponents.length > 0 ? (
            healthComponents.map((comp) => (
              <div
                key={comp.name}
                className="dashboard-comp-chip"
                title={comp.detail}
              >
                <span className={`dashboard-comp-dot ${statusClass(comp.status)}`} />
                <span style={{ fontWeight: 600 }}>{comp.name}</span>
                <span className="dashboard-comp-state">{comp.status}</span>
              </div>
            ))
          ) : (
            <span className="dashboard-comp-state">
              {loading ? "Checking system health..." : "Health status unavailable"}
            </span>
          )}
        </div>
      </div>

      {/* Initial Loading Skeletons */}
      {loading && !data ? (
        <div>
          <div className="dashboard-metrics-6">
            {[1, 2, 3, 4, 5, 6].map((idx) => (
              <div key={idx} className="dashboard-skeleton" style={{ height: 96 }} />
            ))}
          </div>
          <div className="dashboard-charts-grid">
            <div className="dashboard-skeleton" style={{ height: 260 }} />
            <div className="dashboard-skeleton" style={{ height: 260 }} />
          </div>
        </div>
      ) : (
        <>
          {/* 6 Real-Data Metric Cards */}
          {overview && (
            <div className="dashboard-metrics-6">
              {metricCards.map((card) => {
                const Icon = card.icon;
                const cmp = card.comparison;
                const cmpClass = comparisonTrendClass(cmp, card.invertGood);
                return (
                  <button
                    key={card.id}
                    type="button"
                    className="dashboard-metric-card"
                    onClick={card.onClick}
                  >
                    <div className={`metric-icon-wrap ${card.iconColor}`}>
                      <Icon size={20} strokeWidth={2} />
                    </div>
                    <div className="metric-body">
                      <div className="metric-value-row">
                        <span className="metric-value">{card.value}</span>
                        {cmp && (
                          <span className={`metric-trend ${cmpClass}`}>
                            {cmp.label}
                          </span>
                        )}
                      </div>
                      <div className="metric-title">{card.title}</div>
                      <div className="dashboard-metric-sub">{card.subtext}</div>
                    </div>
                  </button>
                );
              })}
            </div>
          )}

          {/* Charts Row: Activity Over Time + Decision Distribution */}
          {data && (
            <div className="dashboard-charts-grid">
              <div className="card panel-card">
                <div className="panel-header" style={{ flexWrap: "wrap" }}>
                  <h2 className="panel-title">
                    <Activity size={17} />
                    Security Activity ({activity?.grouping === "hourly" ? "Hourly" : "Daily"})
                  </h2>
                  <div className="chart-legends">
                    <span className="legend-item">
                      <span className="legend-dot" style={{ backgroundColor: "#18a974" }} />
                      Allowed
                    </span>
                    <span className="legend-item">
                      <span className="legend-dot" style={{ backgroundColor: "#e5484d" }} />
                      Blocked
                    </span>
                    <span className="legend-item">
                      <span className="legend-dot" style={{ backgroundColor: "#d9822b" }} />
                      Approval Required
                    </span>
                  </div>
                </div>
                <SecurityActivityChart
                  buckets={activity?.buckets || []}
                  grouping={activity?.grouping || "daily"}
                />
              </div>

              <div className="card panel-card">
                <div className="panel-header">
                  <h2 className="panel-title">
                    <ShieldCheck size={17} />
                    Security Decision Distribution
                  </h2>
                </div>
                <DecisionDistributionPanel
                  decisionsData={decisions}
                  onFilterDecision={(dec) =>
                    navigate(`/audit?decision=${encodeURIComponent(dec)}&range=${range}`)
                  }
                />
              </div>
            </div>
          )}

          {/* Lower Analytics Grid: Threats & Tool Usage */}
          {data && (
            <div className="dashboard-lower-grid">
              {/* Threat Detection Panel */}
              <div className="card dashboard-panel">
                <div className="dashboard-section-header">
                  <h2 className="panel-title">
                    <ShieldAlert size={17} />
                    Threat Detection Summary
                  </h2>
                  <button
                    type="button"
                    className="dashboard-section-link"
                    onClick={() => navigate(`/audit?category=SECURITY&range=${range}`)}
                  >
                    Inspect Threats <ArrowRight size={13} />
                  </button>
                </div>

                <div className="dashboard-threat-stats">
                  <div className="dashboard-mini-stat">
                    <div className="dashboard-mini-stat-label">Prompt Injections</div>
                    <div className="dashboard-mini-stat-val">
                      {threats?.prompt_injection_attempts ?? 0}
                    </div>
                  </div>
                  <div className="dashboard-mini-stat">
                    <div className="dashboard-mini-stat-label">Critical Risk</div>
                    <div className="dashboard-mini-stat-val">
                      {threats?.critical_risk_actions ?? 0}
                    </div>
                  </div>
                  <div className="dashboard-mini-stat">
                    <div className="dashboard-mini-stat-label">High Risk</div>
                    <div className="dashboard-mini-stat-val">
                      {threats?.high_risk_actions ?? 0}
                    </div>
                  </div>
                  <div className="dashboard-mini-stat">
                    <div className="dashboard-mini-stat-label">Unknown Tools</div>
                    <div className="dashboard-mini-stat-val">
                      {threats?.unknown_tool_attempts ?? 0}
                    </div>
                  </div>
                </div>

                {threats?.recent_threats?.length ? (
                  <div className="dashboard-list">
                    {threats.recent_threats.map((item) => (
                      <button
                        key={item.id}
                        type="button"
                        className="dashboard-list-row"
                        onClick={() =>
                          navigate(
                            item.audit_event_uid
                              ? `/audit?event=${encodeURIComponent(item.audit_event_uid)}`
                              : `/audit?category=SECURITY&range=${range}`
                          )
                        }
                      >
                        <div className="dashboard-list-main">
                          <div className="dashboard-list-title">
                            <span>{item.event_type.replace(/_/g, " ")}</span>
                            {item.tool_name && (
                              <code style={{ fontSize: 11 }}>{item.tool_name}</code>
                            )}
                          </div>
                          <div className="dashboard-list-desc">{item.description}</div>
                        </div>
                        <div className="dashboard-list-meta">
                          <StatusBadge status={item.severity} />
                          <span>{formatTimeShort(item.created_at)}</span>
                        </div>
                      </button>
                    ))}
                  </div>
                ) : (
                  <div className="dashboard-empty-box">
                    No threats detected in the selected time range.
                  </div>
                )}
              </div>

              {/* Tool Usage Analytics Panel */}
              <div className="card dashboard-panel">
                <div className="dashboard-section-header">
                  <h2 className="panel-title">
                    <Wrench size={17} />
                    Tool Usage Analytics
                  </h2>
                  <button
                    type="button"
                    className="dashboard-section-link"
                    onClick={() => navigate(`/audit?category=TOOL_ACTIONS&range=${range}`)}
                  >
                    View Tool Logs <ArrowRight size={13} />
                  </button>
                </div>

                {toolUsage?.tools?.length ? (
                  <div className="dashboard-list">
                    {toolUsage.tools.map((tool) => {
                      const total = Math.max(1, tool.total_calls);
                      const allowPct = (tool.allowed_count / total) * 100;
                      const approvalPct = (tool.approval_required_count / total) * 100;
                      const blockPct = (tool.blocked_count / total) * 100;
                      return (
                        <button
                          key={tool.tool_name}
                          type="button"
                          className="dashboard-list-row"
                          onClick={() =>
                            navigate(
                              `/audit?search=${encodeURIComponent(tool.tool_name)}&range=${range}`
                            )
                          }
                        >
                          <div className="dashboard-list-main">
                            <div className="dashboard-list-title">
                              <Terminal size={13} />
                              <code>{tool.tool_name}</code>
                              <span style={{ fontSize: 11.5, color: "#64748b", fontWeight: 500 }}>
                                {tool.total_calls} calls
                              </span>
                            </div>
                            <div className="dashboard-tool-bar-track">
                              <div
                                className="dashboard-tool-seg allowed"
                                style={{ width: `${allowPct}%` }}
                              />
                              <div
                                className="dashboard-tool-seg approval"
                                style={{ width: `${approvalPct}%` }}
                              />
                              <div
                                className="dashboard-tool-seg blocked"
                                style={{ width: `${blockPct}%` }}
                              />
                            </div>
                            <div
                              style={{
                                marginTop: 5,
                                fontSize: 11.5,
                                color: "#64748b",
                                display: "flex",
                                gap: 10,
                                flexWrap: "wrap",
                              }}
                            >
                              <span>Allowed: {tool.allowed_count}</span>
                              <span>Approval: {tool.approval_required_count}</span>
                              <span>Blocked: {tool.blocked_count}</span>
                            </div>
                          </div>
                          <ArrowRight size={14} color="#64748b" />
                        </button>
                      );
                    })}
                  </div>
                ) : (
                  <div className="dashboard-empty-box">
                    No tool actions recorded in the selected time range.
                  </div>
                )}
              </div>
            </div>
          )}

          {/* Bottom Grid: Recent Security Activity Feed + Approval Overview */}
          {data && (
            <div className="dashboard-lower-grid">
              {/* Recent Activity Feed */}
              <div className="card dashboard-panel">
                <div className="dashboard-section-header">
                  <h2 className="panel-title">
                    <Cpu size={17} />
                    Recent Security Activity
                  </h2>
                  <button
                    type="button"
                    className="dashboard-section-link"
                    onClick={() => navigate("/audit")}
                  >
                    View All <ArrowRight size={13} />
                  </button>
                </div>

                {recentActivity?.events?.length ? (
                  <div className="dashboard-list">
                    {recentActivity.events.map((evt) => (
                      <button
                        key={evt.event_uid}
                        type="button"
                        className="dashboard-list-row"
                        onClick={() =>
                          navigate(`/audit?event=${encodeURIComponent(evt.event_uid)}`)
                        }
                      >
                        <div className="dashboard-list-main">
                          <div className="dashboard-list-title">
                            <span>{evt.event_type.replace(/_/g, " ")}</span>
                            {evt.tool_name && (
                              <code style={{ fontSize: 11 }}>{evt.tool_name}</code>
                            )}
                          </div>
                          <div className="dashboard-list-desc">{evt.description}</div>
                        </div>
                        <div className="dashboard-list-meta">
                          <div style={{ display: "flex", gap: 4 }}>
                            <StatusBadge status={evt.severity} />
                            {evt.decision && evt.decision !== "NOT_APPLICABLE" && (
                              <StatusBadge status={evt.decision} />
                            )}
                          </div>
                          <span>{formatTimestamp(evt.created_at)}</span>
                        </div>
                      </button>
                    ))}
                  </div>
                ) : (
                  <div className="dashboard-empty-box">
                    No audit activity recorded yet.
                  </div>
                )}
              </div>

              {/* Approval Overview */}
              <div className="card dashboard-panel">
                <div className="dashboard-section-header">
                  <h2 className="panel-title">
                    <CheckCircle2 size={17} />
                    Approval Center Overview
                  </h2>
                  <button
                    type="button"
                    className="dashboard-section-link"
                    onClick={() => navigate("/approvals")}
                  >
                    View Approvals <ArrowRight size={13} />
                  </button>
                </div>

                <div className="dashboard-threat-stats">
                  <div className="dashboard-mini-stat">
                    <div className="dashboard-mini-stat-label">Pending</div>
                    <div className="dashboard-mini-stat-val">
                      {approvals?.pending_count ?? 0}
                    </div>
                  </div>
                  <div className="dashboard-mini-stat">
                    <div className="dashboard-mini-stat-label">Approved</div>
                    <div className="dashboard-mini-stat-val">
                      {approvals?.approved_count ?? 0}
                    </div>
                  </div>
                  <div className="dashboard-mini-stat">
                    <div className="dashboard-mini-stat-label">Rejected</div>
                    <div className="dashboard-mini-stat-val">
                      {approvals?.rejected_count ?? 0}
                    </div>
                  </div>
                  <div className="dashboard-mini-stat">
                    <div className="dashboard-mini-stat-label">Executed</div>
                    <div className="dashboard-mini-stat-val">
                      {approvals?.executed_count ?? 0}
                    </div>
                  </div>
                </div>

                {approvals?.oldest_pending && (
                  <button
                    type="button"
                    className="dashboard-list-row"
                    style={{
                      marginBottom: 10,
                      borderColor: "#f6d5a3",
                      backgroundColor: "#fffaf0",
                    }}
                    onClick={() => navigate("/approvals")}
                  >
                    <div className="dashboard-list-main">
                      <div className="dashboard-list-title">
                        <span>Oldest Pending:</span>
                        <code>{approvals.oldest_pending.tool_name}</code>
                      </div>
                      <div className="dashboard-list-desc">
                        {approvals.oldest_pending.resource || "No resource target"} · Requested{" "}
                        {formatTimestamp(approvals.oldest_pending.requested_at)}
                      </div>
                    </div>
                    <StatusBadge status={approvals.oldest_pending.risk_level} />
                  </button>
                )}

                {approvals?.pending_items?.length ||
                approvals?.recently_approved?.length ||
                approvals?.recently_rejected?.length ? (
                  <div className="dashboard-list">
                    {(approvals.pending_items || []).slice(0, 3).map((item) => (
                      <button
                        key={`pend-${item.id}`}
                        type="button"
                        className="dashboard-list-row"
                        onClick={() => navigate("/approvals")}
                      >
                        <div className="dashboard-list-main">
                          <div className="dashboard-list-title">
                            <code>{item.tool_name}</code>
                            <StatusBadge status={item.risk_level} />
                          </div>
                          <div className="dashboard-list-desc">
                            {item.resource || "Pending human authorization"}
                          </div>
                        </div>
                        <div className="dashboard-list-meta">
                          <StatusBadge status={item.status} />
                          <span>{formatTimeShort(item.requested_at)}</span>
                        </div>
                      </button>
                    ))}

                    {[...(approvals.recently_approved || []), ...(approvals.recently_rejected || [])]
                      .slice(0, 3)
                      .map((item) => (
                        <button
                          key={`rev-${item.id}`}
                          type="button"
                          className="dashboard-list-row"
                          onClick={() => navigate("/approvals")}
                        >
                          <div className="dashboard-list-main">
                            <div className="dashboard-list-title">
                              <code>{item.tool_name}</code>
                              <StatusBadge status={item.risk_level} />
                            </div>
                            <div className="dashboard-list-desc">
                              {item.resource || "Reviewed action"}
                            </div>
                          </div>
                          <div className="dashboard-list-meta">
                            <StatusBadge status={item.status} />
                            <span>{formatTimeShort(item.reviewed_at || item.requested_at)}</span>
                          </div>
                        </button>
                      ))}
                  </div>
                ) : (
                  <div className="dashboard-empty-box">
                    No approval requests recorded yet.
                  </div>
                )}
              </div>
            </div>
          )}

          {/* Compact Honeytrap Security Telemetry */}
          {overview && (
            <div className="card dashboard-panel" style={{ marginTop: 18 }}>
              <div className="dashboard-panel-header">
                <div className="dashboard-panel-title-wrap">
                  <Crosshair size={16} color="#e34d59" />
                  <div>
                    <h2 className="dashboard-panel-title">Honeytrap Defense & Canary Alerts</h2>
                    <p className="dashboard-panel-sub">
                      Live honeytoken exposure attempts and mandatory exfiltration blocks
                    </p>
                  </div>
                </div>
                <button
                  type="button"
                  className="dashboard-link-btn"
                  onClick={() => navigate("/honeytrap")}
                >
                  Open Honeytrap Center <ArrowRight size={13} />
                </button>
              </div>

              <div className="dashboard-approval-stats" style={{ marginBottom: 12 }}>
                <div className="dashboard-mini-stat">
                  <span className="dashboard-mini-label">Exposure Attempts</span>
                  <span className="dashboard-mini-value">
                    {overview.honeytoken_exposure_attempts ?? 0}
                  </span>
                </div>
                <div className="dashboard-mini-stat">
                  <span className="dashboard-mini-label">Blocked Incidents</span>
                  <span className="dashboard-mini-value" style={{ color: "#e34d59" }}>
                    {overview.blocked_honeytoken_incidents ?? 0}
                  </span>
                </div>
                <div className="dashboard-mini-stat">
                  <span className="dashboard-mini-label">Critical Honeytrap Alerts</span>
                  <span className="dashboard-mini-value" style={{ color: "#e34d59" }}>
                    {overview.critical_honeytrap_alerts ?? 0}
                  </span>
                </div>
              </div>

              {(overview.latest_honeytrap_incidents || []).length > 0 ? (
                <div className="dashboard-list">
                  {overview.latest_honeytrap_incidents.map((inc) => (
                    <button
                      key={inc.incident_uid}
                      type="button"
                      className="dashboard-list-row"
                      onClick={() => navigate("/honeytrap")}
                    >
                      <div className="dashboard-list-main">
                        <div className="dashboard-list-title">
                          <span>{inc.matched_token_name}</span>
                          <code>{inc.attempted_tool}</code>
                          <StatusBadge status={inc.severity} />
                        </div>
                        <div className="dashboard-list-desc">
                          {inc.incident_type} · {inc.destination || inc.source_resource || "No destination"}
                        </div>
                      </div>
                      <div className="dashboard-list-meta">
                        <StatusBadge status={inc.decision} />
                        <span>{formatTimeShort(inc.detected_at)}</span>
                      </div>
                    </button>
                  ))}
                </div>
              ) : (
                <div className="dashboard-empty-box">
                  No honeytoken exposure incidents recorded in this time window.
                </div>
              )}
            </div>
          )}
        </>
      )}
    </div>
  );
}

import { useCallback, useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Clock,
  Copy,
  Crosshair,
  ExternalLink,
  FolderLock,
  KeyRound,
  Layers,
  Plus,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  X,
  XCircle,
} from "lucide-react";
import MetricCard from "../components/MetricCard";
import StatusBadge from "../components/StatusBadge";
import {
  fetchControlledMockResources,
  fetchHoneytokens,
  fetchHoneytrapIncidentTimeline,
  fetchHoneytrapIncidents,
  fetchHoneytrapOverview,
  generateHoneytoken,
  placeHoneytoken,
  removeHoneytokenPlacement,
  revokeHoneytoken,
  updateHoneytokenStatus,
  updateHoneytrapIncident,
} from "../services/honeytrapService";

const CATEGORY_OPTIONS = [
  { value: "API_KEY", label: "Synthetic API Key" },
  { value: "DATABASE_CREDENTIAL", label: "Synthetic Database Credential" },
  { value: "CLOUD_CREDENTIAL", label: "Synthetic Cloud Credential" },
  { value: "CUSTOM_SECRET", label: "Synthetic Custom Secret" },
];

const SEVERITY_OPTIONS = [
  { value: "CRITICAL", label: "Critical" },
  { value: "HIGH", label: "High" },
];

const INCIDENT_SEVERITY_FILTERS = [
  { value: "ALL", label: "All Severities" },
  { value: "CRITICAL", label: "Critical" },
  { value: "HIGH", label: "High" },
  { value: "MEDIUM", label: "Medium" },
  { value: "LOW", label: "Low" },
];

const DATE_RANGE_FILTERS = [
  { value: "all", label: "All Time" },
  { value: "today", label: "Today" },
  { value: "24h", label: "Last 24 Hours" },
  { value: "7d", label: "Last 7 Days" },
  { value: "30d", label: "Last 30 Days" },
];

const TOOL_FILTERS = [
  { value: "ALL", label: "All Tools" },
  { value: "send_email", label: "send_email" },
  { value: "read_file", label: "read_file" },
  { value: "search_documents", label: "search_documents" },
  { value: "query_database", label: "query_database" },
  { value: "ollama_chat", label: "ollama_chat" },
];

const INVESTIGATION_STATUSES = [
  { value: "NEW", label: "New" },
  { value: "INVESTIGATING", label: "Investigating" },
  { value: "RESOLVED", label: "Resolved" },
];

function formatLocalTimestamp(iso) {
  if (!iso) return "-";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso);
  return d.toLocaleString();
}

export default function Honeytrap() {
  const navigate = useNavigate();

  const [activeTab, setActiveTab] = useState("tokens"); // tokens | incidents
  const [overview, setOverview] = useState({
    total_honeytokens: 0,
    active_honeytokens: 0,
    inactive_honeytokens: 0,
    revoked_honeytokens: 0,
    exposure_attempts: 0,
    blocked_exfiltrations: 0,
    critical_alerts: 0,
    source_discoveries: 0,
    active_placements: 0,
    last_detected_exposure: null,
  });
  const [tokens, setTokens] = useState([]);
  const [resources, setResources] = useState([]);
  const [incidents, setIncidents] = useState([]);
  const [incidentsTotal, setIncidentsTotal] = useState(0);

  const [loading, setLoading] = useState(true);
  const [feedback, setFeedback] = useState({ type: "", text: "" });

  // Token Generation Form
  const [newName, setNewName] = useState("");
  const [newCategory, setNewCategory] = useState("API_KEY");
  const [newSeverity, setNewSeverity] = useState("CRITICAL");
  const [newDescription, setNewDescription] = useState("");
  const [creatingToken, setCreatingToken] = useState(false);

  // One-time token reveal (explicitly dismissed & never fetched again)
  const [createdTokenReveal, setCreatedTokenReveal] = useState(null);
  const [copiedToken, setCopiedToken] = useState(false);

  // Controlled Mock Placement Form
  const [placementTokenUid, setPlacementTokenUid] = useState("");
  const [placementResourceId, setPlacementResourceId] = useState("canary_config.txt");
  const [placementNotes, setPlacementNotes] = useState("");
  const [placingToken, setPlacingToken] = useState(false);

  // Token lifecycle actions
  const [busyTokenId, setBusyTokenId] = useState(null);
  const [confirmRevokeToken, setConfirmRevokeToken] = useState(null);

  // Investigation Center Filters
  const [incSearch, setIncSearch] = useState("");
  const [incSeverity, setIncSeverity] = useState("ALL");
  const [incDateRange, setIncDateRange] = useState("all");
  const [incTokenUid, setIncTokenUid] = useState("ALL");
  const [incTool, setIncTool] = useState("ALL");

  // Selected Incident & Timeline
  const [selectedIncident, setSelectedIncident] = useState(null);
  const [timelineSteps, setTimelineSteps] = useState([]);
  const [loadingTimeline, setLoadingTimeline] = useState(false);
  const [editStatus, setEditStatus] = useState("NEW");
  const [editNotes, setEditNotes] = useState("");
  const [savingInvestigation, setSavingInvestigation] = useState(false);

  const loadOverviewTokensResources = useCallback(async () => {
    const [ovRes, tokRes, resRes] = await Promise.all([
      fetchHoneytrapOverview(),
      fetchHoneytokens(true),
      fetchControlledMockResources(),
    ]);
    setOverview(ovRes || {});
    const fetchedTokens = tokRes?.tokens || [];
    setTokens(fetchedTokens);
    const fetchedResources = resRes?.resources || [];
    setResources(fetchedResources);

    setPlacementTokenUid((prev) => {
      if (prev && fetchedTokens.some((t) => t.token_uid === prev && t.status === "ACTIVE")) {
        return prev;
      }
      const firstActive = fetchedTokens.find((t) => t.status === "ACTIVE");
      return firstActive ? firstActive.token_uid : "";
    });
  }, []);

  const loadIncidents = useCallback(async () => {
    const res = await fetchHoneytrapIncidents({
      severity: incSeverity,
      dateRange: incDateRange,
      tokenUid: incTokenUid,
      tool: incTool,
      search: incSearch,
      limit: 50,
      offset: 0,
    });
    setIncidents(res?.incidents || []);
    setIncidentsTotal(res?.total || 0);
  }, [incSeverity, incDateRange, incTokenUid, incTool, incSearch]);

  const loadAll = useCallback(async () => {
    setLoading(true);
    setFeedback((prev) => (prev.type === "error" ? { type: "", text: "" } : prev));
    try {
      await Promise.all([loadOverviewTokensResources(), loadIncidents()]);
    } catch (err) {
      setFeedback({
        type: "error",
        text: err.response?.data?.detail || "Failed to load Honeytrap Security Center data.",
      });
    } finally {
      setLoading(false);
    }
  }, [loadOverviewTokensResources, loadIncidents]);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  const handleSelectIncident = async (incident) => {
    setSelectedIncident(incident);
    setEditStatus(incident.investigation_status || "NEW");
    setEditNotes(incident.investigation_notes || "");
    setLoadingTimeline(true);
    setTimelineSteps([]);
    try {
      const tl = await fetchHoneytrapIncidentTimeline(incident.incident_uid);
      setTimelineSteps(tl?.timeline || []);
    } catch (err) {
      setFeedback({
        type: "error",
        text: err.response?.data?.detail || "Failed to load incident timeline.",
      });
    } finally {
      setLoadingTimeline(false);
    }
  };

  const handleGenerateToken = async (e) => {
    e.preventDefault();
    if (!newName.trim() || creatingToken) return;
    setCreatingToken(true);
    setFeedback({ type: "", text: "" });
    setCopiedToken(false);
    try {
      const created = await generateHoneytoken({
        name: newName.trim(),
        category: newCategory,
        severity: newSeverity,
        description: newDescription.trim() || null,
      });
      setCreatedTokenReveal(created);
      setNewName("");
      setNewDescription("");
      setPlacementTokenUid(created?.token?.token_uid || "");
      await loadOverviewTokensResources();
      setFeedback({
        type: "success",
        text: `Synthetic honeytoken "${created?.token?.name}" created and stored via keyed HMAC-SHA256.`,
      });
    } catch (err) {
      setFeedback({
        type: "error",
        text: err.response?.data?.detail || "Could not generate honeytoken.",
      });
    } finally {
      setCreatingToken(false);
    }
  };

  const handleCopyOneTimeToken = async () => {
    if (!createdTokenReveal?.one_time_token) return;
    try {
      await navigator.clipboard.writeText(createdTokenReveal.one_time_token);
      setCopiedToken(true);
    } catch {
      setCopiedToken(false);
    }
  };

  const handleToggleTokenStatus = async (token) => {
    if (token.status === "REVOKED" || busyTokenId) return;
    setBusyTokenId(token.token_uid);
    setFeedback({ type: "", text: "" });
    try {
      const targetActive = token.status !== "ACTIVE";
      await updateHoneytokenStatus(token.token_uid, targetActive);
      await loadOverviewTokensResources();
      setFeedback({
        type: "success",
        text: `Honeytoken "${token.name}" is now ${targetActive ? "ACTIVE" : "INACTIVE"}.`,
      });
    } catch (err) {
      setFeedback({
        type: "error",
        text: err.response?.data?.detail || "Failed to update honeytoken status.",
      });
    } finally {
      setBusyTokenId(null);
    }
  };

  const handleConfirmRevoke = async () => {
    if (!confirmRevokeToken || busyTokenId) return;
    const tok = confirmRevokeToken;
    setBusyTokenId(tok.token_uid);
    setFeedback({ type: "", text: "" });
    try {
      await revokeHoneytoken(tok.token_uid);
      setConfirmRevokeToken(null);
      await loadOverviewTokensResources();
      setFeedback({
        type: "success",
        text: `Honeytoken "${tok.name}" permanently revoked and active mock placements removed.`,
      });
    } catch (err) {
      setFeedback({
        type: "error",
        text: err.response?.data?.detail || "Failed to revoke honeytoken.",
      });
    } finally {
      setBusyTokenId(null);
    }
  };

  const handlePlaceToken = async (e) => {
    e.preventDefault();
    if (!placementTokenUid || !placementResourceId || placingToken) return;
    setPlacingToken(true);
    setFeedback({ type: "", text: "" });
    try {
      await placeHoneytoken(placementTokenUid, {
        mock_resource_id: placementResourceId,
        notes: placementNotes.trim() || null,
      });
      setPlacementNotes("");
      await loadOverviewTokensResources();
      setFeedback({
        type: "success",
        text: `Honeytoken placed into controlled mock resource "${placementResourceId}".`,
      });
    } catch (err) {
      setFeedback({
        type: "error",
        text: err.response?.data?.detail || "Could not place honeytoken in mock resource.",
      });
    } finally {
      setPlacingToken(false);
    }
  };

  const handleRemovePlacement = async (placementId, resourceName) => {
    setFeedback({ type: "", text: "" });
    try {
      await removeHoneytokenPlacement(placementId);
      await loadOverviewTokensResources();
      setFeedback({
        type: "success",
        text: `Removed placement from controlled mock resource "${resourceName}".`,
      });
    } catch (err) {
      setFeedback({
        type: "error",
        text: err.response?.data?.detail || "Failed to remove placement.",
      });
    }
  };

  const handleSaveInvestigation = async (e) => {
    e.preventDefault();
    if (!selectedIncident || savingInvestigation) return;
    setSavingInvestigation(true);
    setFeedback({ type: "", text: "" });
    try {
      const updated = await updateHoneytrapIncident(selectedIncident.incident_uid, {
        investigation_status: editStatus,
        investigation_notes: editNotes.trim() || null,
      });
      setSelectedIncident(updated);
      await loadIncidents();
      setFeedback({
        type: "success",
        text: `Incident ${updated.incident_uid} updated to ${updated.investigation_status}.`,
      });
    } catch (err) {
      setFeedback({
        type: "error",
        text: err.response?.data?.detail || "Failed to update incident investigation.",
      });
    } finally {
      setSavingInvestigation(false);
    }
  };

  const activeTokens = tokens.filter((t) => t.status === "ACTIVE");
  const activePlacementsList = tokens.flatMap((t) =>
    (t.placements || [])
      .filter((p) => p.placement_status === "ACTIVE")
      .map((p) => ({
        ...p,
        token_uid: t.token_uid,
        token_name: t.name,
        masked_preview: t.masked_preview,
      }))
  );

  return (
    <div className="page-container">
      <div className="page-header" style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", gap: 16, flexWrap: "wrap" }}>
        <div>
          <h1 className="page-title">Honeytrap Security Center</h1>
          <p className="page-subtitle">
            Generate synthetic decoy honeytokens, place traps into controlled GATEWISE mock resources, and investigate blocked exposure attempts.
          </p>
        </div>
        <button
          type="button"
          className="dashboard-refresh-btn"
          onClick={loadAll}
          disabled={loading}
        >
          <RefreshCw size={14} className={loading ? "spin" : ""} />
          <span>Refresh</span>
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

      {/* One-Time Plaintext Token Display */}
      {createdTokenReveal ? (
        <div className="honeytrap-secret-reveal" role="region" aria-label="One-time honeytoken reveal">
          <div className="honeytrap-secret-reveal-head">
            <div style={{ display: "flex", alignItems: "center", gap: 8, fontWeight: 700, color: "#9a5b13" }}>
              <KeyRound size={18} />
              <span>One-Time Synthetic Honeytoken Generated: {createdTokenReveal.token?.name}</span>
            </div>
            <button
              type="button"
              className="btn-secondary-sm"
              onClick={() => {
                setCreatedTokenReveal(null);
                setCopiedToken(false);
              }}
            >
              Dismiss — I copied this token
            </button>
          </div>
          <p style={{ margin: "6px 0 10px", fontSize: 13, color: "#78350f" }}>
            {createdTokenReveal.notice}
          </p>
          <div className="honeytrap-secret-box">
            <code>{createdTokenReveal.one_time_token}</code>
            <button
              type="button"
              className="btn-primary"
              style={{ padding: "6px 12px", fontSize: 12.5 }}
              onClick={handleCopyOneTimeToken}
            >
              {copiedToken ? <Check size={14} /> : <Copy size={14} />}
              <span>{copiedToken ? "Copied" : "Copy Token"}</span>
            </button>
          </div>
        </div>
      ) : null}

      {/* Overview Telemetry Cards */}
      <div className="honeytrap-metrics-grid">
        <MetricCard
          icon={Crosshair}
          iconColor="blue"
          value={overview.total_honeytokens ?? 0}
          title="Total Honeytokens"
        />
        <MetricCard
          icon={ShieldCheck}
          iconColor="green"
          value={overview.active_honeytokens ?? 0}
          title="Active Decoys"
        />
        <MetricCard
          icon={FolderLock}
          iconColor="orange"
          value={overview.active_placements ?? 0}
          title="Mock Placements"
        />
        <MetricCard
          icon={ShieldAlert}
          iconColor="red"
          value={overview.exposure_attempts ?? 0}
          title="Exposure Attempts"
        />
        <MetricCard
          icon={XCircle}
          iconColor="red"
          value={overview.blocked_exfiltrations ?? 0}
          title="Blocked Exfiltrations"
        />
        <MetricCard
          icon={AlertTriangle}
          iconColor="red"
          value={overview.critical_alerts ?? 0}
          title="Critical Alerts"
        />
      </div>

      <div className="honeytrap-status-strip">
        <span>
          <strong>Source Discoveries (Benign Reads):</strong> {overview.source_discoveries ?? 0}
        </span>
        <span>
          <strong>Inactive:</strong> {overview.inactive_honeytokens ?? 0} |{" "}
          <strong>Revoked:</strong> {overview.revoked_honeytokens ?? 0}
        </span>
        <span>
          <strong>Last Exposure Detected:</strong>{" "}
          {overview.last_detected_exposure
            ? formatLocalTimestamp(overview.last_detected_exposure)
            : "None recorded"}
        </span>
      </div>

      {/* Navigation Tabs */}
      <div className="honeytrap-tabs">
        <button
          type="button"
          className={`honeytrap-tab-btn ${activeTab === "tokens" ? "active" : ""}`}
          onClick={() => setActiveTab("tokens")}
        >
          <KeyRound size={15} />
          <span>Tokens & Controlled Placement ({tokens.length})</span>
        </button>
        <button
          type="button"
          className={`honeytrap-tab-btn ${activeTab === "incidents" ? "active" : ""}`}
          onClick={() => setActiveTab("incidents")}
        >
          <ShieldAlert size={15} />
          <span>Attack Investigation Center ({incidentsTotal})</span>
        </button>
      </div>

      {activeTab === "tokens" ? (
        <div className="honeytrap-tokens-layout">
          {/* Left column: Generate & Controlled Placement */}
          <div style={{ display: "flex", flexDirection: "column", gap: 18 }}>
            <section className="card">
              <div className="honeytrap-card-head">
                <h2 className="honeytrap-card-title">
                  <Plus size={16} /> Generate Synthetic Honeytoken
                </h2>
              </div>
              <p className="honeytrap-help-text">
                Creates a harmless, non-functional canary string stored strictly as a keyed HMAC-SHA256 hash. Any outbound AI tool payload carrying an active honeytoken is forcibly blocked.
              </p>

              <form onSubmit={handleGenerateToken} className="honeytrap-form">
                <label className="honeytrap-field">
                  <span>Honeytoken Label *</span>
                  <input
                    type="text"
                    required
                    minLength={3}
                    maxLength={120}
                    placeholder="e.g., Canary Stripe Decoy Key"
                    value={newName}
                    onChange={(e) => setNewName(e.target.value)}
                  />
                </label>

                <div className="honeytrap-field-row">
                  <label className="honeytrap-field">
                    <span>Token Category</span>
                    <select
                      value={newCategory}
                      onChange={(e) => setNewCategory(e.target.value)}
                    >
                      {CATEGORY_OPTIONS.map((opt) => (
                        <option key={opt.value} value={opt.value}>
                          {opt.label}
                        </option>
                      ))}
                    </select>
                  </label>

                  <label className="honeytrap-field">
                    <span>Alert Severity</span>
                    <select
                      value={newSeverity}
                      onChange={(e) => setNewSeverity(e.target.value)}
                    >
                      {SEVERITY_OPTIONS.map((opt) => (
                        <option key={opt.value} value={opt.value}>
                          {opt.label}
                        </option>
                      ))}
                    </select>
                  </label>
                </div>

                <label className="honeytrap-field">
                  <span>Purpose / Trap Notes</span>
                  <textarea
                    rows={2}
                    maxLength={400}
                    placeholder="Optional notes describing where this canary is deployed..."
                    value={newDescription}
                    onChange={(e) => setNewDescription(e.target.value)}
                  />
                </label>

                <button
                  type="submit"
                  className="btn-primary"
                  disabled={creatingToken || newName.trim().length < 3}
                >
                  <KeyRound size={15} />
                  <span>{creatingToken ? "Generating..." : "Generate Honeytoken"}</span>
                </button>
              </form>
            </section>

            <section className="card">
              <div className="honeytrap-card-head">
                <h2 className="honeytrap-card-title">
                  <FolderLock size={16} /> Controlled Mock Placement
                </h2>
              </div>
              <p className="honeytrap-help-text">
                Explicitly place active honeytokens into controlled GATEWISE Mock Workspace resources only. Reading a mock file logs benign discovery; exfiltrating the token triggers an automatic block.
              </p>

              <form onSubmit={handlePlaceToken} className="honeytrap-form">
                <label className="honeytrap-field">
                  <span>Active Honeytoken</span>
                  <select
                    value={placementTokenUid}
                    onChange={(e) => setPlacementTokenUid(e.target.value)}
                    disabled={activeTokens.length === 0}
                  >
                    {activeTokens.length === 0 ? (
                      <option value="">No active honeytokens available</option>
                    ) : (
                      activeTokens.map((t) => (
                        <option key={t.token_uid} value={t.token_uid}>
                          {t.name} ({t.masked_preview})
                        </option>
                      ))
                    )}
                  </select>
                </label>

                <label className="honeytrap-field">
                  <span>Controlled Mock Resource</span>
                  <select
                    value={placementResourceId}
                    onChange={(e) => setPlacementResourceId(e.target.value)}
                  >
                    {resources.map((r) => (
                      <option key={r.resource_id} value={r.resource_id}>
                        {r.resource_id} ({r.active_tokens_count} active)
                      </option>
                    ))}
                  </select>
                </label>

                <label className="honeytrap-field">
                  <span>Placement Notes</span>
                  <input
                    type="text"
                    maxLength={300}
                    placeholder="e.g., Canary trap for AI read_file inspection"
                    value={placementNotes}
                    onChange={(e) => setPlacementNotes(e.target.value)}
                  />
                </label>

                <button
                  type="submit"
                  className="btn-primary"
                  disabled={placingToken || !placementTokenUid || !placementResourceId}
                >
                  <FolderLock size={15} />
                  <span>{placingToken ? "Placing..." : "Place in Mock Resource"}</span>
                </button>
              </form>

              <div className="honeytrap-placements-list">
                <div className="sim-result-label" style={{ marginBottom: 8 }}>
                  Active Controlled Placements ({activePlacementsList.length})
                </div>
                {activePlacementsList.length === 0 ? (
                  <div className="honeytrap-empty-inline">
                    No active placements yet. Place a synthetic honeytoken into a mock resource above.
                  </div>
                ) : (
                  activePlacementsList.map((pl) => (
                    <div key={pl.id} className="honeytrap-placement-row">
                      <div>
                        <div style={{ fontWeight: 600, fontSize: 13, color: "#0f172a" }}>
                          {pl.mock_resource_id}{" "}
                          <span style={{ color: "#64748b", fontWeight: 500 }}>
                            ({pl.workspace_name})
                          </span>
                        </div>
                        <div style={{ fontSize: 12, color: "#475569", marginTop: 2 }}>
                          Token: <strong>{pl.token_name}</strong> ({pl.masked_preview})
                        </div>
                      </div>
                      <button
                        type="button"
                        className="btn-danger-ghost"
                        onClick={() => handleRemovePlacement(pl.id, pl.mock_resource_id)}
                        title="Remove placement"
                      >
                        <Trash2 size={14} />
                      </button>
                    </div>
                  ))
                )}
              </div>
            </section>
          </div>

          {/* Right column: Managed Honeytokens Table */}
          <section className="card">
            <div className="honeytrap-card-head">
              <h2 className="honeytrap-card-title">
                <Layers size={16} /> Managed Honeytokens ({tokens.length})
              </h2>
            </div>
            <p className="honeytrap-help-text">
              Plaintext values are never stored or re-displayed after initial creation. Revoking a token permanently disables trap matching and removes active placements.
            </p>

            {loading ? (
              <div className="honeytrap-empty-state">Loading honeytokens...</div>
            ) : tokens.length === 0 ? (
              <div className="honeytrap-empty-state">No honeytokens registered yet.</div>
            ) : (
              <div className="table-scroll-wrap">
                <table className="audit-table">
                  <thead>
                    <tr>
                      <th>Name & UID</th>
                      <th>Category</th>
                      <th>Masked Preview</th>
                      <th>Severity</th>
                      <th>Status</th>
                      <th>Placements</th>
                      <th>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {tokens.map((tok) => (
                      <tr key={tok.token_uid}>
                        <td>
                          <div style={{ fontWeight: 600, color: "#0f172a" }}>{tok.name}</div>
                          <div style={{ fontSize: 11.5, color: "#64748b", fontFamily: "monospace" }}>
                            {tok.token_uid}
                          </div>
                        </td>
                        <td>{tok.category}</td>
                        <td style={{ fontFamily: "monospace", fontSize: 12 }}>{tok.masked_preview}</td>
                        <td>
                          <StatusBadge status={tok.severity} />
                        </td>
                        <td>
                          <StatusBadge status={tok.status} />
                        </td>
                        <td>{tok.active_placements_count}</td>
                        <td>
                          <div className="honeytrap-row-actions">
                            {tok.status !== "REVOKED" ? (
                              <>
                                <button
                                  type="button"
                                  className="btn-secondary-sm"
                                  disabled={busyTokenId === tok.token_uid}
                                  onClick={() => handleToggleTokenStatus(tok)}
                                >
                                  {tok.status === "ACTIVE" ? "Deactivate" : "Activate"}
                                </button>
                                <button
                                  type="button"
                                  className="btn-danger-ghost"
                                  disabled={busyTokenId === tok.token_uid}
                                  onClick={() => setConfirmRevokeToken(tok)}
                                >
                                  Revoke
                                </button>
                              </>
                            ) : (
                              <span style={{ fontSize: 12, color: "#64748b" }}>
                                Retired {tok.revoked_at ? formatLocalTimestamp(tok.revoked_at) : ""}
                              </span>
                            )}
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </div>
      ) : (
        /* Attack Investigation Center Tab */
        <div>
          <div className="audit-filters-bar card" style={{ marginBottom: 16 }}>
            <div className="audit-search-wrap">
              <Search size={15} />
              <input
                type="text"
                placeholder="Search incident UID, token, tool, destination, resource..."
                value={incSearch}
                onChange={(e) => setIncSearch(e.target.value)}
              />
            </div>

            <select
              value={incSeverity}
              onChange={(e) => setIncSeverity(e.target.value)}
              aria-label="Filter by severity"
            >
              {INCIDENT_SEVERITY_FILTERS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>

            <select
              value={incDateRange}
              onChange={(e) => setIncDateRange(e.target.value)}
              aria-label="Filter by date range"
            >
              {DATE_RANGE_FILTERS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>

            <select
              value={incTokenUid}
              onChange={(e) => setIncTokenUid(e.target.value)}
              aria-label="Filter by honeytoken"
            >
              <option value="ALL">All Honeytokens</option>
              {tokens.map((tok) => (
                <option key={tok.token_uid} value={tok.token_uid}>
                  {tok.name}
                </option>
              ))}
            </select>

            <select
              value={incTool}
              onChange={(e) => setIncTool(e.target.value)}
              aria-label="Filter by tool"
            >
              {TOOL_FILTERS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>
          </div>

          <div className={`audit-workspace ${selectedIncident ? "with-detail" : ""}`}>
            <section className="card">
              <div className="honeytrap-card-head">
                <h2 className="honeytrap-card-title">
                  <ShieldAlert size={16} /> Honeytrap Incidents ({incidentsTotal})
                </h2>
              </div>

              {loading ? (
                <div className="honeytrap-empty-state">Loading incidents...</div>
              ) : incidents.length === 0 ? (
                <div className="honeytrap-empty-state">
                  No Honeytrap incidents match the current filters. Run a Honeytrap scenario in Attack Simulator or test an AI payload containing a canary token.
                </div>
              ) : (
                <div className="table-scroll-wrap">
                  <table className="audit-table">
                    <thead>
                      <tr>
                        <th>Incident ID</th>
                        <th>Detected At</th>
                        <th>Matched Token</th>
                        <th>Event Type</th>
                        <th>Severity</th>
                        <th>Tool / Target</th>
                        <th>Decision</th>
                        <th>Status</th>
                      </tr>
                    </thead>
                    <tbody>
                      {incidents.map((inc) => (
                        <tr
                          key={inc.incident_uid}
                          className={`audit-row-clickable ${
                            selectedIncident?.incident_uid === inc.incident_uid ? "selected" : ""
                          }`}
                          onClick={() => handleSelectIncident(inc)}
                        >
                          <td style={{ fontFamily: "monospace", fontSize: 12 }}>
                            {inc.incident_uid}
                          </td>
                          <td style={{ fontSize: 12 }}>
                            {formatLocalTimestamp(inc.detected_at)}
                          </td>
                          <td>
                            <div style={{ fontWeight: 600 }}>{inc.matched_token_name}</div>
                            <div style={{ fontSize: 11, color: "#64748b", fontFamily: "monospace" }}>
                              {inc.matched_token_uid}
                            </div>
                          </td>
                          <td style={{ fontSize: 12 }}>{inc.incident_type}</td>
                          <td>
                            <StatusBadge status={inc.severity} />
                          </td>
                          <td>
                            <div style={{ fontWeight: 600, fontSize: 12.5 }}>{inc.attempted_tool}</div>
                            <div style={{ fontSize: 11.5, color: "#64748b" }}>
                              {inc.destination || inc.source_resource || "-"}
                            </div>
                          </td>
                          <td>
                            <StatusBadge status={inc.decision} />
                          </td>
                          <td>
                            <StatusBadge status={inc.investigation_status} />
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>

            {selectedIncident ? (
              <aside className="card approval-detail-card" aria-label="Incident Investigation Details">
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 12 }}>
                  <h3 style={{ margin: 0, fontSize: 15.5, fontWeight: 700, color: "#0f172a" }}>
                    Incident Investigation
                  </h3>
                  <button
                    type="button"
                    className="honeytrap-alert-close"
                    onClick={() => setSelectedIncident(null)}
                    aria-label="Close investigation panel"
                  >
                    <X size={16} />
                  </button>
                </div>

                <div className="sim-result-grid">
                  <div>
                    <div className="sim-result-label">Incident UID</div>
                    <div className="sim-result-value" style={{ fontFamily: "monospace" }}>
                      {selectedIncident.incident_uid}
                    </div>
                  </div>
                  <div>
                    <div className="sim-result-label">Decision</div>
                    <div className="sim-result-value">
                      <StatusBadge status={selectedIncident.decision} />
                    </div>
                  </div>
                  <div>
                    <div className="sim-result-label">Matched Honeytoken</div>
                    <div className="sim-result-value">{selectedIncident.matched_token_name}</div>
                  </div>
                  <div>
                    <div className="sim-result-label">Attempted Tool</div>
                    <div className="sim-result-value">{selectedIncident.attempted_tool}</div>
                  </div>
                  <div>
                    <div className="sim-result-label">Source Resource</div>
                    <div className="sim-result-value">{selectedIncident.source_resource || "-"}</div>
                  </div>
                  <div>
                    <div className="sim-result-label">Destination</div>
                    <div className="sim-result-value">{selectedIncident.destination || "-"}</div>
                  </div>
                </div>

                <div className="approval-detail-section">
                  <div className="sim-result-label">Security Pipeline Reason</div>
                  <div className="sim-result-value" style={{ fontSize: 12.5 }}>
                    {selectedIncident.explanation}
                  </div>
                </div>

                {selectedIncident.audit_event_uid ? (
                  <div className="approval-detail-section">
                    <button
                      type="button"
                      className="btn-secondary-sm"
                      onClick={() =>
                        navigate(
                          `/audit?event=${encodeURIComponent(selectedIncident.audit_event_uid)}`
                        )
                      }
                    >
                      <ExternalLink size={13} />
                      <span>Open Audit Event ({selectedIncident.audit_event_uid})</span>
                    </button>
                  </div>
                ) : null}

                {/* Investigation Status & Notes Update */}
                <form onSubmit={handleSaveInvestigation} className="approval-detail-section honeytrap-form">
                  <label className="honeytrap-field">
                    <span>Investigation Status</span>
                    <select
                      value={editStatus}
                      onChange={(e) => setEditStatus(e.target.value)}
                    >
                      {INVESTIGATION_STATUSES.map((st) => (
                        <option key={st.value} value={st.value}>
                          {st.label}
                        </option>
                      ))}
                    </select>
                  </label>
                  <label className="honeytrap-field">
                    <span>Analyst Investigation Notes</span>
                    <textarea
                      rows={3}
                      maxLength={2000}
                      placeholder="Record forensic findings or containment confirmation..."
                      value={editNotes}
                      onChange={(e) => setEditNotes(e.target.value)}
                    />
                  </label>
                  <button
                    type="submit"
                    className="btn-primary"
                    disabled={savingInvestigation}
                  >
                    {savingInvestigation ? "Saving..." : "Update Investigation"}
                  </button>
                </form>

                {/* Chronological Incident Timeline */}
                <div className="approval-detail-section">
                  <div className="sim-result-label" style={{ display: "flex", alignItems: "center", gap: 6 }}>
                    <Clock size={13} /> Chronological Incident Timeline
                  </div>
                  {loadingTimeline ? (
                    <div style={{ fontSize: 12.5, color: "#64748b", marginTop: 8 }}>
                      Loading timeline events...
                    </div>
                  ) : timelineSteps.length === 0 ? (
                    <div style={{ fontSize: 12.5, color: "#64748b", marginTop: 8 }}>
                      No timeline records recorded for this incident.
                    </div>
                  ) : (
                    <ol className="honeytrap-timeline-list">
                      {timelineSteps.map((step) => (
                        <li key={`${step.step}-${step.event_type}`} className="honeytrap-timeline-item">
                          <div className="honeytrap-timeline-head">
                            <strong>
                              {step.step}. {step.title}
                            </strong>
                            <span>{formatLocalTimestamp(step.timestamp)}</span>
                          </div>
                          <div className="honeytrap-timeline-meta">
                            <code>{step.event_type}</code>
                            {step.audit_event_uid ? (
                              <button
                                type="button"
                                className="honeytrap-link-btn"
                                onClick={() =>
                                  navigate(
                                    `/audit?event=${encodeURIComponent(step.audit_event_uid)}`
                                  )
                                }
                              >
                                {step.audit_event_uid}
                              </button>
                            ) : null}
                          </div>
                          <p className="honeytrap-timeline-detail">{step.detail}</p>
                        </li>
                      ))}
                    </ol>
                  )}
                </div>
              </aside>
            ) : null}
          </div>
        </div>
      )}

      {/* Revoke Confirmation Modal */}
      {confirmRevokeToken ? (
        <div className="modal-backdrop" role="dialog" aria-modal="true" aria-label="Confirm honeytoken revocation">
          <div className="modal-card">
            <div className="modal-header">
              <h3>Revoke Honeytoken Permanently?</h3>
              <button
                type="button"
                className="honeytrap-alert-close"
                onClick={() => setConfirmRevokeToken(null)}
              >
                <X size={16} />
              </button>
            </div>
            <p style={{ fontSize: 13.5, color: "#334155", lineHeight: 1.55 }}>
              Revoking <strong>{confirmRevokeToken.name}</strong> ({confirmRevokeToken.token_uid}) is permanent:
              active mock placements will be removed, it cannot be reactivated, and future reuse attempts will be flagged as revoked-token anomalies.
            </p>
            <div className="modal-actions">
              <button
                type="button"
                className="btn-secondary-sm"
                onClick={() => setConfirmRevokeToken(null)}
              >
                Cancel
              </button>
              <button
                type="button"
                className="btn-reject"
                disabled={busyTokenId === confirmRevokeToken.token_uid}
                onClick={handleConfirmRevoke}
              >
                Confirm Revocation
              </button>
            </div>
          </div>
        </div>
      ) : null}
    </div>
  );
}

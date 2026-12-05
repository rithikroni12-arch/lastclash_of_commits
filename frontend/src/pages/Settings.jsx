import { useCallback, useEffect, useState } from "react";
import {
  AlertTriangle,
  Bell,
  CheckCircle2,
  Database,
  Download,
  Plug,
  RefreshCw,
  RotateCcw,
  Save,
  Settings as SettingsIcon,
  Shield,
  Trash2,
} from "lucide-react";
import StatusBadge from "../components/StatusBadge";
import { fetchEmailProviderConfig } from "../services/emailService";
import {
  createHoneytoken,
  deleteHoneytoken,
  downloadSettingsExport,
  fetchHoneytokens,
  fetchIntegrationsStatus,
  fetchSettings,
  resetSettingsToDefaults,
  saveBackupSettings,
  saveGeneralSettings,
  saveNotificationSettings,
  saveSecuritySettings,
  toggleHoneytokenStatus,
} from "../services/settingsService";

const SETTINGS_SECTIONS = [
  { id: "general", label: "General", icon: SettingsIcon },
  { id: "notifications", label: "Notifications", icon: Bell },
  { id: "security", label: "Security", icon: Shield },
  { id: "integrations", label: "Integrations", icon: Plug },
  { id: "backup", label: "Backup & Export", icon: Database },
];

function integrationBadgeStatus(status) {
  const s = String(status || "").toUpperCase();
  if (s === "CONNECTED" || s === "ACTIVE" || s === "CONFIGURED") return "ALLOWED";
  if (s === "EMAIL_PROVIDER_NOT_CONFIGURED" || s === "NOT_CONFIGURED") {
    return "EMAIL_PROVIDER_NOT_CONFIGURED";
  }
  if (s === "DEGRADED") return "PENDING";
  return "BLOCKED";
}

export default function Settings() {
  const [activeSection, setActiveSection] = useState("general");
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [notice, setNotice] = useState({ type: "", text: "" });

  const [general, setGeneral] = useState(null);
  const [notifications, setNotifications] = useState(null);
  const [security, setSecurity] = useState(null);
  const [backup, setBackup] = useState(null);
  const [integrations, setIntegrations] = useState(null);
  const [emailConfig, setEmailConfig] = useState(null);
  const [loadingIntegrations, setLoadingIntegrations] = useState(false);

  const [confirmResetOpen, setConfirmResetOpen] = useState(false);
  const [exportingKey, setExportingKey] = useState("");
  const [honeytokens, setHoneytokens] = useState([]);
  const [newHtName, setNewHtName] = useState("");
  const [newHtValue, setNewHtValue] = useState("");

  const loadAll = useCallback(async () => {
    setLoading(true);
    try {
      const [cfgRes, intRes, htRes, emRes] = await Promise.all([
        fetchSettings(),
        fetchIntegrationsStatus(),
        fetchHoneytokens(),
        fetchEmailProviderConfig().catch(() => null),
      ]);
      setGeneral(cfgRes.general);
      setNotifications(cfgRes.notifications);
      setSecurity(cfgRes.security);
      setBackup(cfgRes.backup);
      setIntegrations(intRes);
      setHoneytokens(htRes?.honeytokens || []);
      setEmailConfig(emRes);
    } catch (err) {
      setNotice({
        type: "error",
        text: err.response?.data?.detail || "Failed to load GATEWISE settings from backend.",
      });
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  const applyServerResponse = (res, message) => {
    setGeneral(res.general);
    setNotifications(res.notifications);
    setSecurity(res.security);
    setBackup(res.backup);
    setNotice({ type: "success", text: message });
  };

  const handleSaveCurrentSection = async (e) => {
    e.preventDefault();
    if (saving || activeSection === "integrations") return;
    setSaving(true);
    setNotice({ type: "", text: "" });

    try {
      if (activeSection === "general" && general) {
        if (general.default_risk_threshold < 10 || general.default_risk_threshold > 95) {
          setNotice({ type: "error", text: "Default risk threshold must be between 10 and 95." });
          setSaving(false);
          return;
        }
        const res = await saveGeneralSettings(general);
        applyServerResponse(res, "General settings saved and synchronized with security thresholds.");
      } else if (activeSection === "notifications" && notifications) {
        const res = await saveNotificationSettings(notifications);
        applyServerResponse(res, "Notification preferences persisted to database.");
      } else if (activeSection === "security" && security) {
        if (security.approval_expiration_hours < 1 || security.approval_expiration_hours > 168) {
          setNotice({ type: "error", text: "Approval expiration hours must be between 1 and 168." });
          setSaving(false);
          return;
        }
        const res = await saveSecuritySettings(security);
        applyServerResponse(res, "Security settings saved and applied to live security engine.");
      } else if (activeSection === "backup" && backup) {
        const res = await saveBackupSettings(backup);
        applyServerResponse(res, "Backup and export preferences saved.");
      }
    } catch (err) {
      setNotice({
        type: "error",
        text: err.response?.data?.detail || "Failed to save settings.",
      });
    } finally {
      setSaving(false);
    }
  };

  const handleConfirmReset = async () => {
    setConfirmResetOpen(false);
    setSaving(true);
    setNotice({ type: "", text: "" });
    try {
      const res = await resetSettingsToDefaults();
      applyServerResponse(res.settings, res.message);
    } catch (err) {
      setNotice({
        type: "error",
        text: err.response?.data?.detail || "Failed to reset settings to defaults.",
      });
    } finally {
      setSaving(false);
    }
  };

  const handleRefreshIntegrations = async () => {
    setLoadingIntegrations(true);
    try {
      const [intRes, emRes] = await Promise.all([
        fetchIntegrationsStatus(),
        fetchEmailProviderConfig().catch(() => null),
      ]);
      setIntegrations(intRes);
      if (emRes) setEmailConfig(emRes);
    } catch (err) {
      setNotice({
        type: "error",
        text: err.response?.data?.detail || "Failed to check live integration status.",
      });
    } finally {
      setLoadingIntegrations(false);
    }
  };

  const handleExport = async (target, format) => {
    const key = `${target}:${format}`;
    setExportingKey(key);
    setNotice({ type: "", text: "" });
    try {
      const { blob, filename } = await downloadSettingsExport(target, format);
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = filename;
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(url);
      setNotice({
        type: "success",
        text: `Exported sanitized '${filename}' successfully without exposing secrets.`,
      });
    } catch (err) {
      setNotice({
        type: "error",
        text: err.response?.data?.detail || `Failed to export ${target} (${format}).`,
      });
    } finally {
      setExportingKey("");
    }
  };

  const handleAddHoneytoken = async () => {
    if (!newHtName.trim() || newHtValue.trim().length < 6) {
      setNotice({ type: "error", text: "Provide a honeytoken name and indicator value (min 6 chars)." });
      return;
    }
    try {
      await createHoneytoken({
        name: newHtName.trim(),
        raw_value: newHtValue.trim(),
        category: "CANARY_SECRET",
        severity: "CRITICAL",
      });
      setNewHtName("");
      setNewHtValue("");
      const htRes = await fetchHoneytokens();
      setHoneytokens(htRes?.honeytokens || []);
      setNotice({ type: "success", text: "Synthetic honeytoken hashed and registered (plaintext never stored)." });
    } catch (err) {
      setNotice({ type: "error", text: err.response?.data?.detail || "Failed to add honeytoken." });
    }
  };

  const handleToggleHoneytoken = async (ht) => {
    try {
      await toggleHoneytokenStatus(ht.id, !ht.is_active);
      const htRes = await fetchHoneytokens();
      setHoneytokens(htRes?.honeytokens || []);
    } catch (err) {
      setNotice({ type: "error", text: err.response?.data?.detail || "Failed to update honeytoken." });
    }
  };

  const handleDeleteHoneytoken = async (ht) => {
    try {
      await deleteHoneytoken(ht.id);
      const htRes = await fetchHoneytokens();
      setHoneytokens(htRes?.honeytokens || []);
    } catch (err) {
      setNotice({ type: "error", text: err.response?.data?.detail || "Failed to delete honeytoken." });
    }
  };

  return (
    <div className="page-container">
      <div className="page-header" style={{ flexWrap: "wrap" }}>
        <div>
          <h1 className="page-title">Settings</h1>
          <p className="page-subtitle">
            Persistent configuration controlling GATEWISE behavior, security enforcement, integrations, and safe exports
          </p>
        </div>

        <button
          type="button"
          className="dashboard-refresh-btn"
          style={{ color: "#c5303e", borderColor: "#f3c1c6" }}
          disabled={loading || saving}
          onClick={() => setConfirmResetOpen(true)}
        >
          <RotateCcw size={14} />
          Reset to Defaults
        </button>
      </div>

      {notice.text && (
        <div className={`settings-notice ${notice.type === "error" ? "error" : "success"}`}>
          {notice.type === "error" ? <AlertTriangle size={16} /> : <CheckCircle2 size={16} />}
          <span>{notice.text}</span>
        </div>
      )}

      <div className="card settings-card">
        <nav className="settings-nav" aria-label="Settings sections">
          {SETTINGS_SECTIONS.map(({ id, label, icon: Icon }) => (
            <button
              key={id}
              type="button"
              className={`settings-nav-btn ${activeSection === id ? "active" : ""}`}
              onClick={() => {
                setActiveSection(id);
                setNotice({ type: "", text: "" });
              }}
            >
              <Icon size={16} />
              <span>{label}</span>
            </button>
          ))}
        </nav>

        <form className="settings-panel" onSubmit={handleSaveCurrentSection}>
          {loading ? (
            <div style={{ padding: 20, color: "#64748b", fontSize: 13 }}>
              Loading settings from database...
            </div>
          ) : (
            <>
              {/* A. GENERAL SETTINGS */}
              {activeSection === "general" && general && (
                <div className="settings-form-grid">
                  <div className="form-field">
                    <label className="form-label" htmlFor="app-name-input">
                      Application Name
                    </label>
                    <input
                      id="app-name-input"
                      type="text"
                      className="text-input"
                      value={general.app_name}
                      onChange={(e) =>
                        setGeneral((prev) => ({ ...prev, app_name: e.target.value }))
                      }
                    />
                  </div>

                  <div className="form-field">
                    <label className="form-label" htmlFor="app-env-input">
                      Environment
                    </label>
                    <input
                      id="app-env-input"
                      type="text"
                      className="text-input"
                      value={general.environment}
                      readOnly
                    />
                  </div>

                  <div className="form-field">
                    <label className="form-label" htmlFor="risk-threshold-input">
                      Default Block Risk Threshold (10–95)
                    </label>
                    <input
                      id="risk-threshold-input"
                      type="number"
                      min={10}
                      max={95}
                      className="text-input"
                      value={general.default_risk_threshold}
                      onChange={(e) =>
                        setGeneral((prev) => ({
                          ...prev,
                          default_risk_threshold: Number(e.target.value || 80),
                        }))
                      }
                    />
                  </div>

                  <div className="form-field">
                    <label className="form-label" htmlFor="default-decision-select">
                      Default Decision Behavior
                    </label>
                    <select
                      id="default-decision-select"
                      className="select-control"
                      value={general.default_decision_behavior}
                      onChange={(e) =>
                        setGeneral((prev) => ({
                          ...prev,
                          default_decision_behavior: e.target.value,
                        }))
                      }
                    >
                      <option value="BLOCK">BLOCK (Fail-Closed Default)</option>
                      <option value="APPROVAL_REQUIRED">APPROVAL_REQUIRED</option>
                    </select>
                  </div>

                  <div className="form-field">
                    <label className="form-label" htmlFor="language-select">
                      Interface Language
                    </label>
                    <select
                      id="language-select"
                      className="select-control"
                      value={general.language}
                      onChange={(e) =>
                        setGeneral((prev) => ({ ...prev, language: e.target.value }))
                      }
                    >
                      <option value="English">English</option>
                      <option value="Spanish">Spanish</option>
                      <option value="German">German</option>
                    </select>
                  </div>

                  <div className="form-field">
                    <span className="form-label">Display Theme</span>
                    <div className="radio-group">
                      <label className="radio-option">
                        <input
                          type="radio"
                          name="theme"
                          checked={general.theme === "Light"}
                          onChange={() => setGeneral((prev) => ({ ...prev, theme: "Light" }))}
                        />
                        <span>Light</span>
                      </label>
                      <label className="radio-option">
                        <input
                          type="radio"
                          name="theme"
                          checked={general.theme === "Dark"}
                          onChange={() => setGeneral((prev) => ({ ...prev, theme: "Dark" }))}
                        />
                        <span>Dark</span>
                      </label>
                    </div>
                  </div>
                </div>
              )}

              {/* B. NOTIFICATIONS SETTINGS */}
              {activeSection === "notifications" && notifications && (
                <div>
                  {[
                    {
                      key: "critical_threats",
                      title: "Critical Security Threats",
                      desc: "Alert immediately on critical severity detections and prompt injection exploits",
                    },
                    {
                      key: "blocked_actions",
                      title: "Blocked Actions",
                      desc: "Notify when GATEWISE intercepts unauthorized or policy-violating tool calls",
                    },
                    {
                      key: "approval_requests",
                      title: "Approval Requests",
                      desc: "Notify reviewers when actions await authorization in Approval Center",
                    },
                    {
                      key: "suspicious_activity",
                      title: "Suspicious Activity",
                      desc: "Flag anomalous arguments, external domains, or suspicious patterns",
                    },
                    {
                      key: "system_errors",
                      title: "System & Integration Errors",
                      desc: "Notify when Ollama, SQLite, or pipeline health checks report degradation",
                    },
                  ].map((item) => (
                    <div
                      key={item.key}
                      className="policy-row"
                      style={{ paddingLeft: 0, paddingRight: 0 }}
                    >
                      <div>
                        <div className="policy-label">{item.title}</div>
                        <div className="policy-desc">{item.desc}</div>
                      </div>
                      <button
                        type="button"
                        role="switch"
                        aria-checked={Boolean(notifications[item.key])}
                        className={`toggle-switch ${notifications[item.key] ? "on" : ""}`}
                        onClick={() =>
                          setNotifications((prev) => ({
                            ...prev,
                            [item.key]: !prev[item.key],
                          }))
                        }
                      >
                        <span className="toggle-thumb" />
                      </button>
                    </div>
                  ))}
                </div>
              )}

              {/* C. SECURITY SETTINGS (CONTROLS REAL ENGINE) */}
              {activeSection === "security" && security && (
                <div>
                  <div className="settings-form-grid" style={{ marginBottom: 14 }}>
                    <div className="form-field">
                      <label className="form-label" htmlFor="sec-default-behavior">
                        Default Security Behavior
                      </label>
                      <select
                        id="sec-default-behavior"
                        className="select-control"
                        value={security.default_security_behavior}
                        onChange={(e) =>
                          setSecurity((prev) => ({
                            ...prev,
                            default_security_behavior: e.target.value,
                          }))
                        }
                      >
                        <option value="BLOCK">BLOCK (Recommended)</option>
                        <option value="APPROVAL_REQUIRED">APPROVAL_REQUIRED</option>
                      </select>
                    </div>

                    <div className="form-field">
                      <label className="form-label" htmlFor="sec-unknown-tool">
                        Unknown Tool Handling
                      </label>
                      <select
                        id="sec-unknown-tool"
                        className="select-control"
                        value={security.unknown_tool_handling}
                        onChange={(e) =>
                          setSecurity((prev) => ({
                            ...prev,
                            unknown_tool_handling: e.target.value,
                          }))
                        }
                      >
                        <option value="BLOCK">BLOCK Unknown Tools (Secure Default)</option>
                        <option value="REQUIRE_APPROVAL">
                          REQUIRE_APPROVAL (Manual Escalation Only)
                        </option>
                      </select>
                    </div>

                    <div className="form-field">
                      <label className="form-label" htmlFor="sec-pi-sensitivity">
                        Prompt Injection Sensitivity
                      </label>
                      <select
                        id="sec-pi-sensitivity"
                        className="select-control"
                        value={security.prompt_injection_sensitivity}
                        onChange={(e) =>
                          setSecurity((prev) => ({
                            ...prev,
                            prompt_injection_sensitivity: e.target.value,
                          }))
                        }
                      >
                        <option value="STRICT">STRICT (Block on any suspicious pattern)</option>
                        <option value="STANDARD">STANDARD (Balanced deterministic defense)</option>
                        <option value="RELAXED">RELAXED (Block critical, review lower risk)</option>
                      </select>
                    </div>

                    <div className="form-field">
                      <label className="form-label" htmlFor="sec-high-risk">
                        High-Risk Action Handling
                      </label>
                      <select
                        id="sec-high-risk"
                        className="select-control"
                        value={security.high_risk_action_handling}
                        onChange={(e) =>
                          setSecurity((prev) => ({
                            ...prev,
                            high_risk_action_handling: e.target.value,
                          }))
                        }
                      >
                        <option value="REQUIRE_APPROVAL">REQUIRE_APPROVAL</option>
                        <option value="BLOCK">BLOCK High-Risk Actions</option>
                      </select>
                    </div>

                    <div className="form-field">
                      <label className="form-label" htmlFor="sec-approval-req">
                        Approval Requirements Scope
                      </label>
                      <select
                        id="sec-approval-req"
                        className="select-control"
                        value={security.approval_requirements}
                        onChange={(e) =>
                          setSecurity((prev) => ({
                            ...prev,
                            approval_requirements: e.target.value,
                          }))
                        }
                      >
                        <option value="ALWAYS_SENSITIVE">
                          ALWAYS_SENSITIVE (Configured tools &amp; medium/high risk)
                        </option>
                        <option value="ALL_MUTATING">
                          ALL_MUTATING (Require approval for email, delete, queries)
                        </option>
                        <option value="STRICT_ALL_TOOLS">
                          STRICT_ALL_TOOLS (Require approval for all permitted tools)
                        </option>
                      </select>
                    </div>

                    <div className="form-field">
                      <label className="form-label" htmlFor="sec-exp-hours">
                        Approval Expiration (Hours, 1–168)
                      </label>
                      <input
                        id="sec-exp-hours"
                        type="number"
                        min={1}
                        max={168}
                        className="text-input"
                        value={security.approval_expiration_hours}
                        onChange={(e) =>
                          setSecurity((prev) => ({
                            ...prev,
                            approval_expiration_hours: Number(e.target.value || 24),
                          }))
                        }
                      />
                    </div>
                  </div>

                  {[
                    {
                      key: "detect_prompt_injection",
                      title: "Prompt Injection Detection",
                      desc: "Scan untrusted prompts, tool arguments, and external content for injection lures",
                    },
                    {
                      key: "block_sensitive_files",
                      title: "Block Sensitive Credential Files",
                      desc: "Prohibit reads of secrets, API keys, .env, and path traversal targets",
                    },
                    {
                      key: "require_approval_external_emails",
                      title: "Require Approval for External Emails",
                      desc: "Hold outbound emails to non-internal domains for human confirmation",
                    },
                    {
                      key: "enable_approval_workflow",
                      title: "Enable Human-in-the-Loop Approval Workflow",
                      desc: "If disabled, approval-required actions fail closed as BLOCK",
                    },
                  ].map((item) => (
                    <div
                      key={item.key}
                      className="policy-row"
                      style={{ paddingLeft: 0, paddingRight: 0 }}
                    >
                      <div>
                        <div className="policy-label">{item.title}</div>
                        <div className="policy-desc">{item.desc}</div>
                      </div>
                      <button
                        type="button"
                        role="switch"
                        aria-checked={Boolean(security[item.key])}
                        className={`toggle-switch ${security[item.key] ? "on" : ""}`}
                        onClick={() =>
                          setSecurity((prev) => ({
                            ...prev,
                            [item.key]: !prev[item.key],
                          }))
                        }
                      >
                        <span className="toggle-thumb" />
                      </button>
                    </div>
                  ))}

                  {/* Honeytoken Indicators Management (hashed storage only) */}
                  <div style={{ marginTop: 20, paddingTop: 16, borderTop: "1px solid var(--border-color)" }}>
                    <div className="policy-label" style={{ marginBottom: 4 }}>
                      Configured Honeytoken Canary Indicators ({honeytokens.length})
                    </div>
                    <div className="policy-desc" style={{ marginBottom: 12 }}>
                      Stored strictly as SHA-256 hashes; plain canary values are never logged or exposed.
                    </div>

                    <div className="settings-form-grid" style={{ marginBottom: 10 }}>
                      <input
                        type="text"
                        className="text-input"
                        placeholder="Honeytoken Name (e.g. Trap Key B)"
                        value={newHtName}
                        onChange={(e) => setNewHtName(e.target.value)}
                      />
                      <div style={{ display: "flex", gap: 8 }}>
                        <input
                          type="password"
                          className="text-input"
                          style={{ flex: 1 }}
                          placeholder="Synthetic Canary Token (min 6 chars)"
                          value={newHtValue}
                          onChange={(e) => setNewHtValue(e.target.value)}
                        />
                        <button
                          type="button"
                          className="dashboard-refresh-btn"
                          onClick={handleAddHoneytoken}
                        >
                          Add Trap
                        </button>
                      </div>
                    </div>

                    {honeytokens.map((ht) => (
                      <div key={ht.token_uid} className="policy-row" style={{ paddingLeft: 0, paddingRight: 0 }}>
                        <div>
                          <div className="policy-label">
                            {ht.name} <code>{ht.masked_preview}</code>
                          </div>
                          <div className="policy-desc">
                            {ht.category} • {ht.severity} • {ht.token_uid}
                          </div>
                        </div>
                        <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                          <button
                            type="button"
                            className="dashboard-refresh-btn"
                            style={{ color: "#c5303e", borderColor: "#f3c1c6", padding: "4px 8px" }}
                            onClick={() => handleDeleteHoneytoken(ht)}
                            aria-label={`Delete honeytoken ${ht.name}`}
                          >
                            <Trash2 size={13} />
                          </button>
                          <button
                            type="button"
                            role="switch"
                            aria-checked={ht.is_active}
                            className={`toggle-switch ${ht.is_active ? "on" : ""}`}
                            onClick={() => handleToggleHoneytoken(ht)}
                          >
                            <span className="toggle-thumb" />
                          </button>
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* D. INTEGRATIONS (REAL LIVE STATUS ONLY) */}
              {activeSection === "integrations" && (
                <div>
                  <div className="dashboard-section-header">
                    <div style={{ fontSize: 13, color: "#475569" }}>
                      Live connectivity status (credentials and API keys are never exposed)
                    </div>
                    <button
                      type="button"
                      className="dashboard-refresh-btn"
                      onClick={handleRefreshIntegrations}
                      disabled={loadingIntegrations}
                    >
                      <RefreshCw size={13} className={loadingIntegrations ? "spin-icon" : ""} />
                      Check Status
                    </button>
                  </div>

                  <div className="integration-grid">
                    {(integrations?.integrations || []).map((item) => (
                      <div key={item.name} className="integration-card">
                        <div style={{ display: "flex", justifyContent: "space-between", gap: 8 }}>
                          <strong style={{ fontSize: 13.5, color: "#0f172a" }}>{item.name}</strong>
                          <StatusBadge status={integrationBadgeStatus(item.status)} />
                        </div>
                        <div style={{ marginTop: 6, fontSize: 12.5, color: "#475569" }}>
                          {item.detail}
                        </div>
                        {item.endpoint_hint && (
                          <div style={{ marginTop: 6, fontSize: 11.5, color: "#64748b" }}>
                            Endpoint: <code>{item.endpoint_hint}</code>
                          </div>
                        )}
                      </div>
                    ))}
                  </div>

                  {emailConfig && (
                    <div
                      className="integration-card"
                      style={{ marginTop: 14, borderColor: emailConfig.configured ? "#a7f3d0" : "#fed7aa" }}
                    >
                      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
                        <strong style={{ fontSize: 14, color: "#0f172a" }}>
                          Real Email Delivery Provider Configuration ({emailConfig.provider_type})
                        </strong>
                        <StatusBadge status={emailConfig.status} />
                      </div>
                      <p style={{ marginTop: 6, fontSize: 12.5, color: "#475569", lineHeight: 1.5 }}>
                        {emailConfig.detail}
                      </p>
                      <div className="sim-result-grid" style={{ marginTop: 10 }}>
                        <div>
                          <div className="sim-result-label">SMTP Host &amp; Port</div>
                          <div className="sim-result-value">
                            {emailConfig.smtp_host ? `${emailConfig.smtp_host}:${emailConfig.smtp_port}` : "Not set"}
                          </div>
                        </div>
                        <div>
                          <div className="sim-result-label">Configured Sender Email</div>
                          <div className="sim-result-value">{emailConfig.from_email || "Not set"}</div>
                        </div>
                        <div>
                          <div className="sim-result-label">TLS / Auth Credentials</div>
                          <div className="sim-result-value">
                            TLS: {emailConfig.use_tls ? "Enabled" : "Disabled"} • Credentials:{" "}
                            {emailConfig.password_configured ? "Configured (hidden)" : "Not set"}
                          </div>
                        </div>
                        <div>
                          <div className="sim-result-label">Delivery Mode</div>
                          <div className="sim-result-value">{emailConfig.mode}</div>
                        </div>
                      </div>
                      <div style={{ marginTop: 8, fontSize: 12, color: "#64748b" }}>
                        Configure via backend environment variables: <code>SMTP_HOST</code>, <code>SMTP_PORT</code>,{" "}
                        <code>SMTP_USERNAME</code>, <code>SMTP_PASSWORD</code>, <code>SMTP_FROM_EMAIL</code>,{" "}
                        <code>SMTP_USE_TLS</code>. Credentials are never exposed to the browser.
                      </div>
                    </div>
                  )}
                </div>
              )}

              {/* E. BACKUP & EXPORT */}
              {activeSection === "backup" && backup && (
                <div>
                  <div className="settings-form-grid">
                    <div className="form-field">
                      <label className="form-label" htmlFor="backup-retention-days">
                        Audit &amp; History Retention (Days)
                      </label>
                      <input
                        id="backup-retention-days"
                        type="number"
                        min={7}
                        max={3650}
                        className="text-input"
                        value={backup.retention_days}
                        onChange={(e) =>
                          setBackup((prev) => ({
                            ...prev,
                            retention_days: Number(e.target.value || 90),
                          }))
                        }
                      />
                    </div>

                    <div className="form-field">
                      <label className="form-label" htmlFor="backup-default-fmt">
                        Default Export Format
                      </label>
                      <select
                        id="backup-default-fmt"
                        className="select-control"
                        value={backup.default_export_format}
                        onChange={(e) =>
                          setBackup((prev) => ({
                            ...prev,
                            default_export_format: e.target.value,
                          }))
                        }
                      >
                        <option value="json">JSON (.json)</option>
                        <option value="csv">CSV (.csv)</option>
                      </select>
                    </div>
                  </div>

                  <div className="export-grid">
                    {[
                      {
                        target: "audit_logs",
                        title: "Audit Logs Export",
                        desc: "Sanitized centralized audit trail events (secrets redacted).",
                        formats: ["json", "csv"],
                      },
                      {
                        target: "simulator_results",
                        title: "Simulator Results Export",
                        desc: "Recorded Attack Simulator test runs and accuracy telemetry.",
                        formats: ["json", "csv"],
                      },
                      {
                        target: "policies",
                        title: "Security Policies Export",
                        desc: "Active tool permissions, risk thresholds, and guardrails.",
                        formats: ["json", "csv"],
                      },
                      {
                        target: "settings",
                        title: "Application Settings Export",
                        desc: "Sanitized General, Notification, Security, and Backup config.",
                        formats: ["json", "csv"],
                      },
                    ].map((card) => (
                      <div key={card.target} className="export-item-card">
                        <div>
                          <strong style={{ fontSize: 13.5, color: "#0f172a" }}>{card.title}</strong>
                          <div style={{ marginTop: 4, fontSize: 12, color: "#64748b" }}>
                            {card.desc}
                          </div>
                        </div>
                        <div style={{ display: "flex", gap: 8 }}>
                          {card.formats.map((fmt) => (
                            <button
                              key={fmt}
                              type="button"
                              className="dashboard-refresh-btn"
                              disabled={Boolean(exportingKey)}
                              onClick={() => handleExport(card.target, fmt)}
                            >
                              <Download size={13} />
                              {exportingKey === `${card.target}:${fmt}`
                                ? "Exporting..."
                                : `Export ${fmt.toUpperCase()}`}
                            </button>
                          ))}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {activeSection !== "integrations" && (
                <div className="settings-actions">
                  <button type="submit" className="btn btn-primary" disabled={saving}>
                    <Save size={14} />
                    {saving ? "Saving..." : "Save Changes"}
                  </button>
                </div>
              )}
            </>
          )}
        </form>
      </div>

      {/* Explicit Reset Confirmation Modal */}
      {confirmResetOpen && (
        <div className="modal-backdrop" onClick={() => setConfirmResetOpen(false)}>
          <div className="modal-card" style={{ maxWidth: 460 }} onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h2 className="panel-title">
                <AlertTriangle size={18} color="#c5303e" />
                Reset Settings to Secure Defaults?
              </h2>
            </div>
            <p style={{ fontSize: 13.5, color: "#475569", margin: 0 }}>
              This restores General, Notification, Security, and Backup settings (and synchronized
              risk thresholds and unknown-tool blocking rules) back to GATEWISE defaults. Existing
              database records and Audit Trail logs are preserved.
            </p>
            <div className="modal-actions">
              <button
                type="button"
                className="dashboard-refresh-btn"
                onClick={() => setConfirmResetOpen(false)}
              >
                Cancel
              </button>
              <button
                type="button"
                className="btn btn-primary"
                style={{ backgroundColor: "#e34d59", borderColor: "#e34d59" }}
                onClick={handleConfirmReset}
              >
                Confirm Reset
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

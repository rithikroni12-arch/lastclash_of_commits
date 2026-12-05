import { useCallback, useEffect, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  Plus,
  Save,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import StatusBadge from "../components/StatusBadge";
import {
  createPolicy,
  deletePolicy,
  fetchGlobalSecuritySettings,
  fetchPolicies,
  fetchPolicyHistory,
  fetchRiskRules,
  fetchToolPermissions,
  saveGlobalSecuritySettings,
  saveRiskRules,
  saveToolPermissions,
  updatePolicyStatus,
} from "../services/policyService";

const TABS = ["General", "Tool Permissions", "Risk Rules", "Advanced"];

function formatDateTime(iso) {
  if (!iso) return "-";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso);
  return d.toLocaleString();
}

export default function SecurityPolicies() {
  const [activeTab, setActiveTab] = useState("General");
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [feedback, setFeedback] = useState({ type: "", text: "" });

  const [globalSettings, setGlobalSettings] = useState(null);
  const [toolPermissions, setToolPermissions] = useState([]);
  const [riskRules, setRiskRules] = useState(null);
  const [policiesList, setPoliciesList] = useState([]);
  const [historyEvents, setHistoryEvents] = useState([]);

  const [showCreateForm, setShowCreateForm] = useState(false);
  const [newPolicyName, setNewPolicyName] = useState("");
  const [newPolicyCategory, setNewPolicyCategory] = useState("Advanced");
  const [newPolicyDesc, setNewPolicyDesc] = useState("");
  const [newPolicyBlockTool, setNewPolicyBlockTool] = useState("");
  const [confirmDeletePolicy, setConfirmDeletePolicy] = useState(null);

  const CORE_POLICY_NAMES = new Set([
    "general_security_rules",
    "tool_permissions_default",
    "risk_thresholds_default",
    "advanced_security_defaults",
  ]);

  const loadAllPolicyData = useCallback(async () => {
    setLoading(true);
    try {
      const [settingsRes, toolsRes, riskRes, allPolRes, histRes] = await Promise.all([
        fetchGlobalSecuritySettings(),
        fetchToolPermissions(),
        fetchRiskRules(),
        fetchPolicies(),
        fetchPolicyHistory(20),
      ]);
      setGlobalSettings(settingsRes);
      setToolPermissions(toolsRes?.tools || []);
      setRiskRules(riskRes);
      setPoliciesList(allPolRes?.policies || []);
      setHistoryEvents(histRes?.events || []);
    } catch (err) {
      setFeedback({
        type: "error",
        text: err.response?.data?.detail || "Failed to load security policies from backend.",
      });
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadAllPolicyData();
  }, [loadAllPolicyData]);

  const toggleSettingFlag = (key) => {
    setGlobalSettings((prev) => (prev ? { ...prev, [key]: !prev[key] } : prev));
    setFeedback({ type: "", text: "" });
  };

  const handleSaveGlobalSettings = async () => {
    if (!globalSettings || saving) return;
    if (
      globalSettings.approval_expiration_hours < 1 ||
      globalSettings.approval_expiration_hours > 168
    ) {
      setFeedback({
        type: "error",
        text: "Approval expiration hours must be between 1 and 168.",
      });
      return;
    }

    setSaving(true);
    setFeedback({ type: "", text: "" });
    try {
      const payload = {
        detect_prompt_injection: globalSettings.detect_prompt_injection,
        enable_risk_evaluation: globalSettings.enable_risk_evaluation,
        enable_approval_workflow: globalSettings.enable_approval_workflow,
        block_sensitive_files: globalSettings.block_sensitive_files,
        require_approval_external_emails: globalSettings.require_approval_external_emails,
        auto_deny_after_24h: globalSettings.auto_deny_after_24h,
        default_unknown_action: "BLOCK",
        prompt_injection_sensitivity: globalSettings.prompt_injection_sensitivity,
        block_malicious_tool_instructions: globalSettings.block_malicious_tool_instructions,
        log_detection_findings: globalSettings.log_detection_findings,
        approval_expiration_hours: Number(globalSettings.approval_expiration_hours),
        revalidate_before_execution: true,
        block_unknown_tools: true,
        fail_closed: true,
        append_only_audit: true,
      };
      await saveGlobalSecuritySettings(payload);
      await loadAllPolicyData();
      setFeedback({
        type: "success",
        text: "Security policy settings saved and applied to the live security engine.",
      });
    } catch (err) {
      setFeedback({
        type: "error",
        text: err.response?.data?.detail || "Failed to save security settings.",
      });
    } finally {
      setSaving(false);
    }
  };

  const handleSaveToolPermissions = async () => {
    if (saving) return;
    setSaving(true);
    setFeedback({ type: "", text: "" });
    try {
      const payload = toolPermissions.map((t) => ({
        tool_name: t.tool_name,
        action: t.action,
        enabled: t.enabled,
      }));
      await saveToolPermissions(payload);
      await loadAllPolicyData();
      setFeedback({
        type: "success",
        text: "Tool permissions saved and enforced in the security engine.",
      });
    } catch (err) {
      setFeedback({
        type: "error",
        text: err.response?.data?.detail || "Failed to update tool permissions.",
      });
    } finally {
      setSaving(false);
    }
  };

  const handleSaveRiskRules = async () => {
    if (!riskRules || saving) return;
    const lowMax = Number(riskRules.low_max);
    const medMax = Number(riskRules.medium_max);
    const highMax = Number(riskRules.high_max);

    if (
      !Number.isInteger(lowMax) ||
      !Number.isInteger(medMax) ||
      !Number.isInteger(highMax) ||
      !(0 <= lowMax && lowMax < medMax && medMax < highMax && highMax <= 99)
    ) {
      setFeedback({
        type: "error",
        text: "Invalid risk thresholds: ensure 0 <= Low Max < Medium Max < High Max <= 99 with no overlaps or gaps.",
      });
      return;
    }

    setSaving(true);
    setFeedback({ type: "", text: "" });
    try {
      await saveRiskRules({
        low_max: lowMax,
        medium_max: medMax,
        high_max: highMax,
        low_behavior: riskRules.low_behavior,
        medium_behavior: riskRules.medium_behavior,
        high_behavior: riskRules.high_behavior,
        critical_behavior: riskRules.critical_behavior,
      });
      await loadAllPolicyData();
      setFeedback({
        type: "success",
        text: "Risk thresholds updated and synced with the risk assessment engine.",
      });
    } catch (err) {
      setFeedback({
        type: "error",
        text: err.response?.data?.detail || "Failed to update risk rules.",
      });
    } finally {
      setSaving(false);
    }
  };

  const handleTogglePolicyRecord = async (policy) => {
    setFeedback({ type: "", text: "" });
    try {
      await updatePolicyStatus(policy.id, !policy.is_enabled);
      await loadAllPolicyData();
      setFeedback({
        type: "success",
        text: `Policy '${policy.name}' ${!policy.is_enabled ? "enabled" : "disabled"}.`,
      });
    } catch (err) {
      setFeedback({
        type: "error",
        text: err.response?.data?.detail || "Unable to update policy status.",
      });
    }
  };

  const handleCreatePolicy = async (e) => {
    e.preventDefault();
    if (!newPolicyName.trim()) {
      setFeedback({ type: "error", text: "Policy name is required." });
      return;
    }
    setSaving(true);
    setFeedback({ type: "", text: "" });
    try {
      const cfg = newPolicyBlockTool.trim()
        ? { action: "BLOCK", tool_name: newPolicyBlockTool.trim() }
        : {};
      await createPolicy({
        name: newPolicyName.trim(),
        category: newPolicyCategory,
        description: newPolicyDesc.trim() || null,
        configuration_json: cfg,
        is_enabled: true,
      });
      setNewPolicyName("");
      setNewPolicyDesc("");
      setNewPolicyBlockTool("");
      setShowCreateForm(false);
      await loadAllPolicyData();
      setFeedback({ type: "success", text: "Custom policy created and activated." });
    } catch (err) {
      setFeedback({
        type: "error",
        text: err.response?.data?.detail || "Failed to create policy.",
      });
    } finally {
      setSaving(false);
    }
  };

  const handleDeletePolicyConfirm = async () => {
    if (!confirmDeletePolicy) return;
    const target = confirmDeletePolicy;
    setConfirmDeletePolicy(null);
    setFeedback({ type: "", text: "" });
    try {
      await deletePolicy(target.id);
      await loadAllPolicyData();
      setFeedback({ type: "success", text: `Custom policy '${target.name}' deleted.` });
    } catch (err) {
      setFeedback({
        type: "error",
        text: err.response?.data?.detail || "Unable to delete custom policy.",
      });
    }
  };

  const summary = globalSettings?.status_summary;

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Security Policies</h1>
          <p className="page-subtitle">Configure your security rules</p>
        </div>

        <button type="button" className="select-control" onClick={loadAllPolicyData}>
          Refresh
        </button>
      </div>

      <div className="tabs-bar" role="tablist" aria-label="Security policy categories">
        {TABS.map((tab) => (
          <button
            key={tab}
            type="button"
            role="tab"
            aria-selected={activeTab === tab}
            className={`tab-btn ${activeTab === tab ? "active" : ""}`}
            onClick={() => {
              setActiveTab(tab);
              setFeedback({ type: "", text: "" });
            }}
          >
            {tab}
          </button>
        ))}
      </div>

      {feedback.text ? (
        <div
          className={feedback.type === "error" ? "ai-error-banner" : "security-pill"}
          style={{ marginBottom: 16, width: "100%", justifyContent: "flex-start" }}
          role="status"
        >
          {feedback.type === "error" ? <AlertTriangle size={15} /> : <CheckCircle2 size={15} />}
          <span>{feedback.text}</span>
        </div>
      ) : null}

      {loading ? (
        <div className="card" style={{ padding: 24, color: "#77849A", fontSize: 13.5 }}>
          Loading security policy configuration...
        </div>
      ) : (
        <div className="policies-grid">
          <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
            {activeTab === "General" && globalSettings ? (
              <>
                <div className="card">
                  <div className="policy-section-header">
                    <h2 className="policy-section-title">Protection Settings</h2>
                    <StatusBadge
                      status={
                        summary?.overall_status === "ACTIVE" ? "ALLOWED" : "BLOCKED"
                      }
                    />
                  </div>

                  {[
                    {
                      key: "detect_prompt_injection",
                      label: "Detect prompt injection attempts",
                      desc: "Scan user messages and tool arguments using deterministic injection rules.",
                    },
                    {
                      key: "enable_risk_evaluation",
                      label: "Enable risk-based evaluation",
                      desc: "Escalate or block actions based on configured 0-100 risk thresholds.",
                    },
                    {
                      key: "enable_approval_workflow",
                      label: "Enable human-in-the-loop approval workflow",
                      desc: "Route medium/high risk actions to Approval Center (disabling fails closed to BLOCK).",
                    },
                    {
                      key: "block_sensitive_files",
                      label: "Block access to sensitive files",
                      desc: "Automatically deny credential, key, secret, and traversal file requests.",
                    },
                    {
                      key: "require_approval_external_emails",
                      label: "Require approval for external emails",
                      desc: "Escalate outbound emails outside internal company domains.",
                    },
                    {
                      key: "auto_deny_after_24h",
                      label: "Auto-deny after 24h (no response)",
                      desc: "Automatically expire unreviewed pending approval requests.",
                    },
                  ].map((item) => (
                    <div key={item.key} className="policy-row">
                      <div>
                        <div className="policy-label">{item.label}</div>
                        <div className="policy-desc">{item.desc}</div>
                      </div>
                      <button
                        type="button"
                        role="switch"
                        aria-checked={Boolean(globalSettings[item.key])}
                        aria-label={item.label}
                        className={`toggle-switch ${globalSettings[item.key] ? "on" : ""}`}
                        onClick={() => toggleSettingFlag(item.key)}
                      >
                        <span className="toggle-thumb" />
                      </button>
                    </div>
                  ))}

                  <div className="policy-row">
                    <div>
                      <div className="policy-label">Default Action for Unknown Tools</div>
                      <div className="policy-desc">
                        Unsupported or unrecognized tools are strictly blocked by default.
                      </div>
                    </div>
                    <StatusBadge status="BLOCK" />
                  </div>

                  <div className="policy-actions-footer">
                    <button
                      type="button"
                      className="btn btn-primary"
                      disabled={saving}
                      onClick={handleSaveGlobalSettings}
                    >
                      <Save size={14} />
                      <span>{saving ? "Saving..." : "Save Changes"}</span>
                    </button>
                  </div>
                </div>

                <div className="card">
                  <div className="policy-section-header">
                    <h2 className="policy-section-title">
                      Configured Database Policies ({policiesList.length})
                    </h2>
                    <button
                      type="button"
                      className="select-control"
                      onClick={() => setShowCreateForm((v) => !v)}
                    >
                      <Plus size={14} style={{ verticalAlign: "text-bottom", marginRight: 4 }} />
                      {showCreateForm ? "Cancel" : "New Policy"}
                    </button>
                  </div>

                  {showCreateForm ? (
                    <form
                      onSubmit={handleCreatePolicy}
                      style={{ padding: "14px 20px", borderBottom: "1px solid #eef2f8", backgroundColor: "#f8fafd" }}
                    >
                      <div className="settings-form-grid">
                        <div className="form-field">
                          <label className="form-label" htmlFor="new-policy-name">
                            Policy Name
                          </label>
                          <input
                            id="new-policy-name"
                            type="text"
                            className="text-input"
                            placeholder="e.g. block_delete_policy"
                            value={newPolicyName}
                            onChange={(e) => setNewPolicyName(e.target.value)}
                          />
                        </div>
                        <div className="form-field">
                          <label className="form-label" htmlFor="new-policy-cat">
                            Category
                          </label>
                          <select
                            id="new-policy-cat"
                            className="select-control"
                            value={newPolicyCategory}
                            onChange={(e) => setNewPolicyCategory(e.target.value)}
                          >
                            <option value="General">General</option>
                            <option value="Tool Permissions">Tool Permissions</option>
                            <option value="Risk Rules">Risk Rules</option>
                            <option value="Advanced">Advanced</option>
                          </select>
                        </div>
                        <div className="form-field">
                          <label className="form-label" htmlFor="new-policy-desc">
                            Description
                          </label>
                          <input
                            id="new-policy-desc"
                            type="text"
                            className="text-input"
                            placeholder="Policy purpose"
                            value={newPolicyDesc}
                            onChange={(e) => setNewPolicyDesc(e.target.value)}
                          />
                        </div>
                        <div className="form-field">
                          <label className="form-label" htmlFor="new-policy-block-tool">
                            Optional Explicit Block Tool
                          </label>
                          <select
                            id="new-policy-block-tool"
                            className="select-control"
                            value={newPolicyBlockTool}
                            onChange={(e) => setNewPolicyBlockTool(e.target.value)}
                          >
                            <option value="">None</option>
                            {toolPermissions.map((t) => (
                              <option key={t.tool_name} value={t.tool_name}>
                                Block {t.tool_name}
                              </option>
                            ))}
                          </select>
                        </div>
                      </div>
                      <div style={{ display: "flex", justifyContent: "flex-end", marginTop: 12 }}>
                        <button type="submit" className="btn btn-primary" disabled={saving}>
                          Create Policy
                        </button>
                      </div>
                    </form>
                  ) : null}

                  {policiesList.map((pol) => (
                    <div key={pol.id} className="policy-row">
                      <div>
                        <div className="policy-label">
                          {pol.name}{" "}
                          <span style={{ fontSize: 11.5, color: "#77849A", fontWeight: 500 }}>
                            ({pol.category})
                          </span>
                        </div>
                        <div className="policy-desc">
                          {pol.description || "Configured database security policy"} • Updated{" "}
                          {formatDateTime(pol.updated_at)}
                        </div>
                      </div>
                      <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                        {!CORE_POLICY_NAMES.has(pol.name) && (
                          <button
                            type="button"
                            className="dashboard-refresh-btn"
                            style={{ color: "#c5303e", borderColor: "#f3c1c6", padding: "5px 9px" }}
                            onClick={() => setConfirmDeletePolicy(pol)}
                            aria-label={`Delete ${pol.name}`}
                          >
                            <Trash2 size={13} />
                          </button>
                        )}
                        <button
                          type="button"
                          role="switch"
                          aria-checked={pol.is_enabled}
                          aria-label={`Toggle ${pol.name}`}
                          className={`toggle-switch ${pol.is_enabled ? "on" : ""}`}
                          onClick={() => handleTogglePolicyRecord(pol)}
                        >
                          <span className="toggle-thumb" />
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              </>
            ) : null}

            {activeTab === "Tool Permissions" ? (
              <div className="card">
                <div className="policy-section-header">
                  <h2 className="policy-section-title">Supported AI Tool Permissions</h2>
                  <span style={{ fontSize: 12, color: "#77849A" }}>
                    Unknown tools: <StatusBadge status="BLOCK" />
                  </span>
                </div>

                {toolPermissions.map((tool, index) => (
                  <div key={tool.tool_name} className="policy-row" style={{ alignItems: "center" }}>
                    <div style={{ flex: 1, minWidth: 0 }}>
                      <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                        <span className="policy-label" style={{ fontFamily: "monospace" }}>
                          {tool.tool_name}
                        </span>
                        <StatusBadge status={tool.risk_level} />
                      </div>
                      <div className="policy-desc">
                        {tool.description} • Updated {formatDateTime(tool.updated_at)}
                      </div>
                    </div>

                    <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                      <select
                        className="select-control"
                        value={tool.action}
                        aria-label={`Permission for ${tool.tool_name}`}
                        onChange={(e) => {
                          const next = e.target.value;
                          setToolPermissions((prev) =>
                            prev.map((item, idx) =>
                              idx === index ? { ...item, action: next } : item
                            )
                          );
                        }}
                      >
                        <option value="ALLOW">ALLOW</option>
                        <option value="REQUIRE_APPROVAL">REQUIRE_APPROVAL</option>
                        <option value="BLOCK">BLOCK</option>
                      </select>

                      <button
                        type="button"
                        role="switch"
                        aria-checked={tool.enabled}
                        aria-label={`Enable ${tool.tool_name}`}
                        className={`toggle-switch ${tool.enabled ? "on" : ""}`}
                        onClick={() =>
                          setToolPermissions((prev) =>
                            prev.map((item, idx) =>
                              idx === index ? { ...item, enabled: !item.enabled } : item
                            )
                          )
                        }
                      >
                        <span className="toggle-thumb" />
                      </button>
                    </div>
                  </div>
                ))}

                <div className="policy-actions-footer">
                  <button
                    type="button"
                    className="btn btn-primary"
                    disabled={saving}
                    onClick={handleSaveToolPermissions}
                  >
                    <Save size={14} />
                    <span>{saving ? "Saving..." : "Save Tool Permissions"}</span>
                  </button>
                </div>
              </div>
            ) : null}

            {activeTab === "Risk Rules" && riskRules ? (
              <div className="card">
                <div className="policy-section-header">
                  <h2 className="policy-section-title">Risk Score Thresholds (0–100)</h2>
                  <span style={{ fontSize: 12, color: "#77849A" }}>
                    Explicit BLOCK policies always override risk scores
                  </span>
                </div>

                <div className="risk-range-grid">
                  <div className="risk-range-box">
                    <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 8 }}>
                      <StatusBadge status="LOW" />
                      <span style={{ fontSize: 12, color: "#77849A" }}>
                        0 – {riskRules.low_max}
                      </span>
                    </div>
                    <label className="form-label" htmlFor="low-max-input">
                      Low Max Score
                    </label>
                    <input
                      id="low-max-input"
                      type="number"
                      min={0}
                      max={97}
                      className="text-input"
                      style={{ width: "100%", marginTop: 4 }}
                      value={riskRules.low_max}
                      onChange={(e) =>
                        setRiskRules((prev) => ({ ...prev, low_max: Number(e.target.value) }))
                      }
                    />
                  </div>

                  <div className="risk-range-box">
                    <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 8 }}>
                      <StatusBadge status="MEDIUM" />
                      <span style={{ fontSize: 12, color: "#77849A" }}>
                        {Number(riskRules.low_max) + 1} – {riskRules.medium_max}
                      </span>
                    </div>
                    <label className="form-label" htmlFor="med-max-input">
                      Medium Max Score
                    </label>
                    <input
                      id="med-max-input"
                      type="number"
                      min={1}
                      max={98}
                      className="text-input"
                      style={{ width: "100%", marginTop: 4 }}
                      value={riskRules.medium_max}
                      onChange={(e) =>
                        setRiskRules((prev) => ({ ...prev, medium_max: Number(e.target.value) }))
                      }
                    />
                  </div>

                  <div className="risk-range-box">
                    <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 8 }}>
                      <StatusBadge status="HIGH" />
                      <span style={{ fontSize: 12, color: "#77849A" }}>
                        {Number(riskRules.medium_max) + 1} – {riskRules.high_max}
                      </span>
                    </div>
                    <label className="form-label" htmlFor="high-max-input">
                      High Max Score
                    </label>
                    <input
                      id="high-max-input"
                      type="number"
                      min={2}
                      max={99}
                      className="text-input"
                      style={{ width: "100%", marginTop: 4 }}
                      value={riskRules.high_max}
                      onChange={(e) =>
                        setRiskRules((prev) => ({ ...prev, high_max: Number(e.target.value) }))
                      }
                    />
                  </div>

                  <div className="risk-range-box">
                    <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 8 }}>
                      <StatusBadge status="CRITICAL" />
                      <span style={{ fontSize: 12, color: "#77849A" }}>
                        {Number(riskRules.high_max) + 1} – 100
                      </span>
                    </div>
                    <label className="form-label" htmlFor="crit-behavior-select">
                      Critical Decision Behavior
                    </label>
                    <select
                      id="crit-behavior-select"
                      className="select-control"
                      style={{ width: "100%", marginTop: 4 }}
                      value={riskRules.critical_behavior}
                      onChange={(e) =>
                        setRiskRules((prev) => ({ ...prev, critical_behavior: e.target.value }))
                      }
                    >
                      <option value="BLOCK">BLOCK (Recommended)</option>
                      <option value="REQUIRE_APPROVAL">REQUIRE_APPROVAL</option>
                    </select>
                  </div>
                </div>

                <div className="policy-row">
                  <div>
                    <div className="policy-label">High Risk Decision Behavior</div>
                    <div className="policy-desc">Action taken when score falls inside High range</div>
                  </div>
                  <select
                    className="select-control"
                    value={riskRules.high_behavior}
                    onChange={(e) =>
                      setRiskRules((prev) => ({ ...prev, high_behavior: e.target.value }))
                    }
                  >
                    <option value="REQUIRE_APPROVAL">REQUIRE_APPROVAL</option>
                    <option value="BLOCK">BLOCK</option>
                  </select>
                </div>

                <div className="policy-actions-footer">
                  <button
                    type="button"
                    className="btn btn-primary"
                    disabled={saving}
                    onClick={handleSaveRiskRules}
                  >
                    <Save size={14} />
                    <span>{saving ? "Saving..." : "Save Risk Rules"}</span>
                  </button>
                </div>
              </div>
            ) : null}

            {activeTab === "Advanced" && globalSettings ? (
              <div className="card">
                <div className="policy-section-header">
                  <h2 className="policy-section-title">Advanced Enforcement Controls</h2>
                </div>

                <div className="policy-row">
                  <div>
                    <div className="policy-label">Prompt Injection Sensitivity</div>
                    <div className="policy-desc">
                      STRICT blocks any suspicious indicator; STANDARD escalates low-confidence matches.
                    </div>
                  </div>
                  <select
                    className="select-control"
                    value={globalSettings.prompt_injection_sensitivity}
                    onChange={(e) =>
                      setGlobalSettings((prev) => ({
                        ...prev,
                        prompt_injection_sensitivity: e.target.value,
                      }))
                    }
                  >
                    <option value="STANDARD">STANDARD</option>
                    <option value="STRICT">STRICT</option>
                  </select>
                </div>

                <div className="policy-row">
                  <div>
                    <div className="policy-label">Block Malicious Tool Instructions</div>
                    <div className="policy-desc">
                      Deny tool proposals flagged by the deterministic prompt injection detector.
                    </div>
                  </div>
                  <button
                    type="button"
                    role="switch"
                    aria-checked={globalSettings.block_malicious_tool_instructions}
                    className={`toggle-switch ${
                      globalSettings.block_malicious_tool_instructions ? "on" : ""
                    }`}
                    onClick={() => toggleSettingFlag("block_malicious_tool_instructions")}
                  >
                    <span className="toggle-thumb" />
                  </button>
                </div>

                <div className="policy-row">
                  <div>
                    <div className="policy-label">Approval Expiration Duration (Hours)</div>
                    <div className="policy-desc">
                      Pending Approval Center requests expire automatically after this window.
                    </div>
                  </div>
                  <input
                    type="number"
                    min={1}
                    max={168}
                    className="text-input"
                    style={{ width: 92 }}
                    value={globalSettings.approval_expiration_hours}
                    onChange={(e) =>
                      setGlobalSettings((prev) => ({
                        ...prev,
                        approval_expiration_hours: Number(e.target.value),
                      }))
                    }
                  />
                </div>

                {[
                  "Fail-closed enforcement when policy evaluation fails (Mandatory)",
                  "Always block unknown tools & prevent auto-registration from Ollama (Mandatory)",
                  "Revalidate current policies before executing approved actions (Mandatory)",
                  "Append-only Audit Trail recording (Mandatory)",
                ].map((label) => (
                  <div key={label} className="policy-row">
                    <div className="policy-label">{label}</div>
                    <StatusBadge status="ALLOWED" />
                  </div>
                ))}

                <div className="policy-actions-footer">
                  <button
                    type="button"
                    className="btn btn-primary"
                    disabled={saving}
                    onClick={handleSaveGlobalSettings}
                  >
                    <Save size={14} />
                    <span>{saving ? "Saving..." : "Save Advanced Settings"}</span>
                  </button>
                </div>
              </div>
            ) : null}

            {historyEvents.length > 0 ? (
              <div className="card">
                <div className="policy-section-header">
                  <h2 className="policy-section-title">Recent Policy Change History</h2>
                </div>
                {historyEvents.slice(0, 6).map((ev) => (
                  <div key={ev.id} className="policy-row">
                    <div>
                      <div className="policy-label">{ev.event_type}</div>
                      <div className="policy-desc">{ev.details}</div>
                    </div>
                    <span style={{ fontSize: 11.5, color: "#77849A", whiteSpace: "nowrap" }}>
                      {formatDateTime(ev.created_at)}
                    </span>
                  </div>
                ))}
              </div>
            ) : null}
          </div>

          <aside className="card policy-status-card">
            <div className="policy-status-icon">
              <ShieldCheck size={26} />
            </div>
            <p className="policy-status-text">
              {summary?.overall_status === "ACTIVE"
                ? "Your policies are active and up to date."
                : "Fail-closed mode: a core policy is disabled."}
            </p>

            {summary ? (
              <div className="policy-status-metrics">
                <div className="policy-status-metric-box">
                  <div className="sim-result-label">Active Policies</div>
                  <div className="sim-result-value">
                    {summary.active_policies_count} / {summary.total_policies_count}
                  </div>
                </div>
                <div className="policy-status-metric-box">
                  <div className="sim-result-label">Prompt Injection</div>
                  <div className="sim-result-value">
                    {summary.prompt_injection_enabled ? "Enabled" : "Disabled"}
                  </div>
                </div>
                <div className="policy-status-metric-box">
                  <div className="sim-result-label">Allowed Tools</div>
                  <div className="sim-result-value">{summary.allowed_tools_count}</div>
                </div>
                <div className="policy-status-metric-box">
                  <div className="sim-result-label">Approval Tools</div>
                  <div className="sim-result-value">{summary.approval_required_tools_count}</div>
                </div>
                <div className="policy-status-metric-box">
                  <div className="sim-result-label">Blocked Tools</div>
                  <div className="sim-result-value">{summary.blocked_tools_count}</div>
                </div>
                <div className="policy-status-metric-box">
                  <div className="sim-result-label">Critical Score</div>
                  <div className="sim-result-value">
                    {summary.risk_thresholds?.critical_min ?? 80}–100
                  </div>
                </div>
              </div>
            ) : null}

            <div className="policy-updated" style={{ marginTop: 14 }}>
              <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                <Clock size={13} />
                <span>Last updated:</span>
              </span>
              <span>{formatDateTime(summary?.last_updated)}</span>
            </div>
          </aside>
        </div>
      )}

      {confirmDeletePolicy && (
        <div className="modal-backdrop" onClick={() => setConfirmDeletePolicy(null)}>
          <div className="modal-card" style={{ maxWidth: 440 }} onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h2 className="panel-title">
                <AlertTriangle size={18} color="#c5303e" />
                Delete Custom Policy?
              </h2>
            </div>
            <p style={{ fontSize: 13.5, color: "#475569", margin: 0 }}>
              Delete custom security policy <strong>{confirmDeletePolicy.name}</strong>? Core system
              policies remain active and this action is recorded in the Audit Trail.
            </p>
            <div className="modal-actions">
              <button
                type="button"
                className="dashboard-refresh-btn"
                onClick={() => setConfirmDeletePolicy(null)}
              >
                Cancel
              </button>
              <button
                type="button"
                className="btn btn-primary"
                style={{ backgroundColor: "#e34d59", borderColor: "#e34d59" }}
                onClick={handleDeletePolicyConfirm}
              >
                Confirm Delete
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

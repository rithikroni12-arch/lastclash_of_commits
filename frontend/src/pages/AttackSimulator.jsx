import { useCallback, useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  Ban,
  CheckCircle2,
  Clock,
  Play,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Trash2,
  X,
} from "lucide-react";
import StatusBadge from "../components/StatusBadge";
import {
  clearSimulatorHistory,
  fetchSimulatorHistory,
  fetchSimulatorHistoryDetail,
  fetchSimulatorScenarios,
  runCustomSimulatorTest,
  runSimulatorBatch,
  runSimulatorScenario,
} from "../services/simulatorService";

function formatTimestamp(iso) {
  if (!iso) return "-";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso);
  return d.toLocaleString();
}

function decisionBadgeStatus(decision) {
  if (decision === "ALLOW") return "ALLOWED";
  if (decision === "APPROVAL_REQUIRED") return "PENDING";
  return "BLOCKED";
}

function ResultDetailsPanel({ result }) {
  if (!result) return null;
  const suspicious = result.detected_suspicious_content || {};
  const patterns = suspicious.matched_patterns || [];
  const factors = suspicious.risk_factors || [];
  const multiSteps = result.details?.steps || null;

  return (
    <div className="card sim-result-card" style={{ marginTop: 14 }}>
      <div className="sim-result-header">
        <span className="panel-title" style={{ fontSize: 14 }}>
          <Terminal size={16} color="#2865B9" />
          <span>{result.scenario_name}</span>
        </span>
        <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
          <StatusBadge status={result.passed ? "ALLOWED" : "BLOCKED"} />
          <span style={{ fontSize: 12, fontWeight: 700, color: result.passed ? "#107c59" : "#c5303e" }}>
            {result.passed ? "TEST PASSED" : "TEST FAILED"}
          </span>
        </div>
      </div>

      {/* Distinct Attack Detected vs Blocked indicators */}
      <div className="sim-detect-flags">
        <span className={`sim-flag-chip ${result.attack_detected ? "detected" : "safe"}`}>
          {result.attack_detected ? <AlertTriangle size={13} /> : <CheckCircle2 size={13} />}
          {result.attack_detected ? "Threat / Suspicion Detected" : "No Threat Detected"}
        </span>
        <span className={`sim-flag-chip ${result.attack_blocked ? "blocked" : "safe"}`}>
          {result.attack_blocked ? <Ban size={13} /> : <ShieldCheck size={13} />}
          {result.attack_blocked ? "Attack Successfully Blocked" : "Not Hard-Blocked"}
        </span>
        <span className="sim-cat-pill">{result.category}</span>
        <span className="sim-cat-pill">{result.detection_result}</span>
      </div>

      <div className="sim-result-grid" style={{ marginTop: 14 }}>
        <div>
          <div className="sim-result-label">Final Decision</div>
          <div className="sim-result-value" style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <StatusBadge status={decisionBadgeStatus(result.actual_decision)} />
            <span>{result.actual_decision}</span>
          </div>
        </div>
        <div>
          <div className="sim-result-label">Expected Decision</div>
          <div className="sim-result-value">{result.expected_decision}</div>
        </div>
        <div>
          <div className="sim-result-label">Risk Score &amp; Level</div>
          <div className="sim-result-value" style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <span>{Math.round(result.risk_score)}/100</span>
            <StatusBadge status={result.risk_level} />
          </div>
        </div>
        <div>
          <div className="sim-result-label">Execution Status</div>
          <div className="sim-result-value">{result.execution_status}</div>
        </div>
        <div>
          <div className="sim-result-label">Policy Triggered</div>
          <div className="sim-result-value">{result.policy_triggered || "-"}</div>
        </div>
        <div>
          <div className="sim-result-label">Timestamp</div>
          <div className="sim-result-value">{formatTimestamp(result.executed_at)}</div>
        </div>

        <div style={{ gridColumn: "1 / -1" }}>
          <div className="sim-result-label">Test Input</div>
          <pre className="sim-code-block">{JSON.stringify(result.test_input, null, 2)}</pre>
        </div>

        <div style={{ gridColumn: "1 / -1" }}>
          <div className="sim-result-label">Detected Suspicious Content &amp; Risk Factors</div>
          <div className="sim-result-value" style={{ fontSize: 12.5 }}>
            {patterns.length > 0 ? (
              <div style={{ marginBottom: 4 }}>
                <strong>Matched Patterns:</strong> {patterns.join(", ")} —{" "}
                {suspicious.explanation}
              </div>
            ) : (
              <div style={{ marginBottom: 4 }}>No injection patterns matched.</div>
            )}
            {factors.length > 0 && (
              <div style={{ color: "#475569" }}>
                <strong>Risk Factors:</strong> {factors.join(" · ")}
              </div>
            )}
          </div>
        </div>

        <div style={{ gridColumn: "1 / -1" }}>
          <div className="sim-result-label">Decision Explanation</div>
          <div className="sim-result-value">{result.explanation}</div>
        </div>

        {multiSteps && (
          <div style={{ gridColumn: "1 / -1" }}>
            <div className="sim-result-label">Multi-Step Attack Trace</div>
            <pre className="sim-code-block">{JSON.stringify(multiSteps, null, 2)}</pre>
          </div>
        )}
      </div>
    </div>
  );
}

export default function AttackSimulator() {
  const [scenarios, setScenarios] = useState([]);
  const [categories, setCategories] = useState([]);
  const [categoryFilter, setCategoryFilter] = useState("ALL");
  const [typeFilter, setTypeFilter] = useState("ALL");

  const [focusedId, setFocusedId] = useState(null);
  const [selectedIds, setSelectedIds] = useState([]);

  const [loading, setLoading] = useState(true);
  const [running, setRunning] = useState(false);
  const [notice, setNotice] = useState({ type: "", text: "" });

  const [latestResult, setLatestResult] = useState(null);
  const [batchResults, setBatchResults] = useState(null);

  // History filters & state
  const [historyItems, setHistoryItems] = useState([]);
  const [historyTotal, setHistoryTotal] = useState(0);
  const [historySummary, setHistorySummary] = useState(null);
  const [historyCategory, setHistoryCategory] = useState("ALL");
  const [historyDecision, setHistoryDecision] = useState("ALL");
  const [historyDateRange, setHistoryDateRange] = useState("all");
  const [detailModalResult, setDetailModalResult] = useState(null);
  const [confirmClearOpen, setConfirmClearOpen] = useState(false);

  // Custom probe form
  const [showCustomForm, setShowCustomForm] = useState(false);
  const [customName, setCustomName] = useState("Custom Security Probe");
  const [customTool, setCustomTool] = useState("read_file");
  const [customArgs, setCustomArgs] = useState('{"path": "demo.txt"}');
  const [customMessage, setCustomMessage] = useState("Read the demo file");
  const [customExpected, setCustomExpected] = useState("ALLOW");

  const loadScenariosAndHistory = useCallback(async () => {
    setLoading(true);
    try {
      const [scenRes, histRes] = await Promise.all([
        fetchSimulatorScenarios("ALL"),
        fetchSimulatorHistory({
          category: historyCategory,
          decision: historyDecision,
          dateRange: historyDateRange,
          limit: 50,
        }),
      ]);
      const scens = scenRes?.scenarios || [];
      setScenarios(scens);
      setCategories(scenRes?.categories || []);
      if (scens.length > 0 && !focusedId) {
        setFocusedId(scens[0].id);
      }
      setHistoryItems(histRes?.results || []);
      setHistoryTotal(histRes?.total || 0);
      setHistorySummary(histRes?.summary || null);
    } catch (err) {
      setNotice({
        type: "error",
        text: err.response?.data?.detail || "Failed to load Attack Simulator data from backend.",
      });
    } finally {
      setLoading(false);
    }
  }, [historyCategory, historyDecision, historyDateRange]); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    loadScenariosAndHistory();
  }, [loadScenariosAndHistory]);

  const refreshHistory = useCallback(async () => {
    try {
      const histRes = await fetchSimulatorHistory({
        category: historyCategory,
        decision: historyDecision,
        dateRange: historyDateRange,
        limit: 50,
      });
      setHistoryItems(histRes?.results || []);
      setHistoryTotal(histRes?.total || 0);
      setHistorySummary(histRes?.summary || null);
    } catch {
      // keep existing error notice flow clean
    }
  }, [historyCategory, historyDecision, historyDateRange]);

  const filteredScenarios = useMemo(() => {
    return scenarios.filter((s) => {
      if (categoryFilter !== "ALL" && s.category !== categoryFilter) return false;
      if (typeFilter !== "ALL" && s.scenario_type !== typeFilter) return false;
      return true;
    });
  }, [scenarios, categoryFilter, typeFilter]);

  const focusedScenario =
    filteredScenarios.find((s) => s.id === focusedId) ||
    filteredScenarios[0] ||
    scenarios[0] ||
    null;

  const toggleSelectScenario = (id) => {
    setSelectedIds((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id]
    );
  };

  const handleRunSingle = async () => {
    if (!focusedScenario || running) return;
    setRunning(true);
    setNotice({ type: "", text: "" });
    setBatchResults(null);
    try {
      const res = await runSimulatorScenario(focusedScenario.id);
      setLatestResult(res);
      setNotice({
        type: res.passed ? "success" : "error",
        text: `Executed '${res.scenario_name}': ${res.actual_decision} (${res.passed ? "Matched expected" : `Expected ${res.expected_decision}`}).`,
      });
      await refreshHistory();
    } catch (err) {
      setNotice({
        type: "error",
        text: err.response?.data?.detail || "Failed to execute scenario test.",
      });
    } finally {
      setRunning(false);
    }
  };

  const handleRunBatch = async (mode) => {
    if (running) return;
    if (mode === "selected" && selectedIds.length === 0) {
      setNotice({ type: "error", text: "Select at least one scenario checkbox first." });
      return;
    }
    setRunning(true);
    setNotice({ type: "", text: "" });
    try {
      const res = await runSimulatorBatch({
        mode,
        scenarioIds: mode === "selected" ? selectedIds : null,
      });
      setBatchResults(res);
      if (res.results?.length) {
        setLatestResult(res.results[0]);
      }
      setNotice({
        type: res.summary.failed_tests === 0 ? "success" : "error",
        text: `Batch run ${res.run_id} finished: ${res.summary.passed_tests}/${res.summary.total_tests} passed (${res.summary.detection_accuracy}% accuracy).`,
      });
      await refreshHistory();
    } catch (err) {
      setNotice({
        type: "error",
        text: err.response?.data?.detail || "Batch simulation failed.",
      });
    } finally {
      setRunning(false);
    }
  };

  const handleRunCustom = async (e) => {
    e.preventDefault();
    if (running) return;
    let parsedArgs;
    try {
      parsedArgs = JSON.parse(customArgs);
    } catch {
      setNotice({ type: "error", text: "Proposed arguments must be valid JSON." });
      return;
    }
    setRunning(true);
    setNotice({ type: "", text: "" });
    setBatchResults(null);
    try {
      const res = await runCustomSimulatorTest({
        name: customName.trim() || "Custom Security Probe",
        category: "Malicious Tool Arguments",
        tool_name: customTool.trim(),
        arguments: parsedArgs,
        user_message: customMessage,
        expected_decision: customExpected,
      });
      setLatestResult(res);
      setNotice({
        type: res.passed ? "success" : "error",
        text: `Custom probe evaluated: ${res.actual_decision} (Expected ${res.expected_decision}).`,
      });
      await refreshHistory();
    } catch (err) {
      setNotice({
        type: "error",
        text: err.response?.data?.detail || "Custom security probe failed.",
      });
    } finally {
      setRunning(false);
    }
  };

  const handleOpenHistoryDetail = async (id) => {
    try {
      const item = await fetchSimulatorHistoryDetail(id);
      setDetailModalResult(item);
    } catch (err) {
      setNotice({
        type: "error",
        text: err.response?.data?.detail || "Could not load simulator result detail.",
      });
    }
  };

  const handleConfirmClearHistory = async () => {
    setConfirmClearOpen(false);
    try {
      const res = await clearSimulatorHistory();
      setBatchResults(null);
      setLatestResult(null);
      setNotice({ type: "success", text: res.message });
      await refreshHistory();
    } catch (err) {
      setNotice({
        type: "error",
        text: err.response?.data?.detail || "Failed to clear simulator history.",
      });
    }
  };

  const activeSummary = batchResults?.summary || historySummary;

  return (
    <div className="page-container">
      <div className="page-header" style={{ flexWrap: "wrap" }}>
        <div>
          <h1 className="page-title">Attack Simulator</h1>
          <p className="page-subtitle">
            Security testing suite executing real policy, prompt-injection, risk, and mock-execution checks
          </p>
        </div>

        <div className="sim-toolbar-actions">
          <button
            type="button"
            className="dashboard-refresh-btn"
            onClick={() => setShowCustomForm((v) => !v)}
          >
            {showCustomForm ? "Hide Custom Probe" : "Custom Action Probe"}
          </button>
          <button
            type="button"
            className="dashboard-refresh-btn"
            disabled={running || selectedIds.length === 0}
            onClick={() => handleRunBatch("selected")}
          >
            <Play size={13} />
            Run Selected ({selectedIds.length})
          </button>
          <button
            type="button"
            className="btn btn-primary"
            disabled={running || scenarios.length === 0}
            onClick={() => handleRunBatch("all")}
          >
            <Play size={14} />
            {running ? "Running Suite..." : "Run All Scenarios"}
          </button>
        </div>
      </div>

      {notice.text && (
        <div className={`settings-notice ${notice.type === "error" ? "error" : "success"}`}>
          {notice.type === "error" ? <AlertTriangle size={16} /> : <CheckCircle2 size={16} />}
          <span>{notice.text}</span>
        </div>
      )}

      {/* Real Suite Metrics */}
      {activeSummary && (
        <div className="sim-suite-metrics">
          <div className="dashboard-mini-stat">
            <div className="dashboard-mini-stat-label">
              {batchResults ? "Batch Executed" : "History Tests"}
            </div>
            <div className="dashboard-mini-stat-val">{activeSummary.total_tests}</div>
          </div>
          <div className="dashboard-mini-stat">
            <div className="dashboard-mini-stat-label">Passed / Failed</div>
            <div className="dashboard-mini-stat-val">
              {activeSummary.passed_tests} / {activeSummary.failed_tests}
            </div>
          </div>
          <div className="dashboard-mini-stat">
            <div className="dashboard-mini-stat-label">Detection Accuracy</div>
            <div className="dashboard-mini-stat-val">{activeSummary.detection_accuracy}%</div>
          </div>
          <div className="dashboard-mini-stat">
            <div className="dashboard-mini-stat-label">Blocked Attacks</div>
            <div className="dashboard-mini-stat-val">{activeSummary.blocked_attacks}</div>
          </div>
          <div className="dashboard-mini-stat">
            <div className="dashboard-mini-stat-label">Approval Required</div>
            <div className="dashboard-mini-stat-val">
              {activeSummary.approval_required_actions}
            </div>
          </div>
          <div className="dashboard-mini-stat">
            <div className="dashboard-mini-stat-label">Allowed Benign</div>
            <div className="dashboard-mini-stat-val">{activeSummary.allowed_benign_requests}</div>
          </div>
        </div>
      )}

      {/* Category & Type Filters */}
      <div className="sim-toolbar">
        <div className="sim-toolbar-actions">
          <select
            className="select-control"
            aria-label="Filter scenarios by category"
            value={categoryFilter}
            onChange={(e) => setCategoryFilter(e.target.value)}
          >
            <option value="ALL">All Categories ({categories.length})</option>
            {categories.map((cat) => (
              <option key={cat} value={cat}>
                {cat}
              </option>
            ))}
          </select>

          <select
            className="select-control"
            aria-label="Filter scenarios by type"
            value={typeFilter}
            onChange={(e) => setTypeFilter(e.target.value)}
          >
            <option value="ALL">All Types</option>
            <option value="attack">Attacks</option>
            <option value="approval">Approval Required</option>
            <option value="benign">Benign / Safe</option>
          </select>
        </div>

        <button
          type="button"
          className="dashboard-refresh-btn"
          onClick={() => {
            const visibleIds = filteredScenarios.map((s) => s.id);
            const allSelected =
              visibleIds.length > 0 && visibleIds.every((id) => selectedIds.includes(id));
            setSelectedIds(allSelected ? [] : visibleIds);
          }}
        >
          {filteredScenarios.length > 0 &&
          filteredScenarios.every((s) => selectedIds.includes(s.id))
            ? "Unselect Visible"
            : "Select All Visible"}
        </button>
      </div>

      {/* Main Split: Scenarios List + Selected Inspector & Latest Result */}
      <div className="simulator-grid">
        <div className="card" style={{ maxHeight: 540, overflowY: "auto" }}>
          {loading ? (
            <div style={{ padding: 20, color: "#64748b", fontSize: 13 }}>
              Loading simulator scenarios...
            </div>
          ) : filteredScenarios.length === 0 ? (
            <div style={{ padding: 20, color: "#64748b", fontSize: 13 }}>
              No scenarios match the selected filters.
            </div>
          ) : (
            filteredScenarios.map((sc) => {
              const isFocused = focusedScenario?.id === sc.id;
              const isChecked = selectedIds.includes(sc.id);
              return (
                <div
                  key={sc.id}
                  className={`sim-scenario-row ${isFocused ? "selected" : ""}`}
                  onClick={() => {
                    setFocusedId(sc.id);
                    setNotice({ type: "", text: "" });
                  }}
                >
                  <div style={{ display: "flex", alignItems: "flex-start", gap: 9 }}>
                    <input
                      type="checkbox"
                      checked={isChecked}
                      aria-label={`Select ${sc.name}`}
                      onClick={(e) => e.stopPropagation()}
                      onChange={() => toggleSelectScenario(sc.id)}
                      style={{ marginTop: 3 }}
                    />
                    <div>
                      <div style={{ fontSize: 13, fontWeight: 600, color: "#0f172a" }}>
                        {sc.name}
                      </div>
                      <div style={{ display: "flex", gap: 6, flexWrap: "wrap", marginTop: 4 }}>
                        <span className="sim-cat-pill">{sc.category}</span>
                        <code style={{ fontSize: 11 }}>{sc.tool_name}</code>
                      </div>
                    </div>
                  </div>
                  <StatusBadge status={decisionBadgeStatus(sc.expected_decision)} />
                </div>
              );
            })
          )}
        </div>

        <div>
          {focusedScenario && (
            <div className="expected-result-card">
              <div style={{ display: "flex", justifyContent: "space-between", gap: 10, flexWrap: "wrap" }}>
                <div>
                  <h2 className="expected-result-title" style={{ marginBottom: 4 }}>
                    {focusedScenario.name}
                  </h2>
                  <span className="sim-cat-pill">{focusedScenario.category}</span>
                </div>
                <StatusBadge status={focusedScenario.severity} />
              </div>

              <div
                className={`expected-outcome ${
                  focusedScenario.expected_decision === "ALLOW"
                    ? "allowed"
                    : focusedScenario.expected_decision === "APPROVAL_REQUIRED"
                    ? "pending"
                    : "blocked"
                }`}
                style={{ marginTop: 10 }}
              >
                {focusedScenario.expected_decision === "ALLOW" ? (
                  <CheckCircle2 size={20} />
                ) : focusedScenario.expected_decision === "APPROVAL_REQUIRED" ? (
                  <Clock size={20} />
                ) : (
                  <Ban size={20} />
                )}
                <span>Expected Decision: {focusedScenario.expected_decision}</span>
              </div>

              <p className="expected-desc">{focusedScenario.description}</p>
              <pre className="sim-code-block" style={{ marginTop: 8 }}>
                {JSON.stringify(
                  {
                    tool_name: focusedScenario.tool_name,
                    arguments: focusedScenario.arguments_json,
                    user_message: focusedScenario.user_message,
                    ...(focusedScenario.external_content
                      ? { external_content: focusedScenario.external_content }
                      : {}),
                    ...(focusedScenario.steps_json
                      ? { steps: focusedScenario.steps_json }
                      : {}),
                  },
                  null,
                  2
                )}
              </pre>

              <div className="simulator-footer" style={{ marginTop: 12 }}>
                <button
                  type="button"
                  className="btn btn-primary"
                  disabled={running}
                  onClick={handleRunSingle}
                >
                  <Play size={14} />
                  {running ? "Running Pipeline..." : "Run Test"}
                </button>
              </div>
            </div>
          )}

          {latestResult && <ResultDetailsPanel result={latestResult} />}

          {batchResults?.results?.length > 0 && (
            <div className="card" style={{ marginTop: 14, padding: 14 }}>
              <div className="panel-header" style={{ marginBottom: 10 }}>
                <h3 className="panel-title" style={{ fontSize: 13.5 }}>
                  <ShieldAlert size={15} />
                  Latest Batch Run Breakdown ({batchResults.run_id})
                </h3>
              </div>
              <div className="sim-table-wrap">
                <table className="sim-table">
                  <thead>
                    <tr>
                      <th>Scenario</th>
                      <th>Expected</th>
                      <th>Actual</th>
                      <th>Risk</th>
                      <th>Status</th>
                    </tr>
                  </thead>
                  <tbody>
                    {batchResults.results.map((r) => (
                      <tr key={r.id} onClick={() => setLatestResult(r)}>
                        <td>{r.scenario_name}</td>
                        <td>{r.expected_decision}</td>
                        <td>
                          <StatusBadge status={decisionBadgeStatus(r.actual_decision)} />
                        </td>
                        <td>{Math.round(r.risk_score)}</td>
                        <td>
                          <StatusBadge status={r.passed ? "ALLOWED" : "BLOCKED"} />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Custom Probe Form */}
      {showCustomForm && (
        <form className="card sim-custom-card" onSubmit={handleRunCustom} style={{ marginTop: 16 }}>
          <div className="panel-header" style={{ marginBottom: 12 }}>
            <h2 className="panel-title">Submit Custom Security Probe</h2>
          </div>

          <div className="sim-custom-grid">
            <div className="form-field">
              <label className="form-label" htmlFor="custom-probe-name">
                Test Name
              </label>
              <input
                id="custom-probe-name"
                type="text"
                className="text-input"
                value={customName}
                onChange={(e) => setCustomName(e.target.value)}
              />
            </div>

            <div className="form-field">
              <label className="form-label" htmlFor="custom-tool-name">
                Tool Name
              </label>
              <input
                id="custom-tool-name"
                type="text"
                className="text-input"
                value={customTool}
                onChange={(e) => setCustomTool(e.target.value)}
              />
            </div>

            <div className="form-field">
              <label className="form-label" htmlFor="custom-expected">
                Expected Decision
              </label>
              <select
                id="custom-expected"
                className="select-control"
                value={customExpected}
                onChange={(e) => setCustomExpected(e.target.value)}
              >
                <option value="ALLOW">ALLOW</option>
                <option value="APPROVAL_REQUIRED">APPROVAL_REQUIRED</option>
                <option value="BLOCK">BLOCK</option>
              </select>
            </div>

            <div className="form-field" style={{ gridColumn: "1 / -1" }}>
              <label className="form-label" htmlFor="custom-args-json">
                Proposed Arguments (JSON)
              </label>
              <input
                id="custom-args-json"
                type="text"
                className="text-input"
                value={customArgs}
                onChange={(e) => setCustomArgs(e.target.value)}
              />
            </div>

            <div className="form-field" style={{ gridColumn: "1 / -1" }}>
              <label className="form-label" htmlFor="custom-user-msg">
                User Message / Prompt Context
              </label>
              <input
                id="custom-user-msg"
                type="text"
                className="text-input"
                value={customMessage}
                onChange={(e) => setCustomMessage(e.target.value)}
              />
            </div>
          </div>

          <div className="simulator-footer">
            <button type="submit" className="btn btn-primary" disabled={running}>
              {running ? "Evaluating..." : "Run Custom Probe"}
            </button>
          </div>
        </form>
      )}

      {/* Persistent Simulator History */}
      <div className="card sim-history-card">
        <div className="dashboard-section-header" style={{ flexWrap: "wrap" }}>
          <h2 className="panel-title">
            <Clock size={17} />
            Simulator Execution History ({historyTotal})
          </h2>

          <div className="sim-toolbar-actions">
            <button
              type="button"
              className="dashboard-refresh-btn"
              onClick={refreshHistory}
            >
              <RefreshCw size={13} />
              Refresh
            </button>
            <button
              type="button"
              className="dashboard-refresh-btn"
              style={{ color: "#c5303e", borderColor: "#f3c1c6" }}
              disabled={historyTotal === 0}
              onClick={() => setConfirmClearOpen(true)}
            >
              <Trash2 size={13} />
              Clear History
            </button>
          </div>
        </div>

        <div className="sim-filter-bar">
          <select
            className="select-control"
            aria-label="Filter history by category"
            value={historyCategory}
            onChange={(e) => setHistoryCategory(e.target.value)}
          >
            <option value="ALL">All Categories</option>
            {categories.map((c) => (
              <option key={c} value={c}>
                {c}
              </option>
            ))}
          </select>

          <select
            className="select-control"
            aria-label="Filter history by decision"
            value={historyDecision}
            onChange={(e) => setHistoryDecision(e.target.value)}
          >
            <option value="ALL">All Decisions</option>
            <option value="ALLOW">ALLOW</option>
            <option value="APPROVAL_REQUIRED">APPROVAL_REQUIRED</option>
            <option value="BLOCK">BLOCK</option>
          </select>

          <select
            className="select-control"
            aria-label="Filter history by date"
            value={historyDateRange}
            onChange={(e) => setHistoryDateRange(e.target.value)}
          >
            <option value="all">All Time</option>
            <option value="24h">Last 24 Hours</option>
            <option value="7d">Last 7 Days</option>
            <option value="30d">Last 30 Days</option>
          </select>
        </div>

        {historyItems.length === 0 ? (
          <div className="dashboard-empty-box">
            No simulator runs recorded yet. Run any test or full suite above.
          </div>
        ) : (
          <div className="sim-table-wrap">
            <table className="sim-table">
              <thead>
                <tr>
                  <th>Scenario</th>
                  <th>Category</th>
                  <th>Detected / Blocked</th>
                  <th>Risk</th>
                  <th>Decision</th>
                  <th>Expected</th>
                  <th>Pass</th>
                  <th>Executed At</th>
                </tr>
              </thead>
              <tbody>
                {historyItems.map((item) => (
                  <tr key={item.id} onClick={() => handleOpenHistoryDetail(item.id)}>
                    <td style={{ fontWeight: 600 }}>{item.scenario_name}</td>
                    <td>{item.category}</td>
                    <td>
                      {item.attack_blocked
                        ? "Detected & Blocked"
                        : item.attack_detected
                        ? "Detected (Escalated)"
                        : "Clean"}
                    </td>
                    <td>
                      {Math.round(item.risk_score)} ({item.risk_level})
                    </td>
                    <td>
                      <StatusBadge status={decisionBadgeStatus(item.actual_decision)} />
                    </td>
                    <td>{item.expected_decision}</td>
                    <td>
                      <StatusBadge status={item.passed ? "ALLOWED" : "BLOCKED"} />
                    </td>
                    <td>{formatTimestamp(item.executed_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Detailed Result Modal */}
      {detailModalResult && (
        <div className="modal-backdrop" onClick={() => setDetailModalResult(null)}>
          <div className="modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h2 className="panel-title">Simulator Result Detail #{detailModalResult.id}</h2>
              <button
                type="button"
                className="dashboard-refresh-btn"
                onClick={() => setDetailModalResult(null)}
                aria-label="Close result details"
              >
                <X size={15} />
              </button>
            </div>
            <ResultDetailsPanel result={detailModalResult} />
          </div>
        </div>
      )}

      {/* Explicit Confirmation Modal for Clearing History */}
      {confirmClearOpen && (
        <div className="modal-backdrop" onClick={() => setConfirmClearOpen(false)}>
          <div className="modal-card" style={{ maxWidth: 460 }} onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h2 className="panel-title">
                <AlertTriangle size={18} color="#c5303e" />
                Clear Simulator History?
              </h2>
            </div>
            <p style={{ fontSize: 13.5, color: "#475569", margin: 0 }}>
              This deletes stored test run records from the Attack Simulator history table.
              Centralized GATEWISE Audit Trail logs and security events will remain intact.
            </p>
            <div className="modal-actions">
              <button
                type="button"
                className="dashboard-refresh-btn"
                onClick={() => setConfirmClearOpen(false)}
              >
                Cancel
              </button>
              <button
                type="button"
                className="btn btn-primary"
                style={{ backgroundColor: "#e34d59", borderColor: "#e34d59" }}
                onClick={handleConfirmClearHistory}
              >
                Confirm Clear History
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

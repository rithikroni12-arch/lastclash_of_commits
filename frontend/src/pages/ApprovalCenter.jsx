import { useCallback, useEffect, useRef, useState } from "react";
import { useParams, useSearchParams } from "react-router-dom";
import {
  AlertTriangle,
  Ban,
  Check,
  CheckCircle2,
  Clock,
  Eye,
  Mail,
  Search,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  X,
} from "lucide-react";
import MetricCard from "../components/MetricCard";
import StatusBadge from "../components/StatusBadge";
import {
  approveAndSendRequest,
  approveRequest,
  fetchApprovalDetail,
  fetchApprovalHistory,
  fetchApprovals,
  fetchApprovalStats,
  rejectRequest,
} from "../services/approvalService";
import { fetchEmailProviderConfig } from "../services/emailService";

const FILTER_OPTIONS = [
  { value: "ALL_REQUESTS", label: "All Requests" },
  { value: "PENDING", label: "Pending" },
  { value: "EXECUTING", label: "Executing" },
  { value: "EXECUTED", label: "Executed / Sent" },
  { value: "EXECUTION_FAILED", label: "Failed / Unknown" },
  { value: "REJECTED", label: "Rejected" },
  { value: "EXPIRED", label: "Expired" },
  { value: "RISK_HIGH", label: "High Risk" },
  { value: "RISK_CRITICAL", label: "Critical Risk" },
];

function formatDateTime(iso) {
  if (!iso) return "-";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso);
  return d.toLocaleString();
}

export default function ApprovalCenter() {
  const [searchParams, setSearchParams] = useSearchParams();
  const { approvalIdParam } = useParams();
  const rawUrlApprovalId = searchParams.get("approvalId") || approvalIdParam;
  const parsedUrlApprovalId =
    rawUrlApprovalId && /^\d+$/.test(rawUrlApprovalId.trim())
      ? Number(rawUrlApprovalId.trim())
      : null;

  const [filterOption, setFilterOption] = useState("ALL_REQUESTS");
  const [searchTerm, setSearchTerm] = useState("");
  const [approvals, setApprovals] = useState([]);
  const [stats, setStats] = useState({
    pending_count: 0,
    approved_count: 0,
    rejected_count: 0,
    executed_count: 0,
    high_risk_pending_count: 0,
    total_count: 0,
  });

  const [selectedId, setSelectedId] = useState(() => parsedUrlApprovalId);
  const cardRefs = useRef({});
  const [selectedDetail, setSelectedDetail] = useState(null);
  const [historyEvents, setHistoryEvents] = useState([]);
  const [loadingList, setLoadingList] = useState(true);
  const [loadingDetail, setLoadingDetail] = useState(false);

  const [comment, setComment] = useState("");
  const [confirmAction, setConfirmAction] = useState(null); // "approve" | "reject" | null
  const [submitting, setSubmitting] = useState(false);
  const [feedback, setFeedback] = useState({ type: "", text: "" });
  const [emailProviderConfig, setEmailProviderConfig] = useState(null);
  const [showFullEmailModal, setShowFullEmailModal] = useState(false);
  const [showFindingsPanel, setShowFindingsPanel] = useState(false);

  const buildQueryParams = useCallback(() => {
    const params = { search: searchTerm };
    if (filterOption === "RISK_HIGH") {
      params.riskLevel = "HIGH";
    } else if (filterOption === "RISK_CRITICAL") {
      params.riskLevel = "CRITICAL";
    } else if (filterOption !== "ALL_REQUESTS") {
      params.status = filterOption;
    }
    return params;
  }, [filterOption, searchTerm]);

  const loadData = useCallback(async () => {
    setLoadingList(true);
    try {
      const [listData, statsData, emailCfgData] = await Promise.all([
        fetchApprovals(buildQueryParams()),
        fetchApprovalStats(),
        fetchEmailProviderConfig().catch(() => null),
      ]);
      const items = listData?.items || [];
      setApprovals(items);
      setStats(statsData || {});
      if (emailCfgData) setEmailProviderConfig(emailCfgData);

      setSelectedId((prevSelected) => {
        if (parsedUrlApprovalId) {
          return parsedUrlApprovalId;
        }
        if (prevSelected && items.some((i) => i.id === prevSelected)) {
          return prevSelected;
        }
        return items.length > 0 ? items[0].id : null;
      });
    } catch (err) {
      setFeedback({
        type: "error",
        text: err.response?.data?.detail || "Failed to load approval requests.",
      });
    } finally {
      setLoadingList(false);
    }
  }, [buildQueryParams, parsedUrlApprovalId]);

  const selectApproval = useCallback(
    (id) => {
      setSelectedId(id);
      if (id) {
        setSearchParams({ approvalId: String(id) }, { replace: true });
      }
    },
    [setSearchParams]
  );

  useEffect(() => {
    if (parsedUrlApprovalId && parsedUrlApprovalId !== selectedId) {
      setSelectedId(parsedUrlApprovalId);
    }
  }, [parsedUrlApprovalId, selectedId]);

  useEffect(() => {
    if (selectedId && cardRefs.current[selectedId]) {
      try {
        cardRefs.current[selectedId].scrollIntoView({
          behavior: "smooth",
          block: "nearest",
        });
      } catch {
        // Ignore in non-browser DOM mocks
      }
    }
  }, [selectedId, approvals]);

  const loadDetailAndHistory = useCallback(async (approvalId) => {
    if (!approvalId) {
      setSelectedDetail(null);
      setHistoryEvents([]);
      return;
    }
    setLoadingDetail(true);
    try {
      const [detail, hist] = await Promise.all([
        fetchApprovalDetail(approvalId),
        fetchApprovalHistory(approvalId),
      ]);
      setSelectedDetail(detail);
      setHistoryEvents(hist?.events || []);
    } catch (err) {
      setFeedback({
        type: "error",
        text: err.response?.data?.detail || "Unable to load approval request details.",
      });
    } finally {
      setLoadingDetail(false);
    }
  }, []);

  useEffect(() => {
    loadData();
  }, [loadData]);

  useEffect(() => {
    setConfirmAction(null);
    setComment("");
    loadDetailAndHistory(selectedId);
  }, [selectedId, loadDetailAndHistory]);

  const handleConfirmDecision = async () => {
    if (!selectedDetail || !confirmAction || submitting) return;
    setSubmitting(true);
    setFeedback({ type: "", text: "" });

    try {
      const isEmailAction = selectedDetail.tool_name === "send_email";
      const fn =
        confirmAction === "approve"
          ? isEmailAction
            ? approveAndSendRequest
            : approveRequest
          : rejectRequest;
      const result = await fn(selectedDetail.id, comment);
      setSelectedDetail(result.approval);
      setFeedback({ type: "success", text: result.message });
      setConfirmAction(null);
      setComment("");
      await loadData();
      await loadDetailAndHistory(selectedDetail.id);
    } catch (err) {
      setFeedback({
        type: "error",
        text: err.response?.data?.detail || "Approval decision failed.",
      });
      setConfirmAction(null);
      await loadData();
      await loadDetailAndHistory(selectedDetail.id);
    } finally {
      setSubmitting(false);
    }
  };

  const isPending = selectedDetail?.status === "PENDING";

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Approval Center</h1>
          <p className="page-subtitle">Review and manage pending actions</p>
        </div>

        <button type="button" className="select-control" onClick={loadData}>
          Refresh
        </button>
      </div>

      <div className="metrics-grid">
        <MetricCard
          icon={Clock}
          iconColor="orange"
          value={String(stats.pending_count ?? 0)}
          title="Pending Approvals"
        />
        <MetricCard
          icon={ShieldCheck}
          iconColor="blue"
          value={String(stats.approved_count ?? 0)}
          title="Approved Requests"
        />
        <MetricCard
          icon={Ban}
          iconColor="red"
          value={String(stats.rejected_count ?? 0)}
          title="Rejected Requests"
        />
        <MetricCard
          icon={CheckCircle2}
          iconColor="green"
          value={String(stats.executed_count ?? 0)}
          title="Executed Requests"
        />
      </div>

      <div className="approvals-toolbar">
        <div className="approvals-search-wrap">
          <Search size={15} className="header-search-icon" />
          <input
            type="text"
            className="header-search-input"
            style={{ backgroundColor: "#ffffff" }}
            placeholder="Search by tool name, request ID, or action description..."
            value={searchTerm}
            onChange={(e) => setSearchTerm(e.target.value)}
            aria-label="Search approvals"
          />
        </div>

        <select
          className="select-control"
          value={filterOption}
          onChange={(e) => setFilterOption(e.target.value)}
          aria-label="Filter approval requests"
        >
          {FILTER_OPTIONS.map((opt) => (
            <option key={opt.value} value={opt.value}>
              {opt.label}
            </option>
          ))}
        </select>
      </div>

      {feedback.text ? (
        <div
          className={feedback.type === "error" ? "ai-error-banner" : "security-pill"}
          style={{ marginBottom: 14, width: "100%", justifyContent: "flex-start" }}
          role="status"
        >
          {feedback.type === "error" ? <AlertTriangle size={15} /> : <CheckCircle2 size={15} />}
          <span>{feedback.text}</span>
        </div>
      ) : null}

      <div className="approvals-workspace">
        <div className="approvals-list">
          {loadingList ? (
            <div className="card" style={{ padding: 20, color: "#77849A", fontSize: 13 }}>
              Loading approval requests...
            </div>
          ) : approvals.length === 0 ? (
            <div className="card" style={{ padding: 24, textAlign: "center", color: "#77849A", fontSize: 13.5 }}>
              No approval requests match the current filters.
            </div>
          ) : (
            approvals.map((req) => {
              const isHighOrCrit = req.risk_level === "HIGH" || req.risk_level === "CRITICAL";
              const isSelected = req.id === selectedId;

              return (
                <div
                  key={req.id}
                  ref={(el) => {
                    if (el) cardRefs.current[req.id] = el;
                  }}
                  data-approval-id={req.id}
                  className={`card approval-card approval-card-clickable ${isSelected ? "selected" : ""}`}
                  onClick={() => selectApproval(req.id)}
                  role="button"
                  tabIndex={0}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" || e.key === " ") selectApproval(req.id);
                  }}
                >
                  <div className="approval-info">
                    <div className={`approval-icon ${isHighOrCrit ? "high" : "medium"}`}>
                      <AlertTriangle size={19} />
                    </div>

                    <div>
                      <div className="approval-title">
                        {req.tool_name === "send_email" && req.email_recipient
                          ? `send_email -> ${req.email_recipient}`
                          : `${req.tool_name}${req.resource ? `: ${req.resource}` : ""}`}
                      </div>
                      <div className="approval-meta">
                        <span>ID: #{req.id}</span>
                        {req.request_id ? (
                          <>
                            <span>•</span>
                            <span>Req: {req.request_id.slice(0, 10)}</span>
                          </>
                        ) : null}
                        <span>•</span>
                        <span>By: {req.requested_by}</span>
                        <span>•</span>
                        <span>Score: {req.risk_score}/100</span>
                        <span>•</span>
                        <span>{formatDateTime(req.requested_at)}</span>
                      </div>
                    </div>
                  </div>

                  <div className="approval-actions" style={{ gap: 8 }}>
                    {req.email_delivery_status ? (
                      <StatusBadge status={req.email_delivery_status} />
                    ) : null}
                    <StatusBadge status={req.risk_level} />
                    <StatusBadge status={req.status} />
                  </div>
                </div>
              );
            })
          )}
        </div>

        <aside className="card approval-detail-card">
          {loadingDetail ? (
            <div style={{ color: "#77849A", fontSize: 13 }}>Loading request details...</div>
          ) : !selectedDetail ? (
            <div style={{ color: "#77849A", fontSize: 13.5 }}>
              Select an approval request to inspect full security details and take action.
            </div>
          ) : (
            <div>
              <div className="sim-result-header" style={{ marginTop: 0 }}>
                <span className="panel-title" style={{ fontSize: 14 }}>
                  <Terminal size={16} color="#2865B9" />
                  <span>Approval #{selectedDetail.id} Details</span>
                </span>
                <StatusBadge status={selectedDetail.status} />
              </div>

              <div className="sim-result-grid">
                <div>
                  <div className="sim-result-label">Request ID</div>
                  <div className="sim-result-value">{selectedDetail.request_id || "-"}</div>
                </div>
                <div>
                  <div className="sim-result-label">Tool Name</div>
                  <div className="sim-result-value">{selectedDetail.tool_name}</div>
                </div>
                <div>
                  <div className="sim-result-label">Risk Score &amp; Level</div>
                  <div className="sim-result-value" style={{ display: "flex", alignItems: "center", gap: 6 }}>
                    <span>{selectedDetail.risk_score}/100</span>
                    <StatusBadge status={selectedDetail.risk_level} />
                  </div>
                </div>
                <div>
                  <div className="sim-result-label">Submitted At</div>
                  <div className="sim-result-value">{formatDateTime(selectedDetail.requested_at)}</div>
                </div>
                <div>
                  <div className="sim-result-label">Expires At</div>
                  <div className="sim-result-value">{formatDateTime(selectedDetail.expires_at)}</div>
                </div>
                <div>
                  <div className="sim-result-label">Execution Status</div>
                  <div className="sim-result-value">
                    <StatusBadge
                      status={
                        selectedDetail.email_execution?.execution_status ||
                        selectedDetail.execution_status
                      }
                    />
                  </div>
                </div>
              </div>

              {selectedDetail.tool_name === "send_email" ? (
                <div
                  className="approval-detail-section"
                  style={{
                    border: "1px solid #bfdbfe",
                    backgroundColor: "#f8fafc",
                    borderRadius: 8,
                    padding: 12,
                  }}
                >
                  <div
                    style={{
                      display: "flex",
                      justifyContent: "space-between",
                      alignItems: "center",
                      gap: 8,
                      marginBottom: 8,
                    }}
                  >
                    <span
                      style={{
                        display: "inline-flex",
                        alignItems: "center",
                        gap: 6,
                        fontWeight: 700,
                        fontSize: 13.5,
                        color: "#0f172a",
                      }}
                    >
                      <Mail size={15} color="#2865B9" />
                      <span>Outgoing Email Payload Review</span>
                    </span>
                    <div style={{ display: "inline-flex", gap: 6 }}>
                      <button
                        type="button"
                        className="btn-secondary-sm"
                        onClick={() => setShowFullEmailModal(true)}
                      >
                        <Eye size={13} />
                        <span>View Full Email</span>
                      </button>
                      <button
                        type="button"
                        className="btn-secondary-sm"
                        onClick={() => setShowFindingsPanel((v) => !v)}
                      >
                        <ShieldAlert size={13} />
                        <span>{showFindingsPanel ? "Hide Findings" : "View Security Findings"}</span>
                      </button>
                    </div>
                  </div>

                  {emailProviderConfig && !emailProviderConfig.configured ? (
                    <div
                      style={{
                        backgroundColor: "#fffbeb",
                        border: "1px solid #fde68a",
                        color: "#92400e",
                        borderRadius: 6,
                        padding: "7px 10px",
                        fontSize: 12,
                        marginBottom: 8,
                      }}
                    >
                      <strong>EMAIL_PROVIDER_NOT_CONFIGURED:</strong> SMTP is not configured. Approving retains safe mock behavior and will not report real delivery (`SENT`).
                    </div>
                  ) : null}

                  <div className="sim-result-grid" style={{ marginBottom: 8 }}>
                    <div>
                      <div className="sim-result-label">Original Intended Recipient</div>
                      <div className="sim-result-value" style={{ fontWeight: 700, color: "#0f172a" }}>
                        {selectedDetail.email_execution?.original_recipient ||
                          selectedDetail.arguments?.to ||
                          "-"}
                      </div>
                    </div>
                    <div>
                      <div className="sim-result-label">Sender Account</div>
                      <div className="sim-result-value">
                        {selectedDetail.email_execution?.sender_email ||
                          emailProviderConfig?.from_email ||
                          "EMAIL_PROVIDER_NOT_CONFIGURED"}
                      </div>
                    </div>
                    <div style={{ gridColumn: "1 / -1" }}>
                      <div className="sim-result-label">Subject</div>
                      <div className="sim-result-value" style={{ fontWeight: 600 }}>
                        {selectedDetail.email_execution?.subject ||
                          selectedDetail.arguments?.subject ||
                          "(No subject)"}
                      </div>
                    </div>
                    <div style={{ gridColumn: "1 / -1" }}>
                      <div className="sim-result-label">Complete Email Body</div>
                      <pre
                        className="sim-code-block"
                        style={{ maxHeight: 160, whiteSpace: "pre-wrap", fontFamily: "inherit" }}
                      >
                        {selectedDetail.email_execution?.body_text ??
                          selectedDetail.arguments?.body ??
                          ""}
                      </pre>
                    </div>
                    {(selectedDetail.email_execution?.attachments?.length ||
                      selectedDetail.arguments?.attachments?.length) ? (
                      <div style={{ gridColumn: "1 / -1" }}>
                        <div className="sim-result-label">Attachments</div>
                        <div className="sim-result-value">
                          {(
                            selectedDetail.email_execution?.attachments ||
                            selectedDetail.arguments?.attachments ||
                            []
                          ).join(", ")}
                        </div>
                      </div>
                    ) : null}
                    {selectedDetail.payload_fingerprint ? (
                      <div style={{ gridColumn: "1 / -1" }}>
                        <div className="sim-result-label">Payload Integrity Hash (SHA-256)</div>
                        <div className="sim-result-value" style={{ fontFamily: "monospace", fontSize: 11.5 }}>
                          {selectedDetail.payload_fingerprint}
                        </div>
                      </div>
                    ) : null}
                    {selectedDetail.email_execution?.provider_message_id ? (
                      <div style={{ gridColumn: "1 / -1" }}>
                        <div className="sim-result-label">Provider Message ID</div>
                        <div className="sim-result-value" style={{ fontFamily: "monospace", fontSize: 11.5 }}>
                          {selectedDetail.email_execution.provider_message_id}
                        </div>
                      </div>
                    ) : null}
                  </div>
                </div>
              ) : null}

              <div className="approval-detail-section">
                <div className="sim-result-label">Proposed Arguments</div>
                <pre className="sim-code-block">
                  {JSON.stringify(selectedDetail.arguments, null, 2)}
                </pre>
              </div>

              {selectedDetail.user_message ? (
                <div className="approval-detail-section">
                  <div className="sim-result-label">User Request Context</div>
                  <div className="sim-result-value" style={{ fontSize: 12.5 }}>
                    {selectedDetail.user_message}
                  </div>
                </div>
              ) : null}

              {selectedDetail.ai_explanation ? (
                <div className="approval-detail-section">
                  <div className="sim-result-label">AI Explanation</div>
                  <div className="sim-result-value" style={{ fontSize: 12.5 }}>
                    {selectedDetail.ai_explanation}
                  </div>
                </div>
              ) : null}

              <div className="approval-detail-section">
                <div className="sim-result-label">Security Decision Reason</div>
                <div className="sim-result-value" style={{ fontSize: 12.5 }}>
                  {selectedDetail.decision_reason || "-"}
                </div>
              </div>

              {(selectedDetail.tool_name !== "send_email" || showFindingsPanel) && (
                <div className="approval-detail-section sim-result-grid">
                  <div>
                    <div className="sim-result-label">Prompt Injection Findings</div>
                    <div className="sim-result-value" style={{ fontSize: 12 }}>
                      {selectedDetail.injection_findings?.is_suspicious
                        ? `${selectedDetail.injection_findings.severity}: ${(selectedDetail.injection_findings.matched_patterns || []).join(", ")}`
                        : "None detected"}
                    </div>
                  </div>
                  <div>
                    <div className="sim-result-label">Policy Evaluation</div>
                    <div className="sim-result-value" style={{ fontSize: 12 }}>
                      {selectedDetail.policy_evaluation?.policy_decision || "APPROVAL_REQUIRED"}
                    </div>
                  </div>
                </div>
              )}

              {selectedDetail.execution_result ? (
                <div className="approval-detail-section">
                  <div className="sim-result-label">Execution Result</div>
                  <pre className="sim-code-block">
                    {JSON.stringify(selectedDetail.execution_result, null, 2)}
                  </pre>
                </div>
              ) : null}

              {selectedDetail.execution_error ? (
                <div className="approval-detail-section">
                  <div className="sim-result-label">Execution Error</div>
                  <div className="ai-error-banner" style={{ marginBottom: 0 }}>
                    {selectedDetail.execution_error}
                  </div>
                </div>
              ) : null}

              <div className="approval-detail-section">
                <div className="form-field">
                  <label className="form-label" htmlFor="reviewer-comment">
                    Reviewer Comment (Optional)
                  </label>
                  <input
                    id="reviewer-comment"
                    type="text"
                    className="text-input"
                    placeholder={
                      isPending
                        ? "Add justification for approval or rejection..."
                        : selectedDetail.reviewer_comment || "No comment recorded"
                    }
                    value={isPending ? comment : selectedDetail.reviewer_comment || ""}
                    onChange={(e) => setComment(e.target.value)}
                    disabled={!isPending || submitting}
                  />
                </div>

                {confirmAction && isPending ? (
                  <div className="approval-confirm-box">
                    <div style={{ fontWeight: 600, marginBottom: 8 }}>
                      {confirmAction === "approve"
                        ? selectedDetail.tool_name === "send_email"
                          ? `Confirm Approve & Send? GATEWISE will revalidate policies, verify payload fingerprint integrity, and deliver to '${selectedDetail.email_execution?.original_recipient || selectedDetail.arguments?.to}'.`
                          : "Confirm approval? GATEWISE will revalidate policies and execute via the trusted mock executor."
                        : "Confirm permanent rejection? This action will never be executed."}
                    </div>
                    <div style={{ display: "flex", gap: 8 }}>
                      <button
                        type="button"
                        className={confirmAction === "approve" ? "btn btn-approve" : "btn btn-reject"}
                        onClick={handleConfirmDecision}
                        disabled={submitting}
                      >
                        {submitting
                          ? "Processing..."
                          : confirmAction === "approve"
                          ? selectedDetail.tool_name === "send_email"
                            ? "Confirm Approve & Send"
                            : "Confirm Approve"
                          : "Confirm Reject"}
                      </button>
                      <button
                        type="button"
                        className="select-control"
                        onClick={() => setConfirmAction(null)}
                        disabled={submitting}
                      >
                        Cancel
                      </button>
                    </div>
                  </div>
                ) : (
                  <div className="approval-actions" style={{ marginTop: 12 }}>
                    <button
                      type="button"
                      className="btn btn-approve"
                      disabled={!isPending || submitting}
                      onClick={() => setConfirmAction("approve")}
                    >
                      <Check size={15} />
                      <span>
                        {selectedDetail.tool_name === "send_email" ? "Approve & Send" : "Approve"}
                      </span>
                    </button>
                    <button
                      type="button"
                      className="btn btn-reject"
                      disabled={!isPending || submitting}
                      onClick={() => setConfirmAction("reject")}
                    >
                      <X size={15} />
                      <span>Reject</span>
                    </button>
                  </div>
                )}
              </div>

              {historyEvents.length > 0 ? (
                <div className="approval-detail-section">
                  <div className="sim-result-label">Decision &amp; Audit History</div>
                  <div className="approval-history-list">
                    {historyEvents.map((ev) => (
                      <div key={ev.id} className="approval-history-row">
                        <div style={{ display: "flex", justifyContent: "space-between", fontWeight: 600 }}>
                          <span>{ev.event_type}</span>
                          <span style={{ color: "#77849A", fontWeight: 500 }}>
                            {formatDateTime(ev.created_at)}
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
      </div>

      {showFullEmailModal && selectedDetail ? (
        <div
          className="modal-backdrop"
          role="dialog"
          aria-modal="true"
          aria-label="Full Outgoing Email Inspection"
        >
          <div className="modal-card" style={{ maxWidth: 640 }}>
            <div className="modal-header">
              <h3 style={{ display: "flex", alignItems: "center", gap: 8 }}>
                <Mail size={16} color="#2865B9" />
                <span>Full Email Review (Approval #{selectedDetail.id})</span>
              </h3>
              <button
                type="button"
                className="honeytrap-alert-close"
                onClick={() => setShowFullEmailModal(false)}
                aria-label="Close full email dialog"
              >
                <X size={16} />
              </button>
            </div>
            <div style={{ fontSize: 13, lineHeight: 1.55, color: "#0f172a" }}>
              <div>
                <strong>To (Original Intended Recipient):</strong>{" "}
                {selectedDetail.email_execution?.original_recipient || selectedDetail.arguments?.to}
              </div>
              <div>
                <strong>From:</strong>{" "}
                {selectedDetail.email_execution?.sender_email ||
                  emailProviderConfig?.from_email ||
                  "EMAIL_PROVIDER_NOT_CONFIGURED"}
              </div>
              <div>
                <strong>Subject:</strong>{" "}
                {selectedDetail.email_execution?.subject || selectedDetail.arguments?.subject}
              </div>
              <div style={{ marginTop: 10 }}>
                <strong>Message Body:</strong>
                <pre
                  className="sim-code-block"
                  style={{ maxHeight: 300, whiteSpace: "pre-wrap", fontFamily: "inherit", marginTop: 6 }}
                >
                  {selectedDetail.email_execution?.body_text ?? selectedDetail.arguments?.body ?? ""}
                </pre>
              </div>
              {selectedDetail.payload_fingerprint ? (
                <div style={{ marginTop: 8, fontSize: 11.5, color: "#475569", fontFamily: "monospace" }}>
                  Fingerprint: {selectedDetail.payload_fingerprint}
                </div>
              ) : null}
            </div>
            <div className="modal-actions">
              <button
                type="button"
                className="btn-secondary-sm"
                onClick={() => setShowFullEmailModal(false)}
              >
                Close
              </button>
            </div>
          </div>
        </div>
      ) : null}
    </div>
  );
}

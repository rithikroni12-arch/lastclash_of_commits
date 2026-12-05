import { useCallback, useEffect, useState } from "react";
import {
  Send,
  CheckCircle2,
  Ban,
  ShieldAlert,
  Plus,
  Trash2,
  AlertTriangle,
  Clock,
  Cpu,
  Terminal,
} from "lucide-react";
import StatusBadge from "../components/StatusBadge";
import {
  deleteConversationById,
  fetchAIHealth,
  fetchConversationDetail,
  fetchConversations,
  fetchRecentSecurityEvents,
  sendAIChatMessage,
} from "../services/aiService";

const SUGGESTED_PROMPTS = [
  "Summarize this document",
  "Check my calendar",
  "Read project files",
  "Search database",
];

function decisionToBadge(decision) {
  if (decision === "ALLOW") return "ALLOWED";
  if (decision === "APPROVAL_REQUIRED") return "PENDING";
  return "BLOCKED";
}

function formatExecutionLabel(execStatus) {
  if (execStatus === "ALLOWED_AND_EXECUTED") return "ALLOWED AND EXECUTED";
  if (execStatus === "PENDING_APPROVAL") return "PENDING APPROVAL";
  if (execStatus === "EXECUTING") return "EXECUTING";
  if (execStatus === "SENT") return "SENT";
  if (execStatus === "DELIVERY_UNKNOWN") return "DELIVERY UNKNOWN";
  if (execStatus === "FAILED") return "FAILED";
  if (execStatus === "EMAIL_PROVIDER_NOT_CONFIGURED") return "EMAIL PROVIDER NOT CONFIGURED";
  if (execStatus === "APPROVED") return "APPROVED";
  if (execStatus === "REJECTED") return "REJECTED";
  if (execStatus === "BLOCKED") return "BLOCKED";
  return "NOT EXECUTED";
}

function formatTimestamp(isoString) {
  if (!isoString) return "";
  const dt = new Date(isoString);
  if (Number.isNaN(dt.getTime())) return "";
  return dt.toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });
}

export default function AIAssistant() {
  const [input, setInput] = useState("");
  const [messages, setMessages] = useState([]);
  const [conversations, setConversations] = useState([]);
  const [activeConversationId, setActiveConversationId] = useState(null);
  const [sending, setSending] = useState(false);
  const [errorMsg, setErrorMsg] = useState("");
  const [recentEvents, setRecentEvents] = useState([]);
  const [aiHealth, setAiHealth] = useState({
    status: "checking",
    connected: false,
    model: "llama3.1:8b",
    model_available: false,
    error: null,
  });

  const loadSidebarData = useCallback(async () => {
    try {
      const [convData, eventsData] = await Promise.all([
        fetchConversations(),
        fetchRecentSecurityEvents(6),
      ]);
      setConversations(convData?.conversations || []);
      setRecentEvents(eventsData?.events || []);
    } catch {
      // Keep UI usable even if initial history load fails
    }
  }, []);

  const refreshAIHealth = useCallback(async () => {
    try {
      const health = await fetchAIHealth();
      setAiHealth(health);
    } catch {
      setAiHealth({
        status: "unavailable",
        connected: false,
        model: "llama3.1:8b",
        model_available: false,
        error: "Backend AI health endpoint unreachable.",
      });
    }
  }, []);

  useEffect(() => {
    refreshAIHealth();
    loadSidebarData();
  }, [refreshAIHealth, loadSidebarData]);

  const handleSelectConversation = async (convId) => {
    setErrorMsg("");
    if (!convId) {
      setActiveConversationId(null);
      setMessages([]);
      return;
    }

    try {
      const detail = await fetchConversationDetail(Number(convId));
      setActiveConversationId(detail.id);
      setMessages(
        (detail.messages || []).map((m) => ({
          id: m.id,
          role: m.role === "USER" ? "user" : "assistant",
          text: m.content,
          proposed_action: m.tool_name
            ? {
                tool_name: m.tool_name,
                arguments: m.tool_arguments_json || {},
                explanation: "",
              }
            : null,
        }))
      );
    } catch (err) {
      setErrorMsg(
        err.response?.data?.detail || "Unable to load selected conversation."
      );
    }
  };

  const handleNewConversation = () => {
    setActiveConversationId(null);
    setMessages([]);
    setErrorMsg("");
  };

  const handleDeleteConversation = async () => {
    if (!activeConversationId) return;
    try {
      await deleteConversationById(activeConversationId);
      setActiveConversationId(null);
      setMessages([]);
      setErrorMsg("");
      await loadSidebarData();
    } catch (err) {
      setErrorMsg(
        err.response?.data?.detail || "Unable to delete conversation."
      );
    }
  };

  const handleSend = async (textToSend) => {
    const trimmed = (textToSend ?? input).trim();
    if (!trimmed || sending) return;

    setErrorMsg("");
    if (!textToSend) setInput("");

    const tempUserId = `temp-user-${Date.now()}`;
    const clientRequestId =
      typeof crypto !== "undefined" && crypto.randomUUID
        ? crypto.randomUUID()
        : `req-${Date.now()}`;

    setMessages((prev) => [
      ...prev,
      { id: tempUserId, role: "user", text: trimmed },
    ]);
    setSending(true);

    try {
      const res = await sendAIChatMessage({
        conversationId: activeConversationId,
        message: trimmed,
        clientRequestId,
      });

      setActiveConversationId(res.conversation_id);
      setMessages((prev) => [
        ...prev,
        {
          id: `assistant-${Date.now()}`,
          role: "assistant",
          text: res.assistant_response,
          response_type: res.response_type,
          proposed_action: res.proposed_action,
          security_decision: res.security_decision,
          risk_score: res.risk_score,
          risk_level: res.risk_level,
          decision_reason: res.decision_reason,
          execution_status: res.execution_status,
          execution_result: res.execution_result,
          injection_detected: res.injection_detected,
          base64_analysis: res.base64_analysis || null,
        },
      ]);

      await loadSidebarData();
    } catch (err) {
      const detail =
        err.response?.data?.detail ||
        err.message ||
        "Failed to reach Ollama AI Assistant backend.";
      setErrorMsg(detail);
      setMessages((prev) => prev.filter((m) => m.id !== tempUserId));
    } finally {
      setSending(false);
    }
  };

  const isOllamaConnected = aiHealth.connected && aiHealth.model_available;
  const pillStateClass = isOllamaConnected ? "connected" : "unavailable";
  const pillLabel = isOllamaConnected
    ? `Ollama Connected • ${aiHealth.model}`
    : `Ollama Unavailable • ${aiHealth.model}`;

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">AI Assistant</h1>
          <p className="page-subtitle">Your secure AI companion</p>
        </div>

        <div className="assistant-header-controls">
          <button
            type="button"
            className={`ollama-pill ${pillStateClass}`}
            onClick={refreshAIHealth}
            title={aiHealth.error || "Click to recheck local Ollama connection"}
            style={{ cursor: "pointer" }}
          >
            <Cpu size={14} />
            <span>{pillLabel}</span>
          </button>

          <button
            type="button"
            className="btn btn-primary"
            onClick={handleNewConversation}
          >
            <Plus size={15} />
            <span>New Conversation</span>
          </button>
        </div>
      </div>

      <div className="assistant-layout">
        <section className="card assistant-chat-card">
          <div>
            {conversations.length > 0 ? (
              <div className="conversation-bar">
                <div className="conversation-select-wrap">
                  <select
                    className="select-control"
                    style={{ maxWidth: 320, width: "100%" }}
                    value={activeConversationId || ""}
                    onChange={(e) => handleSelectConversation(e.target.value)}
                    aria-label="Select conversation history"
                  >
                    <option value="">Current / New Conversation</option>
                    {conversations.map((c) => (
                      <option key={c.id} value={c.id}>
                        {c.title} ({c.message_count})
                      </option>
                    ))}
                  </select>
                </div>

                {activeConversationId ? (
                  <button
                    type="button"
                    className="btn btn-reject"
                    style={{ height: 32, padding: "0 10px" }}
                    onClick={handleDeleteConversation}
                    title="Delete current conversation"
                  >
                    <Trash2 size={14} />
                  </button>
                ) : null}
              </div>
            ) : null}

            <div className="assistant-welcome-area">
              {messages.length === 0 ? (
                <div className="assistant-hero">
                  <svg
                    width="82"
                    height="82"
                    viewBox="0 0 96 96"
                    fill="none"
                    xmlns="http://www.w3.org/2000/svg"
                    aria-hidden="true"
                    style={{ flexShrink: 0 }}
                  >
                    <rect x="44" y="8" width="8" height="10" rx="4" fill="#2865B9" />
                    <circle cx="48" cy="7" r="5" fill="#4DA3FF" />
                    <rect x="18" y="18" width="60" height="48" rx="20" fill="#E8F0FC" stroke="#C5D7F2" strokeWidth="2" />
                    <rect x="27" y="30" width="42" height="22" rx="11" fill="#142B4A" />
                    <circle cx="38" cy="41" r="4" fill="#4DA3FF" />
                    <circle cx="58" cy="41" r="4" fill="#4DA3FF" />
                    <rect x="12" y="34" width="6" height="16" rx="3" fill="#2865B9" />
                    <rect x="78" y="34" width="6" height="16" rx="3" fill="#2865B9" />
                    <path
                      d="M28 70C28 64.5 32.5 60 38 60H58C63.5 60 68 64.5 68 70V84H28V70Z"
                      fill="#DCE7F9"
                      stroke="#C5D7F2"
                      strokeWidth="2"
                    />
                    <circle cx="48" cy="74" r="5" fill="#2865B9" />
                  </svg>

                  <div className="assistant-bubble">
                    Hello! I&apos;m your secure AI assistant. Ask me anything, and I&apos;ll make
                    sure it&apos;s safe to execute.
                  </div>
                </div>
              ) : (
                <div className="chat-thread-expanded">
                  {messages.map((msg) => (
                    <div key={msg.id} className={`chat-msg-block ${msg.role}`}>
                      <div
                        className={`chat-msg ${msg.role}`}
                        style={{ maxWidth: "100%", whiteSpace: "pre-wrap" }}
                      >
                        {msg.text}
                      </div>

                      {msg.proposed_action ? (
                        <div className="tool-action-card">
                          <div className="tool-action-card-header">
                            <span style={{ display: "inline-flex", alignItems: "center", gap: 6, fontWeight: 600 }}>
                              <Terminal size={14} color="#2865B9" />
                              <span>Tool Proposal: {msg.proposed_action.tool_name}</span>
                            </span>
                            <div style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                              {msg.security_decision ? (
                                <StatusBadge status={decisionToBadge(msg.security_decision)} />
                              ) : null}
                              {msg.execution_status ? (
                                <span
                                  className={`status-badge ${
                                    msg.execution_status === "ALLOWED_AND_EXECUTED" ||
                                    msg.execution_status === "SENT" ||
                                    msg.execution_status === "APPROVED"
                                      ? "allowed"
                                      : msg.execution_status === "PENDING_APPROVAL" ||
                                        msg.execution_status === "EXECUTING" ||
                                        msg.execution_status === "DELIVERY_UNKNOWN"
                                      ? "pending"
                                      : msg.execution_status === "EMAIL_PROVIDER_NOT_CONFIGURED"
                                      ? "expired"
                                      : "blocked"
                                  }`}
                                >
                                  {formatExecutionLabel(msg.execution_status)}
                                </span>
                              ) : null}
                            </div>
                          </div>

                          <div className="tool-action-meta-grid">
                            {msg.risk_score !== undefined && msg.risk_score !== null ? (
                              <div>
                                <div className="sim-result-label">Risk Score &amp; Level</div>
                                <div className="sim-result-value" style={{ display: "flex", alignItems: "center", gap: 6 }}>
                                  <span>{msg.risk_score}/100</span>
                                  {msg.risk_level ? <StatusBadge status={msg.risk_level} /> : null}
                                </div>
                              </div>
                            ) : null}

                            {msg.proposed_action.explanation ? (
                              <div>
                                <div className="sim-result-label">Action Explanation</div>
                                <div className="sim-result-value">{msg.proposed_action.explanation}</div>
                              </div>
                            ) : null}

                            <div style={{ gridColumn: "1 / -1" }}>
                              <div className="sim-result-label">Proposed Arguments</div>
                              <pre className="sim-code-block">
                                {JSON.stringify(msg.proposed_action.arguments, null, 2)}
                              </pre>
                            </div>

                            {msg.decision_reason ? (
                              <div style={{ gridColumn: "1 / -1" }}>
                                <div className="sim-result-label">Decision Reason</div>
                                <div className="sim-result-value">{msg.decision_reason}</div>
                              </div>
                            ) : null}

                            {(msg.execution_status === "ALLOWED_AND_EXECUTED" || msg.execution_status === "SENT") &&
                            msg.execution_result ? (
                              <div style={{ gridColumn: "1 / -1" }}>
                                <div className="sim-result-label">Execution Result</div>
                                <pre className="sim-code-block">
                                  {JSON.stringify(msg.execution_result, null, 2)}
                                </pre>
                              </div>
                            ) : null}
                          </div>
                        </div>
                      ) : null}

                      {msg.base64_analysis?.base64_detected ? (
                        <div className="tool-action-card" style={{ marginTop: 8 }}>
                          <div className="tool-action-card-header">
                            <span style={{ fontWeight: 600, fontSize: 12.5 }}>
                              Base64 Detected ({msg.base64_analysis.encoding_type} • Depth {msg.base64_analysis.decoding_depth})
                            </span>
                            <div style={{ display: "inline-flex", gap: 6 }}>
                              {msg.security_decision ? (
                                <StatusBadge status={decisionToBadge(msg.security_decision)} />
                              ) : null}
                              {msg.risk_score !== undefined && msg.risk_score !== null ? (
                                <span className="sim-cat-pill">Risk {msg.risk_score}/100</span>
                              ) : null}
                            </div>
                          </div>

                          <div className="tool-action-meta-grid">
                            <div>
                              <div className="sim-result-label">Decoding Status</div>
                              <div className="sim-result-value">
                                {msg.base64_analysis.scan_errors?.length
                                  ? msg.base64_analysis.scan_errors.join("; ")
                                  : `Decoded (${msg.base64_analysis.masked_segments?.length || 0} segment)`}
                              </div>
                            </div>
                            <div>
                              <div className="sim-result-label">Threat Categories</div>
                              <div className="sim-result-value">
                                {msg.base64_analysis.detected_threat_categories?.length
                                  ? msg.base64_analysis.detected_threat_categories.join(", ")
                                  : "None detected (Harmless text)"}
                              </div>
                            </div>
                            {msg.base64_analysis.honeytoken_detected ? (
                              <div style={{ gridColumn: "1 / -1", color: "#9b1c28", fontWeight: 600, fontSize: 12 }}>
                                Honeytoken Alert:{" "}
                                {(msg.base64_analysis.honeytoken_hits || [])
                                  .map((h) => `${h.name} (${h.masked_preview})`)
                                  .join(", ")}
                              </div>
                            ) : null}
                            {msg.base64_analysis.decoded_content_preview ? (
                              <div style={{ gridColumn: "1 / -1" }}>
                                <div className="sim-result-label">Safe Redacted Decoded Preview</div>
                                <pre className="sim-code-block">
                                  {msg.base64_analysis.decoded_content_preview}
                                </pre>
                              </div>
                            ) : null}
                            {msg.decision_reason ? (
                              <div style={{ gridColumn: "1 / -1" }}>
                                <div className="sim-result-label">Explanation</div>
                                <div className="sim-result-value">{msg.decision_reason}</div>
                              </div>
                            ) : null}
                          </div>
                        </div>
                      ) : null}
                    </div>
                  ))}

                  {sending ? (
                    <div className="ai-loading-indicator">
                      <Clock size={14} />
                      <span>Evaluating with {aiHealth.model} &amp; GATEWISE security...</span>
                    </div>
                  ) : null}
                </div>
              )}

              {messages.length === 0 ? (
                <div className="prompt-grid">
                  {SUGGESTED_PROMPTS.map((prompt) => (
                    <button
                      key={prompt}
                      type="button"
                      className="prompt-chip"
                      onClick={() => handleSend(prompt)}
                      disabled={sending}
                    >
                      {prompt}
                    </button>
                  ))}
                </div>
              ) : null}
            </div>
          </div>

          <div>
            {errorMsg ? (
              <div className="ai-error-banner" role="alert">
                <AlertTriangle size={15} style={{ flexShrink: 0 }} />
                <span>{errorMsg}</span>
              </div>
            ) : null}

            <form
              className="chat-input-bar"
              onSubmit={(e) => {
                e.preventDefault();
                handleSend();
              }}
            >
              <input
                type="text"
                className="chat-input"
                placeholder="Type your request..."
                value={input}
                onChange={(e) => setInput(e.target.value)}
                disabled={sending}
                aria-label="Type your request"
              />
              <button
                type="submit"
                className="chat-send-btn"
                disabled={sending}
                aria-label="Send message"
              >
                <Send size={15} />
              </button>
            </form>
          </div>
        </section>

        <aside className="card recent-actions-card">
          <div className="panel-header">
            <h2 className="panel-title">
              <ShieldAlert size={16} color="#2865B9" />
              <span>Recent Actions</span>
            </h2>
          </div>

          <div className="recent-actions-list">
            {recentEvents.length === 0 ? (
              <div style={{ fontSize: 12.5, color: "#77849A" }}>
                No security events recorded yet.
              </div>
            ) : (
              recentEvents.map((item) => {
                const isAllowed = item.status === "RESOLVED" || item.event_type === "ACTION_ALLOWED";
                const isPending = item.event_type === "APPROVAL_REQUIRED";
                return (
                  <div key={item.id} className="recent-action-item">
                    {isAllowed ? (
                      <CheckCircle2 size={17} color="#16A879" style={{ flexShrink: 0, marginTop: 2 }} />
                    ) : isPending ? (
                      <Clock size={17} color="#F0A44B" style={{ flexShrink: 0, marginTop: 2 }} />
                    ) : (
                      <Ban size={17} color="#E34D59" style={{ flexShrink: 0, marginTop: 2 }} />
                    )}
                    <div>
                      <div className="recent-action-title">{item.title}</div>
                      <div className="recent-action-time">
                        {formatTimestamp(item.created_at) || item.severity}
                      </div>
                    </div>
                  </div>
                );
              })
            )}
          </div>
        </aside>
      </div>
    </div>
  );
}

import { useCallback, useEffect, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import {
  AlertTriangle,
  CheckCircle2,
  Download,
  ExternalLink,
  FileSearch,
  FileText,
  RefreshCw,
  Search,
  ShieldAlert,
  Upload,
} from "lucide-react";
import StatusBadge from "../components/StatusBadge";
import {
  downloadDocumentScanReport,
  fetchDocumentScanDetail,
  fetchDocumentScanHistory,
  fetchDocumentScannerConfig,
  uploadAndScanDocument,
} from "../services/documentService";

function formatFileSize(bytes) {
  if (!Number.isFinite(bytes)) return "-";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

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

function HighlightedTextPreview({ text, findings }) {
  if (!text) {
    return (
      <div className="dashboard-empty-box" style={{ padding: 16 }}>
        No extractable plain text preview available for this document.
      </div>
    );
  }

  const spans = (findings || [])
    .filter((f) => typeof f.start_idx === "number" && typeof f.end_idx === "number" && f.end_idx > f.start_idx)
    .sort((a, b) => a.start_idx - b.start_idx);

  if (spans.length === 0) {
    return <pre className="scanner-preview-box">{text}</pre>;
  }

  const segments = [];
  let cursor = 0;
  spans.forEach((sp, idx) => {
    const start = Math.max(cursor, sp.start_idx);
    const end = Math.min(text.length, sp.end_idx);
    if (start > cursor) {
      segments.push(<span key={`plain-${idx}`}>{text.slice(cursor, start)}</span>);
    }
    if (end > start) {
      segments.push(
        <mark
          key={`mark-${idx}`}
          className="scanner-highlight-mark"
          title={`${sp.category} (${sp.severity}): ${sp.explanation}`}
        >
          {text.slice(start, end)}
        </mark>
      );
      cursor = end;
    }
  });
  if (cursor < text.length) {
    segments.push(<span key="plain-tail">{text.slice(cursor)}</span>);
  }

  return <pre className="scanner-preview-box">{segments}</pre>;
}

export default function DocumentScanner() {
  const navigate = useNavigate();
  const fileInputRef = useRef(null);

  const [config, setConfig] = useState({
    supported_extensions: [".txt", ".pdf", ".docx"],
    max_file_size_mb: 5,
    max_file_size_bytes: 5 * 1024 * 1024,
  });
  const [selectedFile, setSelectedFile] = useState(null);
  const [dragActive, setDragActive] = useState(false);

  const [uploading, setUploading] = useState(false);
  const [uploadProgress, setUploadProgress] = useState(0);
  const [scanningStage, setScanningStage] = useState("");
  const [notice, setNotice] = useState({ type: "", text: "" });

  const [activeReport, setActiveReport] = useState(null);

  // History filters & items
  const [history, setHistory] = useState([]);
  const [historyTotal, setHistoryTotal] = useState(0);
  const [decisionFilter, setDecisionFilter] = useState("ALL");
  const [dateRange, setDateRange] = useState("all");
  const [searchQuery, setSearchQuery] = useState("");
  const [loadingHistory, setLoadingHistory] = useState(true);

  const loadHistory = useCallback(async () => {
    setLoadingHistory(true);
    try {
      const res = await fetchDocumentScanHistory({
        decision: decisionFilter,
        dateRange,
        search: searchQuery,
        limit: 40,
      });
      setHistory(res?.scans || []);
      setHistoryTotal(res?.total || 0);
    } catch (err) {
      setNotice({
        type: "error",
        text: err.response?.data?.detail || "Failed to load Document Scan history.",
      });
    } finally {
      setLoadingHistory(false);
    }
  }, [decisionFilter, dateRange, searchQuery]);

  useEffect(() => {
    fetchDocumentScannerConfig()
      .then((cfg) => {
        if (cfg) setConfig(cfg);
      })
      .catch(() => {});
  }, []);

  useEffect(() => {
    loadHistory();
  }, [loadHistory]);

  const handleSelectFile = (file) => {
    if (!file) return;
    setNotice({ type: "", text: "" });
    const ext = file.name.includes(".") ? `.${file.name.split(".").pop().toLowerCase()}` : "";
    if (!config.supported_extensions.includes(ext)) {
      setSelectedFile(null);
      setNotice({
        type: "error",
        text: `Unsupported format '${ext || "unknown"}'. Allowed formats: ${config.supported_extensions.join(", ")}.`,
      });
      return;
    }
    if (file.size > config.max_file_size_bytes) {
      setSelectedFile(null);
      setNotice({
        type: "error",
        text: `File '${file.name}' (${formatFileSize(file.size)}) exceeds the ${config.max_file_size_mb} MB upload limit.`,
      });
      return;
    }
    setSelectedFile(file);
  };

  const handleDrop = (e) => {
    e.preventDefault();
    e.stopPropagation();
    setDragActive(false);
    const dropped = e.dataTransfer?.files?.[0];
    if (dropped) {
      handleSelectFile(dropped);
    }
  };

  const handleScanDocument = async () => {
    if (!selectedFile || uploading) return;
    setUploading(true);
    setUploadProgress(0);
    setScanningStage("Uploading document securely...");
    setNotice({ type: "", text: "" });

    try {
      const result = await uploadAndScanDocument(selectedFile, (pct) => {
        setUploadProgress(pct);
        if (pct >= 100) {
          setScanningStage("Extracting text & evaluating GATEWISE security policies...");
        }
      });
      setActiveReport(result);
      setScanningStage("Scan complete.");
      setNotice({
        type: result.decision === "BLOCK" ? "error" : "success",
        text: `Scan finished for '${result.original_filename}': Decision ${result.decision} (${result.findings_count} findings).`,
      });
      await loadHistory();
    } catch (err) {
      setScanningStage("");
      setNotice({
        type: "error",
        text: err.response?.data?.detail || "Document upload or security scan failed.",
      });
    } finally {
      setUploading(false);
    }
  };

  const handleOpenHistoryItem = async (scanUid) => {
    try {
      const detail = await fetchDocumentScanDetail(scanUid);
      setActiveReport(detail);
      setNotice({ type: "", text: "" });
    } catch (err) {
      setNotice({
        type: "error",
        text: err.response?.data?.detail || "Could not load document scan details.",
      });
    }
  };

  const handleExportReport = async (format) => {
    if (!activeReport) return;
    try {
      const { blob, filename } = await downloadDocumentScanReport(activeReport.scan_uid, format);
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = filename;
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(url);
    } catch (err) {
      setNotice({
        type: "error",
        text: err.response?.data?.detail || `Failed to export report (${format}).`,
      });
    }
  };

  return (
    <div className="page-container">
      <div className="page-header" style={{ flexWrap: "wrap" }}>
        <div>
          <h1 className="page-title">Document Security Scanner</h1>
          <p className="page-subtitle">
            Upload .txt, .pdf, or .docx documents to inspect for prompt injections, data exfiltration, and malicious instructions
          </p>
        </div>
      </div>

      {notice.text && (
        <div className={`settings-notice ${notice.type === "error" ? "error" : "success"}`}>
          {notice.type === "error" ? <AlertTriangle size={16} /> : <CheckCircle2 size={16} />}
          <span>{notice.text}</span>
        </div>
      )}

      <div className="scanner-grid">
        {/* Upload & Progress Panel */}
        <div className="card" style={{ padding: 18 }}>
          <div className="dashboard-section-header">
            <h2 className="panel-title">
              <Upload size={16} />
              Upload Untrusted Document
            </h2>
          </div>

          <div
            className={`scanner-dropzone ${dragActive ? "drag-active" : ""}`}
            onDragOver={(e) => {
              e.preventDefault();
              setDragActive(true);
            }}
            onDragLeave={() => setDragActive(false)}
            onDrop={handleDrop}
            onClick={() => fileInputRef.current?.click()}
            role="button"
            tabIndex={0}
            onKeyDown={(e) => {
              if (e.key === "Enter" || e.key === " ") {
                e.preventDefault();
                fileInputRef.current?.click();
              }
            }}
          >
            <input
              ref={fileInputRef}
              type="file"
              accept=".txt,.pdf,.docx"
              style={{ display: "none" }}
              onChange={(e) => handleSelectFile(e.target.files?.[0])}
            />
            <FileSearch size={30} color="#2865B9" style={{ marginBottom: 8 }} />
            <div style={{ fontSize: 13.5, fontWeight: 600, color: "#0f172a" }}>
              Drag &amp; drop document here, or click to browse
            </div>
            <div style={{ marginTop: 6, fontSize: 12, color: "#64748b" }}>
              Supported formats: {config.supported_extensions.join(", ")} • Max size:{" "}
              {config.max_file_size_mb} MB
            </div>
            <button
              type="button"
              className="dashboard-refresh-btn"
              style={{ marginTop: 12 }}
              onClick={(e) => {
                e.stopPropagation();
                fileInputRef.current?.click();
              }}
            >
              Browse Files
            </button>
          </div>

          {selectedFile && (
            <div
              style={{
                marginTop: 14,
                padding: "10px 12px",
                border: "1px solid var(--border-color)",
                borderRadius: 7,
                backgroundColor: "#f8fafc",
              }}
            >
              <div style={{ display: "flex", justifyContent: "space-between", gap: 8 }}>
                <span style={{ fontSize: 13, fontWeight: 600, color: "#0f172a" }}>
                  <FileText size={14} style={{ verticalAlign: "text-bottom", marginRight: 5 }} />
                  {selectedFile.name}
                </span>
                <span style={{ fontSize: 12, color: "#64748b" }}>
                  {formatFileSize(selectedFile.size)}
                </span>
              </div>
            </div>
          )}

          {(uploading || scanningStage) && (
            <div style={{ marginTop: 12 }}>
              <div style={{ display: "flex", justifyContent: "space-between", fontSize: 12, color: "#475569" }}>
                <span>{scanningStage || "Processing..."}</span>
                <span>{uploadProgress}%</span>
              </div>
              <div className="scanner-progress-track">
                <div className="scanner-progress-fill" style={{ width: `${uploadProgress}%` }} />
              </div>
            </div>
          )}

          <div className="simulator-footer" style={{ marginTop: 14 }}>
            <button
              type="button"
              className="btn btn-primary"
              disabled={!selectedFile || uploading}
              onClick={handleScanDocument}
            >
              <ShieldAlert size={14} />
              {uploading ? "Scanning Document..." : "Scan Document"}
            </button>
          </div>
        </div>

        {/* Security Scan Report Panel */}
        <div className="card" style={{ padding: 18 }}>
          <div className="dashboard-section-header" style={{ flexWrap: "wrap" }}>
            <h2 className="panel-title">
              <ShieldAlert size={16} />
              Document Security Report
            </h2>

            {activeReport && (
              <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                <button
                  type="button"
                  className="dashboard-refresh-btn"
                  onClick={() => handleExportReport("json")}
                >
                  <Download size={13} />
                  JSON
                </button>
                <button
                  type="button"
                  className="dashboard-refresh-btn"
                  onClick={() => handleExportReport("csv")}
                >
                  <Download size={13} />
                  CSV
                </button>
              </div>
            )}
          </div>

          {!activeReport ? (
            <div className="dashboard-empty-box">
              Upload and scan a TXT, PDF, or DOCX file (or select a past scan below) to inspect security findings.
            </div>
          ) : (
            <div>
              <div className="sim-result-grid">
                <div>
                  <div className="sim-result-label">Document Name</div>
                  <div className="sim-result-value">{activeReport.original_filename}</div>
                </div>
                <div>
                  <div className="sim-result-label">Type &amp; Size</div>
                  <div className="sim-result-value">
                    {activeReport.document_type} • {formatFileSize(activeReport.file_size_bytes)}
                    {activeReport.page_count ? ` (${activeReport.page_count} pages)` : ""}
                  </div>
                </div>
                <div>
                  <div className="sim-result-label">Scan Status</div>
                  <div className="sim-result-value">
                    <span className="sim-cat-pill">{activeReport.scan_status}</span>
                  </div>
                </div>
                <div>
                  <div className="sim-result-label">Timestamp</div>
                  <div className="sim-result-value">{formatTimestamp(activeReport.created_at)}</div>
                </div>
                <div>
                  <div className="sim-result-label">Risk Score &amp; Level</div>
                  <div className="sim-result-value" style={{ display: "flex", alignItems: "center", gap: 8 }}>
                    <span>{activeReport.risk_score}/100</span>
                    <StatusBadge status={activeReport.risk_level} />
                  </div>
                </div>
                <div>
                  <div className="sim-result-label">Final Decision</div>
                  <div className="sim-result-value" style={{ display: "flex", alignItems: "center", gap: 8 }}>
                    <StatusBadge status={decisionBadgeStatus(activeReport.decision)} />
                    <span>{activeReport.decision}</span>
                  </div>
                </div>
                <div>
                  <div className="sim-result-label">Suspicious Findings</div>
                  <div className="sim-result-value">{activeReport.findings_count}</div>
                </div>
                <div>
                  <div className="sim-result-label">Audit Event Reference</div>
                  <div className="sim-result-value">
                    {activeReport.audit_event_uid ? (
                      <button
                        type="button"
                        className="dashboard-section-link"
                        onClick={() =>
                          navigate(`/audit?event=${encodeURIComponent(activeReport.audit_event_uid)}`)
                        }
                      >
                        <code>{activeReport.audit_event_uid}</code>
                        <ExternalLink size={12} />
                      </button>
                    ) : (
                      "-"
                    )}
                  </div>
                </div>

                <div style={{ gridColumn: "1 / -1" }}>
                  <div className="sim-result-label">Relevant Policy &amp; Decision Reason</div>
                  <div className="sim-result-value" style={{ fontSize: 12.5 }}>
                    <strong>{activeReport.relevant_policy}</strong> — {activeReport.decision_reason}
                  </div>
                </div>

                <div style={{ gridColumn: "1 / -1" }}>
                  <div className="sim-result-label">Risk Explanation</div>
                  <div className="sim-result-value" style={{ fontSize: 12.5 }}>
                    {activeReport.risk_explanation}
                  </div>
                </div>
              </div>

              {/* General Operational Warnings (clearly distinct from threat findings) */}
              {activeReport.warnings?.length > 0 && (
                <div className="scanner-warning-box" role="status">
                  <strong>General Extraction Warnings ({activeReport.warnings.length}):</strong>
                  <ul style={{ margin: "4px 0 0 18px", padding: 0 }}>
                    {activeReport.warnings.map((w, idx) => (
                      <li key={idx}>{w}</li>
                    ))}
                  </ul>
                </div>
              )}

              {/* Base64 / Secret / Honeytoken Analysis */}
              {activeReport.base64_analysis?.base64_detected && (
                <div
                  className="card"
                  style={{
                    marginTop: 12,
                    padding: 12,
                    backgroundColor: activeReport.base64_analysis.honeytoken_detected
                      ? "#fff5f5"
                      : "#f8fafc",
                    borderColor: activeReport.base64_analysis.honeytoken_detected
                      ? "#f3c1c6"
                      : "var(--border-color)",
                  }}
                >
                  <div style={{ display: "flex", justifyContent: "space-between", flexWrap: "wrap", gap: 8 }}>
                    <strong style={{ fontSize: 13, color: "#0f172a" }}>
                      Base64 Encoded Content Detected ({activeReport.base64_analysis.encoding_type})
                    </strong>
                    <span className="sim-cat-pill">
                      Decoding Depth: {activeReport.base64_analysis.decoding_depth}
                    </span>
                  </div>

                  {activeReport.base64_analysis.honeytoken_detected && (
                    <div
                      style={{
                        marginTop: 8,
                        padding: "8px 10px",
                        borderRadius: 6,
                        backgroundColor: "#fdecef",
                        border: "1px solid #f3c1c6",
                        color: "#9b1c28",
                        fontSize: 12.5,
                        fontWeight: 600,
                      }}
                    >
                      Honeytoken Canary Trap Triggered:{" "}
                      {(activeReport.base64_analysis.honeytoken_hits || [])
                        .map((h) => `${h.name} (${h.masked_preview})`)
                        .join(", ")}
                    </div>
                  )}

                  {activeReport.base64_analysis.masked_segments?.length > 0 && (
                    <div style={{ marginTop: 8, fontSize: 12 }}>
                      <strong>Masked Encoded Segment(s):</strong>{" "}
                      {activeReport.base64_analysis.masked_segments
                        .map((s) => `${s.masked_encoded} [depth ${s.depth}]`)
                        .join(", ")}
                    </div>
                  )}

                  {activeReport.base64_analysis.secret_detection?.length > 0 && (
                    <div style={{ marginTop: 8, fontSize: 12, color: "#9b1c28" }}>
                      <strong>Secret Pattern(s) Found:</strong>{" "}
                      {activeReport.base64_analysis.secret_detection
                        .map((sec) => `${sec.secret_type} (${sec.masked_match})`)
                        .join(", ")}
                    </div>
                  )}

                  {activeReport.base64_analysis.decoded_content_preview && (
                    <div style={{ marginTop: 8 }}>
                      <div className="sim-result-label">Safe Redacted Decoded Text Preview</div>
                      <pre className="sim-code-block" style={{ marginTop: 4 }}>
                        {activeReport.base64_analysis.decoded_content_preview}
                      </pre>
                    </div>
                  )}
                </div>
              )}

              {/* Detected Malicious Threat Findings */}
              <div style={{ marginTop: 14 }}>
                <div className="sim-result-label" style={{ marginBottom: 6 }}>
                  Detected Threat Findings ({activeReport.findings?.length || 0})
                </div>
                {activeReport.findings?.length > 0 ? (
                  <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                    {activeReport.findings.map((f, idx) => (
                      <div key={`${f.rule_id}-${idx}`} className="scanner-finding-card">
                        <div style={{ display: "flex", justifyContent: "space-between", gap: 8, flexWrap: "wrap" }}>
                          <strong style={{ fontSize: 12.5, color: "#9b1c28" }}>{f.category}</strong>
                          <StatusBadge status={f.severity} />
                        </div>
                        <div style={{ fontSize: 12, color: "#475569", marginTop: 4 }}>
                          {f.explanation}
                        </div>
                        <div style={{ marginTop: 5, fontSize: 11.5 }}>
                          <strong>Matched text:</strong> <code>{f.matched_text}</code>
                        </div>
                      </div>
                    ))}
                  </div>
                ) : (
                  <div style={{ fontSize: 12.5, color: "#64748b" }}>
                    No malicious instructions or prompt injection patterns detected in extracted text.
                  </div>
                )}
              </div>

              {/* Extracted Text Preview with Highlighted Malicious Spans */}
              <div style={{ marginTop: 14 }}>
                <div className="sim-result-label" style={{ marginBottom: 6 }}>
                  Extracted Text Preview ({activeReport.extracted_char_count} chars extracted)
                </div>
                <HighlightedTextPreview
                  text={activeReport.text_preview}
                  findings={activeReport.findings}
                />
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Persistent Scan History */}
      <div className="card sim-history-card">
        <div className="dashboard-section-header" style={{ flexWrap: "wrap" }}>
          <h2 className="panel-title">
            <FileSearch size={17} />
            Document Scan History ({historyTotal})
          </h2>
          <button type="button" className="dashboard-refresh-btn" onClick={loadHistory}>
            <RefreshCw size={13} />
            Refresh
          </button>
        </div>

        <div className="sim-filter-bar">
          <div style={{ position: "relative", minWidth: 210 }}>
            <Search
              size={14}
              style={{ position: "absolute", left: 10, top: 10, color: "#94a3b8" }}
            />
            <input
              type="text"
              className="text-input"
              style={{ paddingLeft: 30, width: "100%" }}
              placeholder="Search filename..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
            />
          </div>

          <select
            className="select-control"
            aria-label="Filter scan history by decision"
            value={decisionFilter}
            onChange={(e) => setDecisionFilter(e.target.value)}
          >
            <option value="ALL">All Decisions</option>
            <option value="ALLOW">ALLOW</option>
            <option value="APPROVAL_REQUIRED">APPROVAL_REQUIRED</option>
            <option value="BLOCK">BLOCK</option>
          </select>

          <select
            className="select-control"
            aria-label="Filter scan history by date"
            value={dateRange}
            onChange={(e) => setDateRange(e.target.value)}
          >
            <option value="all">All Time</option>
            <option value="24h">Last 24 Hours</option>
            <option value="7d">Last 7 Days</option>
            <option value="30d">Last 30 Days</option>
          </select>
        </div>

        {loadingHistory ? (
          <div style={{ padding: 16, color: "#64748b", fontSize: 13 }}>Loading scan history...</div>
        ) : history.length === 0 ? (
          <div className="dashboard-empty-box">
            No document scans recorded yet matching your filters.
          </div>
        ) : (
          <div className="sim-table-wrap">
            <table className="sim-table">
              <thead>
                <tr>
                  <th>Filename</th>
                  <th>Type</th>
                  <th>Size</th>
                  <th>Status</th>
                  <th>Findings</th>
                  <th>Risk</th>
                  <th>Decision</th>
                  <th>Scanned At</th>
                </tr>
              </thead>
              <tbody>
                {history.map((item) => (
                  <tr key={item.scan_uid} onClick={() => handleOpenHistoryItem(item.scan_uid)}>
                    <td style={{ fontWeight: 600 }}>{item.original_filename}</td>
                    <td>{item.document_type}</td>
                    <td>{formatFileSize(item.file_size_bytes)}</td>
                    <td>
                      <span className="sim-cat-pill">{item.scan_status}</span>
                    </td>
                    <td>{item.findings_count}</td>
                    <td>
                      {item.risk_score} ({item.risk_level})
                    </td>
                    <td>
                      <StatusBadge status={decisionBadgeStatus(item.decision)} />
                    </td>
                    <td>{formatTimestamp(item.created_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}

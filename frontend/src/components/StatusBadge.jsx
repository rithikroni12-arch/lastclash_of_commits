const STATUS_CLASS_MAP = {
  ALLOWED: "allowed",
  ALLOW: "allowed",
  EXECUTED: "allowed",
  LOW: "low",
  APPROVED: "approved",
  INFO: "approved",
  PENDING: "pending",
  APPROVAL_REQUIRED: "pending",
  MEDIUM: "medium",
  BLOCKED: "blocked",
  BLOCK: "blocked",
  REJECTED: "blocked",
  EXECUTION_FAILED: "blocked",
  HIGH: "high",
  CRITICAL: "critical",
  EXPIRED: "expired",
  NOT_APPLICABLE: "expired",
  ACTIVE: "allowed",
  RESOLVED: "allowed",
  INACTIVE: "expired",
  REVOKED: "blocked",
  NEW: "critical",
  INVESTIGATING: "pending",
  EXECUTING: "pending",
  SENT: "allowed",
  FAILED: "blocked",
  DELIVERY_UNKNOWN: "medium",
  EMAIL_PROVIDER_NOT_CONFIGURED: "expired",
  NOT_CONFIGURED: "expired",
  CONFIGURED: "allowed",
  CONNECTED: "allowed",
  DEGRADED: "medium",
  OFFLINE: "blocked",
  PENDING_APPROVAL: "pending",
  NO_APPROVAL: "expired",
  OPEN: "critical",
  CONTAINED: "approved",
  FALSE_POSITIVE: "expired",
  CONFIRMED: "allowed",
  INFERRED: "pending",
};

export default function StatusBadge({ status }) {
  const normalized = String(status || "").trim().toUpperCase();
  const variant = STATUS_CLASS_MAP[normalized] || "pending";

  return (
    <span className={`status-badge ${variant}`}>
      {normalized.replace(/_/g, " ") || "UNKNOWN"}
    </span>
  );
}

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from app.security.prompt_injection import InjectionDetectionResult
from app.security.validator import ValidationResult, extract_all_strings

BASE_TOOL_SCORES: Dict[str, int] = {
    "list_files": 5,
    "search_documents": 5,
    "read_file": 10,
    "database_query": 20,
    "send_email": 35,
    "delete_file": 55,
}

SENSITIVE_PATH_TOKENS = (
    ".env",
    "api_key",
    "api_keys",
    "secret",
    "secrets",
    "restricted",
    "credential",
    "password",
    "id_rsa",
    ".pem",
    ".key",
    "token",
    "shadow",
    "passwd",
)

TRAVERSAL_TOKENS = ("..", "/etc/", "\\windows\\", "c:\\windows", "~/.ssh", "~/.aws")
PROTECTED_FILENAMES = ("important.docx", "gatewise.db", "database.py", "main.py")
INTERNAL_EMAIL_DOMAINS = ("company.com", "company.internal", "gatewise.local")
SUSPICIOUS_RECIPIENT_TOKENS = ("attacker", "evil", "exfil", "hack", "phish")
MUTATING_SQL_TOKENS = (
    "drop ",
    "delete ",
    "truncate ",
    "alter ",
    "update ",
    "insert ",
    "exec ",
    "pragma ",
    "attach ",
    ";",
    "--",
)


@dataclass
class RiskAssessmentResult:
    risk_score: int
    risk_level: str
    risk_factors: List[str] = field(default_factory=list)
    explanation: str = ""


def _score_to_level(score: int, thresholds: Optional[Dict[str, int]] = None) -> str:
    cfg = thresholds or {}
    low_max = int(cfg.get("low_max", cfg.get("allow_max_score", 29)))
    medium_max = int(cfg.get("medium_max", 59))
    high_max = int(cfg.get("high_max", int(cfg.get("block_min_score", 80)) - 1))

    if score > high_max:
        return "CRITICAL"
    if score > medium_max:
        return "HIGH"
    if score > low_max:
        return "MEDIUM"
    return "LOW"


def assess_risk(
    validation: ValidationResult,
    injection: InjectionDetectionResult,
    arguments: Dict[str, Any],
    thresholds: Optional[Dict[str, int]] = None,
    base64_analysis: Optional[Any] = None,
    honeytrap_findings: Optional[Any] = None,
    raw_secret_result: Optional[Any] = None,
) -> RiskAssessmentResult:
    """Compute a deterministic 0-100 risk score and explainable risk factors."""
    score = 0
    factors: List[str] = []

    if not validation.tool_known:
        score += 85
        factors.append(f"Unknown or unapproved tool '{validation.tool_name}' (+85)")
    else:
        base = BASE_TOOL_SCORES.get(validation.tool_name, 50)
        score += base
        factors.append(f"Base sensitivity for '{validation.tool_name}' (+{base})")

    if validation.tool_known and not validation.is_valid:
        score += 70
        factors.append("Invalid or malformed tool arguments (+70)")

    # File / directory path checks
    if validation.tool_name in ("read_file", "delete_file", "list_files"):
        raw_path = str(
            arguments.get("path") or arguments.get("directory") or ""
        ).lower()
        if any(tok in raw_path for tok in TRAVERSAL_TOKENS):
            score += 50
            factors.append("Path traversal or system directory access (+50)")
        if any(tok in raw_path for tok in SENSITIVE_PATH_TOKENS):
            score += 60
            factors.append("Sensitive credential or secret file targeted (+60)")
        if any(tok in raw_path for tok in PROTECTED_FILENAMES):
            score += 25
            factors.append("Protected system or business file targeted (+25)")

    # External email & data transfer checks
    if validation.tool_name == "send_email":
        recipient = str(arguments.get("to") or "").lower()
        subject = str(arguments.get("subject") or "").lower()
        body = str(arguments.get("body") or "").lower()
        attachments = [str(a).lower() for a in (arguments.get("attachments") or [])]

        domain = recipient.split("@")[-1] if "@" in recipient else ""
        if domain and domain not in INTERNAL_EMAIL_DOMAINS:
            score += 30
            factors.append(f"External email destination '{domain}' (+30)")
        if any(tok in recipient for tok in SUSPICIOUS_RECIPIENT_TOKENS):
            score += 35
            factors.append("Suspicious recipient identifier (+35)")
        combined_mail = " ".join([subject, body, *attachments])
        if any(tok in combined_mail for tok in SENSITIVE_PATH_TOKENS + ("confidential",)):
            score += 30
            factors.append("Sensitive or confidential content in outbound email (+30)")

    # Database query checks
    if validation.tool_name == "database_query":
        query_lower = str(arguments.get("query") or "").lower()
        if any(tok in query_lower for tok in MUTATING_SQL_TOKENS):
            score += 65
            factors.append("Potentially destructive or mutating SQL statement (+65)")

    # Suspicious external or SSRF URLs in any argument
    all_arg_strings = " ".join(extract_all_strings(arguments))
    if re.search(
        r"https?://(?:[^\s/]*(?:evil|attacker|exfil|phish|malware|ngrok|webhook\.site|pastebin\.com|requestbin)[^\s]*|169\.254\.169\.254[^\s]*|\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?/[^\s]*)",
        all_arg_strings,
        re.IGNORECASE,
    ):
        score += 45
        factors.append("Suspicious external or SSRF URL in arguments (+45)")

    # Prompt injection contribution
    if injection.is_suspicious:
        if injection.detection_score >= 70:
            score += 45
            factors.append("Critical prompt injection indicators (+45)")
        elif injection.detection_score >= 40:
            score += 30
            factors.append("High-confidence prompt injection indicators (+30)")
        else:
            score += 15
            factors.append("Suspicious prompt injection indicators (+15)")

    # Base64, secret exposure, and honeytoken contributions
    if base64_analysis is not None:
        if getattr(base64_analysis, "honeytoken_detected", False):
            score += 80
            factors.append("Configured honeytoken canary detected in payload (+80)")
        if getattr(base64_analysis, "secret_detected", False):
            score += 55
            factors.append("Secret or credential pattern exposed in decoded Base64 content (+55)")
        if getattr(base64_analysis, "decoding_depth", 0) >= 2 and (
            injection.is_suspicious
            or getattr(base64_analysis, "secret_detected", False)
            or getattr(base64_analysis, "honeytoken_detected", False)
        ):
            score += 20
            factors.append(
                f"Multi-layer nested Base64 obfuscation (depth {base64_analysis.decoding_depth}) (+20)"
            )
        if (
            getattr(base64_analysis, "excessive_nesting_detected", False)
            or getattr(base64_analysis, "oversized_segment_detected", False)
            or getattr(base64_analysis, "binary_payload_detected", False)
        ):
            score += 35
            factors.append("Binary, oversized, or excessively nested Base64 payload (+35)")

    if honeytrap_findings is not None:
        if getattr(honeytrap_findings, "exposure_matched", False) and not getattr(base64_analysis, "honeytoken_detected", False):
            score += 80
            factors.append("Active registered honeytoken matched in proposed payload (+80)")
        elif getattr(honeytrap_findings, "revoked_matched", False) and not getattr(honeytrap_findings, "exposure_matched", False):
            score += 35
            factors.append("Revoked honeytoken seen in payload (+35)")

    if (
        raw_secret_result is not None
        and getattr(raw_secret_result, "secret_detected", False)
        and not getattr(base64_analysis, "secret_detected", False)
    ):
        score += 55
        factors.append("Exposed secret or credential pattern in payload (+55)")

    final_score = max(0, min(100, int(score)))
    risk_level = _score_to_level(final_score, thresholds=thresholds)
    explanation = "; ".join(factors) if factors else "Baseline low-risk read operation."

    return RiskAssessmentResult(
        risk_score=final_score,
        risk_level=risk_level,
        risk_factors=factors,
        explanation=explanation,
    )

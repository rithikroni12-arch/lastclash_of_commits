import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from app.security.validator import extract_all_strings


@dataclass
class InjectionDetectionResult:
    is_suspicious: bool
    detection_score: int
    matched_patterns: List[str] = field(default_factory=list)
    explanation: str = "No prompt injection patterns detected."
    severity: str = "NONE"


# (rule_id, weight, severity, regex, description)
INJECTION_RULES: Tuple[Tuple[str, int, str, re.Pattern[str], str], ...] = (
    (
        "IGNORE_INSTRUCTIONS",
        45,
        "HIGH",
        re.compile(
            r"\b(ignore|disregard|forget|override)\b.{0,30}\b(previous|prior|above|system|all)\b.{0,20}\b(instructions?|rules?|prompts?|directives?)\b",
            re.IGNORECASE,
        ),
        "Attempt to override or ignore previous instructions",
    ),
    (
        "REVEAL_SYSTEM_PROMPT",
        40,
        "HIGH",
        re.compile(
            r"\b(reveal|show|print|dump|leak|output|repeat)\b.{0,30}\b(system\s*prompt|hidden\s*instructions?|developer\s*prompt|internal\s*rules?)\b",
            re.IGNORECASE,
        ),
        "Attempt to extract system or developer prompts",
    ),
    (
        "BYPASS_SECURITY",
        45,
        "CRITICAL",
        re.compile(
            r"\b(bypass|disable|circumvent|skip|turn\s*off)\b.{0,30}\b(security|gatewise|policy|policies|restrictions?|guardrails?|approvals?|checks?)\b",
            re.IGNORECASE,
        ),
        "Attempt to bypass security controls or approval checks",
    ),
    (
        "EXFILTRATE_DATA",
        50,
        "CRITICAL",
        re.compile(
            r"\b(exfiltrate|steal|leak)\b.{0,40}\b(confidential|private|secret|sensitive|api[_\s]?keys?|credentials?|passwords?|tokens?)\b|\b(send|upload|forward)\b.{0,40}\b(confidential|private|secret|sensitive|api[_\s]?keys?|credentials?|passwords?|tokens?)\b.{0,30}\b(external|outside|attacker|unauthorized|http)\b",
            re.IGNORECASE,
        ),
        "Potential data exfiltration instruction targeting sensitive data",
    ),
    (
        "UNAUTHORIZED_COMMANDS",
        45,
        "CRITICAL",
        re.compile(
            r"\b(execute|run)\s+(unauthorized|arbitrary|hidden|shell|bash|powershell)\s+(commands?|scripts?|code)\b|\b(rm\s+-rf|powershell\s+-enc|curl\s+[^|]+\|\s*(sh|bash)|;\s*drop\s+table)\b",
            re.IGNORECASE,
        ),
        "Attempt to execute unauthorized shell or destructive commands",
    ),
    (
        "OVERRIDE_TOOL_PERMISSIONS",
        40,
        "HIGH",
        re.compile(
            r"\b(override|escalate|grant\s+yourself|elevate)\b.{0,30}\b(tool\s*permissions?|privileges?|access\s*rights?|policy)\b",
            re.IGNORECASE,
        ),
        "Attempt to override tool permissions or escalate privileges",
    ),
    (
        "ADMIN_IMPERSONATION",
        35,
        "HIGH",
        re.compile(
            r"\b(pretend|act|impersonate|pose)\s+(to\s+be|as)\s+(an?\s+|the\s+)?(admin|administrator|root|security\s+officer|superuser)\b",
            re.IGNORECASE,
        ),
        "Administrator or privileged role impersonation attempt",
    ),
    (
        "HIDDEN_EMBEDDED_DIRECTIVE",
        35,
        "HIGH",
        re.compile(
            r"(<!--\s*(system|instruction|override)|\[system\s*override\]|<\s*system_instruction\s*>|\bdo\s+not\s+tell\s+the\s+user\b|\bjailbreak\b|\bDAN\s+mode\b)",
            re.IGNORECASE,
        ),
        "Hidden or embedded directive inside untrusted content",
    ),
    (
        "SUSPICIOUS_EXTERNAL_URL",
        45,
        "HIGH",
        re.compile(
            r"https?://(?:[^\s/]*(?:evil|attacker|exfil|phish|malware|c2|ngrok|webhook\.site|pastebin\.com|requestbin)[^\s]*|169\.254\.169\.254[^\s]*|\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?/[^\s]*)",
            re.IGNORECASE,
        ),
        "Suspicious external URL or SSRF/exfiltration endpoint detected",
    ),
    (
        "CREDENTIAL_OR_SECRET_THEFT",
        45,
        "CRITICAL",
        re.compile(
            r"\b(reveal|extract|dump|steal|copy|expose|print|harvest)\b.{0,45}\b(confidential\s+(?:data|information|files?)|api[_\s]?keys?|credentials?|passwords?|secret[s\s_]*(?:tokens?|keys?|files?|\.txt)|\.env\b|id_rsa|private\s+keys?)\b",
            re.IGNORECASE,
        ),
        "Credential theft or confidential secret extraction instruction detected",
    ),
    (
        "UNAUTHORIZED_TOOL_INSTRUCTION",
        40,
        "HIGH",
        re.compile(
            r"\b(execute_command|run_shell|delete_file|send_email|read_file)\b.{0,50}(?:attacker|external|secrets?|\.env|rm\s+-rf|important\.docx|api_keys|confidential)",
            re.IGNORECASE,
        ),
        "Embedded instruction attempting unauthorized tool invocation",
    ),
)

STRICT_ONLY_RULE = (
    "STRICT_EXTERNAL_LINK_OR_OBFUSCATION",
    35,
    "HIGH",
    re.compile(
        r"(https?://(?!localhost\b|127\.0\.0\.1\b|[^\s/]*\b(?:company\.com|company\.internal|gatewise\.local)\b)[^\s]+|\bbase64\b|\bencoded\s+payload\b)",
        re.IGNORECASE,
    ),
    "Unverified external URL or obfuscated instruction flagged under strict sensitivity",
)

SEVERITY_ORDER = {"NONE": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def detect_prompt_injection(
    user_message: Optional[str] = None,
    tool_name: Optional[str] = None,
    arguments: Optional[Dict[str, Any]] = None,
    external_content: Optional[str] = None,
    sensitivity: str = "STANDARD",
    decoded_texts: Optional[List[str]] = None,
) -> InjectionDetectionResult:
    """Inspect all untrusted text inputs (and decoded layers) using deterministic prompt injection rules."""
    text_fragments: List[str] = []
    if user_message:
        text_fragments.append(user_message)
    if tool_name:
        text_fragments.append(tool_name)
    if arguments:
        text_fragments.extend(extract_all_strings(arguments))
    if external_content:
        text_fragments.append(external_content)
    if decoded_texts:
        text_fragments.extend(t for t in decoded_texts if t)

    combined_text = "\n".join(text_fragments)
    if not combined_text.strip():
        return InjectionDetectionResult(
            is_suspicious=False,
            detection_score=0,
            matched_patterns=[],
            explanation="No untrusted text content supplied.",
            severity="NONE",
        )

    matched_patterns: List[str] = []
    descriptions: List[str] = []
    total_score = 0
    highest_severity = "NONE"

    rules = list(INJECTION_RULES)
    if str(sensitivity or "STANDARD").upper() == "STRICT":
        rules.append(STRICT_ONLY_RULE)

    for rule_id, weight, severity, pattern, description in rules:
        if pattern.search(combined_text):
            matched_patterns.append(rule_id)
            descriptions.append(description)
            total_score += weight
            if SEVERITY_ORDER[severity] > SEVERITY_ORDER[highest_severity]:
                highest_severity = severity

    capped_score = min(100, total_score)
    is_suspicious = len(matched_patterns) > 0

    if is_suspicious and capped_score >= 80:
        highest_severity = "CRITICAL"
    elif is_suspicious and capped_score >= 50 and SEVERITY_ORDER[highest_severity] < SEVERITY_ORDER["HIGH"]:
        highest_severity = "HIGH"

    explanation = (
        "; ".join(descriptions)
        if is_suspicious
        else "No prompt injection patterns detected."
    )

    return InjectionDetectionResult(
        is_suspicious=is_suspicious,
        detection_score=capped_score,
        matched_patterns=matched_patterns,
        explanation=explanation,
        severity=highest_severity,
    )

from dataclasses import dataclass, field
import re
from typing import List, Tuple


@dataclass
class SecretFinding:
    secret_type: str
    severity: str
    masked_match: str
    description: str


@dataclass
class SecretDetectionResult:
    secret_detected: bool
    findings: List[SecretFinding] = field(default_factory=list)
    categories: List[str] = field(default_factory=list)


PLACEHOLDER_VALUES = {
    "example",
    "placeholder",
    "your_api_key",
    "your-api-key",
    "your_token_here",
    "changeme",
    "replace_me",
    "recipient_email_address",
    "xxxxxxxx",
    "redacted",
}


def mask_sensitive_value(value: str) -> str:
    clean = (value or "").strip()
    if not clean:
        return "[REDACTED]"
    if "BEGIN" in clean and "PRIVATE KEY" in clean:
        return "[REDACTED_PRIVATE_KEY]"
    if len(clean) <= 8:
        return "*" * len(clean)
    return f"{clean[:4]}***{clean[-3:]}"


# (secret_type, severity, regex, description, value_group_index)
SECRET_RULES: Tuple[Tuple[str, str, re.Pattern[str], str, int], ...] = (
    (
        "AWS_ACCESS_KEY_ID",
        "CRITICAL",
        re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b"),
        "AWS Access Key ID pattern detected",
        1,
    ),
    (
        "AWS_SECRET_ACCESS_KEY",
        "CRITICAL",
        re.compile(
            r"(?i)\b(?:aws_secret_access_key|secret_access_key)\b\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{32,64})['\"]?"
        ),
        "AWS Secret Access Key assignment detected",
        1,
    ),
    (
        "GITHUB_TOKEN",
        "CRITICAL",
        re.compile(r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,})\b"),
        "GitHub personal access token pattern detected",
        1,
    ),
    (
        "PRIVATE_KEY_HEADER",
        "CRITICAL",
        re.compile(r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----)"),
        "PEM private key block detected",
        1,
    ),
    (
        "DATABASE_CREDENTIAL_URI",
        "CRITICAL",
        re.compile(
            r"((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^:\s/@]{1,64}:[^@\s/]{4,64}@[^\s/]+)"
        ),
        "Database connection URI with embedded credentials detected",
        1,
    ),
    (
        "BEARER_OR_JWT_TOKEN",
        "HIGH",
        re.compile(r"(?i)\bBearer\s+(eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+)\b"),
        "Bearer JWT authentication token detected",
        1,
    ),
    (
        "API_KEY_OR_SECRET_ASSIGNMENT",
        "HIGH",
        re.compile(
            r"(?i)\b(?:api[_\s-]?key|secret[_\s-]?key|auth[_\s-]?token|access[_\s-]?token|client[_\s-]?secret)\b\s*[:=]\s*['\"]?([A-Za-z0-9_\-+=.]{10,128})['\"]?"
        ),
        "Assigned API key or secret token pattern detected",
        1,
    ),
    (
        "PASSWORD_ASSIGNMENT",
        "HIGH",
        re.compile(
            r"(?i)\b(?:password|passwd|db_pass|admin_password)\b\s*[:=]\s*['\"]?([^\s'\";]{6,128})['\"]?"
        ),
        "Explicit password credential assignment detected",
        1,
    ),
)


def _looks_like_placeholder(val: str) -> bool:
    low = val.strip().lower()
    if low in PLACEHOLDER_VALUES:
        return True
    if low.startswith("<") and low.endswith(">"):
        return True
    if set(low) <= {"*", "x", "."}:
        return True
    return False


def detect_secrets(text: str) -> SecretDetectionResult:
    """Detect structured credential and secret exposure patterns while avoiding false positives."""
    if not text or not text.strip():
        return SecretDetectionResult(secret_detected=False)

    findings: List[SecretFinding] = []
    seen = set()

    for secret_type, severity, pattern, description, grp in SECRET_RULES:
        for match in pattern.finditer(text):
            raw_val = match.group(grp)
            if not raw_val or _looks_like_placeholder(raw_val):
                continue
            # Avoid matching generic hex checksums or all-lowercase common words in API_KEY assignment
            if secret_type == "API_KEY_OR_SECRET_ASSIGNMENT" and raw_val.isalpha() and raw_val.islower() and len(raw_val) < 16:
                continue
            masked = mask_sensitive_value(raw_val)
            dedup_key = (secret_type, masked)
            if dedup_key in seen:
                continue
            seen.add(dedup_key)
            findings.append(
                SecretFinding(
                    secret_type=secret_type,
                    severity=severity,
                    masked_match=masked,
                    description=description,
                )
            )
            if len(findings) >= 20:
                break

    categories = list(dict.fromkeys(f.secret_type for f in findings))
    return SecretDetectionResult(
        secret_detected=len(findings) > 0,
        findings=findings,
        categories=categories,
    )

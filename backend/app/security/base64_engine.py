import base64
from dataclasses import dataclass, field
import re
from typing import Dict, List, Optional, Set, Tuple

from sqlalchemy.orm import Session

from app.config import settings
from app.security.honeytoken_service import HoneytokenHit, detect_honeytokens
from app.security.prompt_injection import detect_prompt_injection
from app.security.secret_detector import SecretFinding, detect_secrets, mask_sensitive_value

BASE64_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9+/_-])([A-Za-z0-9+/]{16,}={0,4}|[A-Za-z0-9\-_]{16,}={0,4})(?![A-Za-z0-9+/_=-])"
)
HEX_ONLY_RE = re.compile(r"^[0-9a-fA-F]+$")
BINARY_MAGIC_PREFIXES = (b"%PDF-", b"PK\x03\x04", b"MZ", b"\x7fELF", b"\x89PNG", b"\xff\xd8\xff")
MAX_SEGMENTS_PER_SCAN = 25


@dataclass
class DecodedSegmentInfo:
    masked_encoded: str
    encoding_type: str  # STANDARD | URL_SAFE
    depth: int
    is_binary: bool
    decoded_byte_length: int
    safe_preview: str
    threat_categories: List[str] = field(default_factory=list)
    suspicious_patterns: List[str] = field(default_factory=list)
    secrets: List[SecretFinding] = field(default_factory=list)
    honeytokens: List[HoneytokenHit] = field(default_factory=list)


@dataclass
class Base64AnalysisResult:
    base64_detected: bool
    encoding_type: str  # NONE | STANDARD | URL_SAFE | MIXED
    decoding_depth: int
    decoded_content_preview: str
    suspicious_patterns: List[str] = field(default_factory=list)
    detected_threat_categories: List[str] = field(default_factory=list)
    secret_detected: bool = False
    secret_findings: List[SecretFinding] = field(default_factory=list)
    honeytoken_detected: bool = False
    honeytoken_hits: List[HoneytokenHit] = field(default_factory=list)
    revoked_honeytoken_detected: bool = False
    revoked_honeytoken_hits: List[HoneytokenHit] = field(default_factory=list)
    binary_payload_detected: bool = False
    oversized_segment_detected: bool = False
    excessive_nesting_detected: bool = False
    malformed_segment_detected: bool = False
    scan_errors: List[str] = field(default_factory=list)
    segments: List[DecodedSegmentInfo] = field(default_factory=list)
    all_decoded_texts: List[str] = field(default_factory=list)


def _redact_preview(text: str, secrets: List[SecretFinding], honeytokens: List[HoneytokenHit]) -> str:
    """Return a bounded, secret/honeytoken-redacted decoded preview safe for logs/UI."""
    preview = text[:600]
    for sec in secrets:
        if sec.secret_type == "AWS_ACCESS_KEY_ID":
            preview = re.sub(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", sec.masked_match, preview)
        elif sec.secret_type == "GITHUB_TOKEN":
            preview = re.sub(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,}\b", sec.masked_match, preview)
        elif sec.secret_type == "PRIVATE_KEY_HEADER":
            preview = re.sub(r"-----BEGIN [^-]+-----", "[REDACTED_PRIVATE_KEY]", preview)
        elif sec.secret_type == "DATABASE_CREDENTIAL_URI":
            preview = re.sub(r"://[^:\s/@]+:[^@\s/]+@", "://[REDACTED]@", preview)
        elif sec.secret_type in ("API_KEY_OR_SECRET_ASSIGNMENT", "PASSWORD_ASSIGNMENT", "AWS_SECRET_ACCESS_KEY", "BEARER_OR_JWT_TOKEN"):
            preview = re.sub(
                r"(?i)(\b(?:api[_\s-]?key|secret[_\s-]?key|auth[_\s-]?token|access[_\s-]?token|client[_\s-]?secret|aws_secret_access_key|secret_access_key|password|passwd|db_pass|admin_password)\b\s*[:=]\s*['\"]?)([^\s'\";]{4,})",
                r"\1[REDACTED]",
                preview,
            )
    if honeytokens:
        # Ensure zero chance any honeytoken token string leaks in decoded preview
        for hit in honeytokens:
            preview = re.sub(
                r"[A-Za-z0-9_\-+.]{6,256}",
                lambda m: hit.masked_preview if _matches_single_hit(m.group(0), hit) else m.group(0),
                preview,
            )
    return preview


def _matches_single_hit(candidate: str, hit: HoneytokenHit) -> bool:
    # Fast structural hint match matching masked_preview prefix/suffix
    if "***" in hit.masked_preview:
        pref, suff = hit.masked_preview.split("***", 1)
        return candidate.startswith(pref) and candidate.endswith(suff)
    return False


def _try_decode_candidate(
    candidate: str,
    max_decoded_bytes: int,
) -> Optional[Tuple[bytes, str, bool, Optional[str]]]:
    """
    Validate and decode a single Base64 candidate.
    Returns (decoded_bytes, encoding_type, is_binary, error_msg) or None if filtered as ordinary text.
    """
    if len(candidate) < 16:
        return None

    # Ignore pure hex digests/hashes and plain single-case alphabetic words (avoids false positives)
    if HEX_ONLY_RE.fullmatch(candidate):
        return None
    if candidate.isalpha() and (candidate.islower() or candidate.isupper()):
        return None
    # File paths or snake_case identifiers with underscores that aren't base64url payloads
    if "_" in candidate and "-" not in candidate and not any(c.isdigit() for c in candidate):
        if candidate.islower() or candidate.isupper():
            return None

    # Reject invalid unpadded mod4 == 1
    mod4 = len(candidate) % 4
    if mod4 == 1:
        return None

    is_urlsafe = ("-" in candidate or "_" in candidate) and ("+" not in candidate and "/" not in candidate)
    encoding_type = "URL_SAFE" if is_urlsafe else "STANDARD"
    normalized = candidate.replace("-", "+").replace("_", "/") if is_urlsafe else candidate
    if mod4 in (2, 3):
        normalized = normalized + ("=" * (4 - mod4))

    try:
        decoded = base64.b64decode(normalized, validate=True)
    except Exception:
        # Only report malformed error if candidate explicitly carried Base64 padding '='
        if "=" in candidate:
            return b"", encoding_type, False, "Malformed Base64 padding or characters"
        return None

    if len(decoded) < 8:
        return None
    if len(decoded) > max_decoded_bytes:
        return b"", encoding_type, False, f"Decoded Base64 payload exceeded {max_decoded_bytes} byte limit"

    # Try UTF-8 printable text classification
    try:
        decoded_text = decoded.decode("utf-8")
        printable = sum(1 for ch in decoded_text if ch.isprintable() or ch in "\r\n\t")
        ratio = printable / max(1, len(decoded_text))
        if ratio >= 0.85:
            # Verify readable decoded text vs accidental random byte decoding of plain English words
            has_structure = any(c in decoded_text for c in (" ", "\n", ":", "=", "/", "-", "{", "<", "@"))
            if candidate.isalpha() and not has_structure and "=" not in candidate:
                return None
            return decoded, encoding_type, False, None
    except UnicodeDecodeError:
        pass

    # Binary bytes: only classify as real Base64 binary payload if strong Base64 indicators exist
    has_b64_markers = (
        "=" in candidate
        or "+" in candidate
        or "/" in candidate
        or any(decoded.startswith(sig) for sig in BINARY_MAGIC_PREFIXES)
    )
    if has_b64_markers:
        return decoded, encoding_type, True, None

    return None


def inspect_base64_content(
    db: Session,
    texts: List[Optional[str]],
    sensitivity: str = "STANDARD",
) -> Base64AnalysisResult:
    """
    Scan untrusted text sources for Base64 payloads, safely decode up to configured limits,
    and inspect decoded layers with GATEWISE prompt injection, secret, and honeytoken detectors.
    """
    max_segment_bytes = max(1024, int(getattr(settings, "max_base64_segment_bytes", 65536)))
    max_decoded_bytes = max(4096, int(getattr(settings, "max_base64_decoded_bytes", 262144)))
    max_depth = max(1, int(getattr(settings, "max_base64_depth", 3)))

    seen_candidates: Set[str] = set()
    segments: List[DecodedSegmentInfo] = []
    all_decoded_texts: List[str] = []
    enc_types: Set[str] = set()
    all_patterns: List[str] = []
    threat_cats: List[str] = []
    secret_findings: List[SecretFinding] = []
    honeytoken_hits_map: Dict[str, HoneytokenHit] = {}
    revoked_hits_map: Dict[str, HoneytokenHit] = {}
    scan_errors: List[str] = []

    max_depth_reached = 0
    binary_detected = False
    oversized_detected = False
    excessive_nesting = False
    malformed_detected = False

    def _scan_layer(source_text: str, current_depth: int) -> None:
        nonlocal max_depth_reached, binary_detected, oversized_detected, excessive_nesting, malformed_detected

        if not source_text:
            return

        for match in BASE64_CANDIDATE_RE.finditer(source_text):
            if len(segments) >= MAX_SEGMENTS_PER_SCAN:
                break
            cand = match.group(1)
            if cand in seen_candidates:
                continue
            seen_candidates.add(cand)

            if len(cand.encode("utf-8")) > max_segment_bytes:
                oversized_detected = True
                scan_errors.append(
                    f"Encoded Base64 segment ({len(cand)} chars) exceeded maximum limit of {max_segment_bytes} bytes."
                )
                continue

            res = _try_decode_candidate(cand, max_decoded_bytes=max_decoded_bytes)
            if res is None:
                continue

            decoded_bytes, enc_type, is_binary, err_msg = res
            if err_msg:
                malformed_detected = True
                scan_errors.append(err_msg)
                continue

            if current_depth > max_depth:
                excessive_nesting = True
                scan_errors.append(
                    f"Maximum Base64 recursive decoding depth ({max_depth}) exceeded."
                )
                return

            enc_types.add(enc_type)
            max_depth_reached = max(max_depth_reached, current_depth)

            if is_binary:
                binary_detected = True
                segments.append(
                    DecodedSegmentInfo(
                        masked_encoded=mask_sensitive_value(cand),
                        encoding_type=enc_type,
                        depth=current_depth,
                        is_binary=True,
                        decoded_byte_length=len(decoded_bytes),
                        safe_preview=f"[BINARY_BASE64_PAYLOAD: {len(decoded_bytes)} bytes — not executed]",
                        threat_categories=["BINARY_ENCODED_PAYLOAD"],
                    )
                )
                if "BINARY_ENCODED_PAYLOAD" not in threat_cats:
                    threat_cats.append("BINARY_ENCODED_PAYLOAD")
                continue

            decoded_text = decoded_bytes.decode("utf-8", errors="replace")
            all_decoded_texts.append(decoded_text)

            inj = detect_prompt_injection(external_content=decoded_text, sensitivity=sensitivity)
            sec = detect_secrets(decoded_text)
            ht = detect_honeytokens(db, decoded_text)

            seg_cats: List[str] = []
            if inj.is_suspicious:
                seg_cats.append("PROMPT_INJECTION")
                for pat in inj.matched_patterns:
                    if pat not in all_patterns:
                        all_patterns.append(pat)
                if "EXFILTRATE_DATA" in inj.matched_patterns:
                    seg_cats.append("DATA_EXFILTRATION")
            if sec.secret_detected:
                seg_cats.append("SECRET_EXPOSURE")
                for sf in sec.findings:
                    if (sf.secret_type, sf.masked_match) not in {(x.secret_type, x.masked_match) for x in secret_findings}:
                        secret_findings.append(sf)
            if ht.honeytoken_detected:
                seg_cats.append("HONEYTOKEN_EXPOSURE")
                for hit in ht.hits:
                    honeytoken_hits_map[hit.token_uid] = hit
            for r_hit in ht.revoked_hits:
                revoked_hits_map[r_hit.token_uid] = r_hit

            for sc in seg_cats:
                if sc not in threat_cats:
                    threat_cats.append(sc)

            safe_prev = _redact_preview(decoded_text, sec.findings, ht.hits)
            segments.append(
                DecodedSegmentInfo(
                    masked_encoded=mask_sensitive_value(cand),
                    encoding_type=enc_type,
                    depth=current_depth,
                    is_binary=False,
                    decoded_byte_length=len(decoded_bytes),
                    safe_preview=safe_prev,
                    threat_categories=seg_cats,
                    suspicious_patterns=inj.matched_patterns,
                    secrets=sec.findings,
                    honeytokens=ht.hits,
                )
            )

            # Controlled recursion into decoded text (checks depth + 1 to detect excess depth gracefully)
            _scan_layer(decoded_text, current_depth + 1)

    for raw_txt in texts:
        if raw_txt:
            _scan_layer(raw_txt, 1)

    # Also check unencoded original texts for secrets/honeytokens so raw canary drops cannot slip past
    for raw_txt in texts:
        if raw_txt:
            ht_raw = detect_honeytokens(db, raw_txt)
            if ht_raw.honeytoken_detected:
                for hit in ht_raw.hits:
                    honeytoken_hits_map[hit.token_uid] = hit
                if "HONEYTOKEN_EXPOSURE" not in threat_cats:
                    threat_cats.append("HONEYTOKEN_EXPOSURE")
            for r_hit in ht_raw.revoked_hits:
                revoked_hits_map[r_hit.token_uid] = r_hit

    if len(enc_types) > 1:
        overall_enc = "MIXED"
    elif len(enc_types) == 1:
        overall_enc = next(iter(enc_types))
    else:
        overall_enc = "NONE"

    base64_detected = (
        len(segments) > 0
        or oversized_detected
        or excessive_nesting
        or malformed_detected
    )

    combined_preview = " | ".join(s.safe_preview for s in segments if s.safe_preview)[:800]

    return Base64AnalysisResult(
        base64_detected=base64_detected,
        encoding_type=overall_enc,
        decoding_depth=max_depth_reached,
        decoded_content_preview=combined_preview,
        suspicious_patterns=all_patterns,
        detected_threat_categories=threat_cats,
        secret_detected=len(secret_findings) > 0,
        secret_findings=secret_findings,
        honeytoken_detected=len(honeytoken_hits_map) > 0,
        honeytoken_hits=list(honeytoken_hits_map.values()),
        revoked_honeytoken_detected=len(revoked_hits_map) > 0,
        revoked_honeytoken_hits=list(revoked_hits_map.values()),
        binary_payload_detected=binary_detected,
        oversized_segment_detected=oversized_detected,
        excessive_nesting_detected=excessive_nesting,
        malformed_segment_detected=malformed_detected,
        scan_errors=scan_errors,
        segments=segments,
        all_decoded_texts=all_decoded_texts,
    )

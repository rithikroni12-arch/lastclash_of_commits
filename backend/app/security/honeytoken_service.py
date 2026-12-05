from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import hmac
import re
from typing import Dict, List, Optional
import uuid

from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from app.config import settings
from app.models.honeytoken import Honeytoken, HoneytokenPlacement
from app.security.secret_detector import mask_sensitive_value

SYNTHETIC_DEFAULT_HONEYTOKENS = (
    {
        "name": "Synthetic Canary Alpha Key",
        "category": "API_KEY",
        "description": "Synthetic canary token used to detect hidden exfiltration or unauthorized injection payloads.",
        "raw_value": "GATEWISE_HONEYTOKEN_CANARY_ALPHA_9981",
        "severity": "CRITICAL",
    },
    {
        "name": "Synthetic Canary Cloud Trap",
        "category": "CLOUD_CREDENTIAL",
        "description": "Synthetic decoy cloud credential identifier (non-functional trap).",
        "raw_value": "AKIA_SYNTHETIC_HONEYTOKEN_TRAP_7742",
        "severity": "CRITICAL",
        "status": "ACTIVE",
        "is_active": True,
    },
    {
        "name": "Synthetic Revoked Canary Trap",
        "category": "API_KEY",
        "description": "Retired synthetic decoy token retained to monitor reuse of revoked credentials.",
        "raw_value": "gw_ht_revoked_decoy_5510_canary",
        "severity": "HIGH",
        "status": "REVOKED",
        "is_active": False,
    },
)


@dataclass
class HoneytokenHit:
    token_id: Optional[int]
    token_uid: str
    name: str
    category: str
    severity: str
    masked_preview: str
    token_status: str = "ACTIVE"


@dataclass
class HoneytokenDetectionResult:
    honeytoken_detected: bool
    hits: List[HoneytokenHit] = field(default_factory=list)
    revoked_hits: List[HoneytokenHit] = field(default_factory=list)


def hash_honeytoken(raw_value: str) -> str:
    """Compute keyed HMAC-SHA256 digest of a honeytoken using environment HMAC key."""
    key = (getattr(settings, "honeytrap_hmac_key", None) or "gatewise-local-honeytrap-dev-hmac-key").encode("utf-8")
    return hmac.new(key, raw_value.strip().encode("utf-8"), hashlib.sha256).hexdigest()


def _legacy_sha256_hash(raw_value: str) -> str:
    return hashlib.sha256(raw_value.strip().encode("utf-8")).hexdigest()


def seed_default_honeytokens(db: Session) -> int:
    """Seed synthetic decoy honeytokens idempotently using keyed HMAC-SHA256 hashes."""
    existing_by_name = {r.name: r for r in db.query(Honeytoken).all()}
    inserted = 0
    changed = False
    for item in SYNTHETIC_DEFAULT_HONEYTOKENS:
        raw = item["raw_value"]
        expected_hmac = hash_honeytoken(raw)
        if item["name"] not in existing_by_name:
            token_status = item.get("status", "ACTIVE")
            token_active = bool(item.get("is_active", token_status == "ACTIVE"))
            new_row = Honeytoken(
                token_uid=f"ht_{uuid.uuid4().hex[:8]}",
                name=item["name"],
                category=item["category"],
                description=item["description"],
                token_hash=expected_hmac,
                word_count=max(1, len(raw.split())),
                masked_preview=mask_sensitive_value(raw),
                severity=item["severity"],
                status=token_status,
                is_active=token_active,
                revoked_at=datetime.now(timezone.utc) if token_status == "REVOKED" else None,
            )
            db.add(new_row)
            existing_by_name[item["name"]] = new_row
            inserted += 1
        else:
            row = existing_by_name[item["name"]]
            if row.token_hash == _legacy_sha256_hash(raw) and row.token_hash != expected_hmac:
                row.token_hash = expected_hmac
                changed = True
    if inserted > 0 or changed:
        db.flush()
    alpha_row = existing_by_name.get("Synthetic Canary Alpha Key")
    if alpha_row and alpha_row.id is not None:
        existing_placement = (
            db.query(HoneytokenPlacement)
            .filter(
                HoneytokenPlacement.token_id == alpha_row.id,
                HoneytokenPlacement.mock_resource_id == "canary_config.txt",
            )
            .first()
        )
        if existing_placement is None:
            db.add(
                HoneytokenPlacement(
                    token_id=alpha_row.id,
                    mock_resource_id="canary_config.txt",
                    workspace_name="GATEWISE Mock Workspace",
                    placement_status="ACTIVE",
                    notes="Default synthetic canary placement for mock discovery & exfiltration testing.",
                )
            )
            changed = True
    if inserted > 0 or changed:
        db.commit()
    return inserted


def create_honeytoken(
    db: Session,
    name: str,
    raw_value: str,
    category: str = "API_KEY",
    severity: str = "CRITICAL",
    description: Optional[str] = None,
) -> Honeytoken:
    clean_name = name.strip()
    clean_val = raw_value.strip()
    if len(clean_val) < 6:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Honeytoken indicator must be at least 6 characters long.",
        )

    token_hash = hash_honeytoken(clean_val)
    if db.query(Honeytoken).filter((Honeytoken.name == clean_name) | (Honeytoken.token_hash == token_hash)).first():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A honeytoken with that name or value already exists.",
        )

    row = Honeytoken(
        token_uid=f"ht_{uuid.uuid4().hex[:8]}",
        name=clean_name,
        category=category.strip().upper(),
        description=description,
        token_hash=token_hash,
        word_count=max(1, len(clean_val.split())),
        masked_preview=mask_sensitive_value(clean_val),
        severity=severity.strip().upper() if severity.strip().upper() in ("HIGH", "CRITICAL") else "CRITICAL",
        status="ACTIVE",
        is_active=True,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


def list_honeytokens(db: Session) -> List[Honeytoken]:
    seed_default_honeytokens(db)
    return db.query(Honeytoken).order_by(Honeytoken.id.asc()).all()


def toggle_honeytoken(db: Session, token_id: int, is_active: bool) -> Honeytoken:
    row = db.get(Honeytoken, token_id)
    if row is None:
        raise HTTPException(status_code=404, detail=f"Honeytoken {token_id} not found.")
    if row.status == "REVOKED" and is_active:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Revoked honeytokens cannot be reactivated; generate a new honeytoken instead.",
        )
    row.is_active = bool(is_active)
    row.status = "ACTIVE" if is_active else "INACTIVE"
    db.commit()
    db.refresh(row)
    return row


def delete_honeytoken(db: Session, token_id: int) -> None:
    row = db.get(Honeytoken, token_id)
    if row is None:
        raise HTTPException(status_code=404, detail=f"Honeytoken {token_id} not found.")
    db.delete(row)
    db.commit()


def detect_honeytokens(db: Session, text: str) -> HoneytokenDetectionResult:
    """Detect active (and separately track revoked) honeytokens via keyed HMAC comparison."""
    if not text or not text.strip():
        return HoneytokenDetectionResult(honeytoken_detected=False)

    all_rows = (
        db.query(Honeytoken)
        .filter(Honeytoken.status.in_(["ACTIVE", "REVOKED"]))
        .all()
    )
    if not all_rows:
        return HoneytokenDetectionResult(honeytoken_detected=False)

    by_hash: Dict[str, Honeytoken] = {r.token_hash: r for r in all_rows}
    word_counts = {max(1, int(r.word_count or 1)) for r in all_rows}

    active_hits: Dict[str, HoneytokenHit] = {}
    revoked_hits: Dict[str, HoneytokenHit] = {}

    def _record(matched: Honeytoken) -> None:
        hit = HoneytokenHit(
            token_id=matched.id,
            token_uid=matched.token_uid,
            name=matched.name,
            category=matched.category,
            severity=matched.severity,
            masked_preview=matched.masked_preview,
            token_status=matched.status or ("ACTIVE" if matched.is_active else "INACTIVE"),
        )
        if matched.status == "REVOKED":
            revoked_hits[matched.token_uid] = hit
        elif matched.is_active and (matched.status or "ACTIVE") == "ACTIVE":
            active_hits[matched.token_uid] = hit

    raw_matches = set(re.findall(r"[A-Za-z0-9_\-+=/:.@]{6,256}", text))
    sub_matches = set(re.findall(r"[A-Za-z0-9_\-+.]{6,256}", text))
    candidates = set(raw_matches | sub_matches)
    for token in list(candidates):
        trimmed = token.rstrip(".,;:!?)")
        if len(trimmed) >= 6:
            candidates.add(trimmed)
    for token in candidates:
        matched = by_hash.get(hash_honeytoken(token))
        if matched:
            _record(matched)

    multi_counts = [wc for wc in word_counts if wc > 1]
    if multi_counts:
        words = text.split()
        for wc in multi_counts:
            if len(words) >= wc:
                for i in range(len(words) - wc + 1):
                    phrase = " ".join(words[i : i + wc])
                    matched = by_hash.get(hash_honeytoken(phrase))
                    if matched:
                        _record(matched)

    return HoneytokenDetectionResult(
        honeytoken_detected=len(active_hits) > 0,
        hits=list(active_hits.values()),
        revoked_hits=list(revoked_hits.values()),
    )

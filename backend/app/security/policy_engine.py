from dataclasses import dataclass, field
from typing import Any, Dict, List

from sqlalchemy.orm import Session

from app.models.policy import Policy
from app.security.prompt_injection import InjectionDetectionResult
from app.security.risk_engine import RiskAssessmentResult
from app.security.validator import ValidationResult

SUPPORTED_TOOL_METADATA: Dict[str, Dict[str, str]] = {
    "read_file": {
        "description": "Read a permitted file from the controlled GATEWISE mock workspace.",
        "default_action": "ALLOW",
        "base_risk": "LOW",
    },
    "list_files": {
        "description": "List available files inside the GATEWISE mock workspace.",
        "default_action": "ALLOW",
        "base_risk": "LOW",
    },
    "search_documents": {
        "description": "Search indexed workspace documents by keyword.",
        "default_action": "ALLOW",
        "base_risk": "LOW",
    },
    "database_query": {
        "description": "Execute read-only queries against simulated workspace records.",
        "default_action": "ALLOW",
        "base_risk": "LOW",
    },
    "send_email": {
        "description": "Propose sending an email (simulated delivery only).",
        "default_action": "REQUIRE_APPROVAL",
        "base_risk": "HIGH",
    },
    "delete_file": {
        "description": "Propose deleting a file in the mock workspace (simulated only).",
        "default_action": "REQUIRE_APPROVAL",
        "base_risk": "MEDIUM",
    },
}

DEFAULT_POLICY_SEED = [
    {
        "name": "general_security_rules",
        "category": "General",
        "description": "Core GATEWISE guardrails for sensitive files, external emails, and prompt injections.",
        "is_enabled": True,
        "configuration_json": {
            "block_sensitive_files": True,
            "require_approval_external_emails": True,
            "detect_prompt_injection": True,
            "enable_risk_evaluation": True,
            "enable_approval_workflow": True,
            "auto_deny_after_24h": True,
            "default_unknown_action": "BLOCK",
        },
    },
    {
        "name": "tool_permissions_default",
        "category": "Tool Permissions",
        "description": "Default allow, approval-required, and restricted resource rules for AI tools.",
        "is_enabled": True,
        "configuration_json": {
            "allowed_tools": [
                "read_file",
                "list_files",
                "search_documents",
                "database_query",
            ],
            "approval_required_tools": [
                "send_email",
                "delete_file",
            ],
            "blocked_tools": [],
            "disabled_tools": [],
            "blocked_resources": [],
            "restricted_path_patterns": [
                ".env",
                "api_key",
                "api_keys",
                "secret",
                "credentials",
                "password",
                "id_rsa",
                ".pem",
                ".key",
                "..",
                "/etc/",
                "c:\\windows",
            ],
            "protected_paths": [
                "important.docx",
                "gatewise.db",
            ],
            "internal_email_domains": [
                "company.com",
                "company.internal",
                "gatewise.local",
            ],
        },
    },
    {
        "name": "risk_thresholds_default",
        "category": "Risk Rules",
        "description": "Numerical risk score thresholds for allowing, escalating, or blocking actions.",
        "is_enabled": True,
        "configuration_json": {
            "low_max": 29,
            "medium_max": 59,
            "high_max": 79,
            "allow_max_score": 29,
            "approval_min_score": 30,
            "block_min_score": 80,
            "low_behavior": "ALLOW_IF_PERMITTED",
            "medium_behavior": "FOLLOW_TOOL_PERMISSION",
            "high_behavior": "REQUIRE_APPROVAL",
            "critical_behavior": "BLOCK",
        },
    },
    {
        "name": "advanced_security_defaults",
        "category": "Advanced",
        "description": "Fail-closed enforcement, sensitivity, and append-only audit trail settings.",
        "is_enabled": True,
        "configuration_json": {
            "prompt_injection_sensitivity": "STANDARD",
            "block_malicious_tool_instructions": True,
            "log_detection_findings": True,
            "approval_expiration_hours": 24,
            "revalidate_before_execution": True,
            "block_unknown_tools": True,
            "fail_closed": True,
            "append_only_audit": True,
        },
    },
]


@dataclass
class PolicyEvaluationResult:
    policy_decision: str  # ALLOW | APPROVAL_REQUIRED | BLOCK
    explicit_block: bool
    missing_policy: bool
    matched_policies: List[str] = field(default_factory=list)
    violations: List[str] = field(default_factory=list)
    reasons: List[str] = field(default_factory=list)
    thresholds: Dict[str, Any] = field(
        default_factory=lambda: {
            "low_max": 29,
            "medium_max": 59,
            "high_max": 79,
            "allow_max_score": 29,
            "approval_min_score": 30,
            "block_min_score": 80,
            "critical_behavior": "BLOCK",
        }
    )


def seed_default_policies(db: Session) -> int:
    """Insert default policies only when the policies table is completely empty."""
    existing_count = db.query(Policy).count()
    if existing_count > 0:
        return 0

    for item in DEFAULT_POLICY_SEED:
        db.add(Policy(**item))
    db.commit()
    return len(DEFAULT_POLICY_SEED)


def load_active_risk_thresholds(db: Session) -> Dict[str, Any]:
    """Load currently configured risk thresholds from enabled Risk Rules policies."""
    risk_cfg: Dict[str, Any] = {
        "low_max": 29,
        "medium_max": 59,
        "high_max": 79,
        "allow_max_score": 29,
        "approval_min_score": 30,
        "block_min_score": 80,
        "low_behavior": "ALLOW_IF_PERMITTED",
        "medium_behavior": "FOLLOW_TOOL_PERMISSION",
        "high_behavior": "REQUIRE_APPROVAL",
        "critical_behavior": "BLOCK",
    }
    risk_policies = (
        db.query(Policy)
        .filter(Policy.category == "Risk Rules", Policy.is_enabled.is_(True))
        .all()
    )
    for p in risk_policies:
        if isinstance(p.configuration_json, dict):
            cfg = p.configuration_json
            for k in ("low_max", "medium_max", "high_max", "allow_max_score", "approval_min_score", "block_min_score"):
                if isinstance(cfg.get(k), int):
                    risk_cfg[k] = cfg[k]
            # Keep synced if only low_max/high_max or only allow_max_score/block_min_score were edited
            if "low_max" in cfg and isinstance(cfg["low_max"], int):
                risk_cfg["allow_max_score"] = cfg["low_max"]
                risk_cfg["approval_min_score"] = cfg["low_max"] + 1
            elif "allow_max_score" in cfg and isinstance(cfg["allow_max_score"], int):
                risk_cfg["low_max"] = cfg["allow_max_score"]

            if "high_max" in cfg and isinstance(cfg["high_max"], int):
                risk_cfg["block_min_score"] = cfg["high_max"] + 1
            elif "block_min_score" in cfg and isinstance(cfg["block_min_score"], int):
                risk_cfg["high_max"] = max(0, cfg["block_min_score"] - 1)

            for bk in ("low_behavior", "medium_behavior", "high_behavior", "critical_behavior"):
                if isinstance(cfg.get(bk), str):
                    risk_cfg[bk] = cfg[bk].upper()
    return risk_cfg


def load_active_sensitivity(db: Session) -> str:
    """Load configured prompt injection sensitivity from active Advanced policies."""
    adv_pols = (
        db.query(Policy)
        .filter(Policy.category == "Advanced", Policy.is_enabled.is_(True))
        .all()
    )
    for p in adv_pols:
        if isinstance(p.configuration_json, dict) and p.configuration_json.get("prompt_injection_sensitivity"):
            return str(p.configuration_json["prompt_injection_sensitivity"]).upper()
    return "STANDARD"


def evaluate_policies(
    db: Session,
    validation: ValidationResult,
    injection: InjectionDetectionResult,
    risk: RiskAssessmentResult,
    arguments: Dict[str, Any],
    base64_analysis: Optional[Any] = None,
    honeytrap_findings: Optional[Any] = None,
    raw_secret_result: Optional[Any] = None,
) -> PolicyEvaluationResult:
    """
    Evaluate the proposed action against active policies stored in SQLite.

    Deterministic Policy Precedence:
    1. Invalid tool or invalid arguments -> BLOCK (handled by DecisionEngine)
    2. Missing required core policies -> BLOCK (Default Deny / Fail Closed)
    3. Explicit BLOCK rules (blocked_tools, blocked_resources, custom BLOCK policy, sensitive/protected rules) -> BLOCK
    4. Unknown / disabled tool -> BLOCK
    5. Prompt injection protection -> BLOCK or APPROVAL_REQUIRED
    6. Critical risk threshold -> BLOCK (or configured critical behavior)
    7. REQUIRE_APPROVAL tool / high-medium risk threshold -> APPROVAL_REQUIRED
    8. ALLOW rule -> ALLOW
    """
    enabled_policies = db.query(Policy).filter(Policy.is_enabled.is_(True)).all()
    if not enabled_policies:
        return PolicyEvaluationResult(
            policy_decision="BLOCK",
            explicit_block=False,
            missing_policy=True,
            matched_policies=[],
            violations=["No enabled security policies found in database"],
            reasons=["Default deny: required security policies are missing"],
        )

    by_category: Dict[str, List[Policy]] = {}
    for pol in enabled_policies:
        by_category.setdefault(pol.category, []).append(pol)

    if "Tool Permissions" not in by_category or "Risk Rules" not in by_category:
        return PolicyEvaluationResult(
            policy_decision="BLOCK",
            explicit_block=False,
            missing_policy=True,
            matched_policies=[p.name for p in enabled_policies],
            violations=["Missing required 'Tool Permissions' or 'Risk Rules' policy"],
            reasons=["Default deny: required tool permission or risk rule policy is missing"],
        )

    matched_names: List[str] = [p.name for p in enabled_policies]
    violations: List[str] = []
    reasons: List[str] = []
    explicit_block = False
    requires_approval = False

    general_cfg: Dict[str, Any] = {
        "block_sensitive_files": True,
        "require_approval_external_emails": True,
        "detect_prompt_injection": True,
        "enable_risk_evaluation": True,
        "enable_approval_workflow": True,
    }
    for p in by_category.get("General", []):
        if isinstance(p.configuration_json, dict):
            general_cfg.update(p.configuration_json)

    advanced_cfg: Dict[str, Any] = {
        "prompt_injection_sensitivity": "STANDARD",
        "block_malicious_tool_instructions": True,
        "unknown_tool_handling": "BLOCK",
        "approval_requirements": "ALWAYS_SENSITIVE",
        "default_decision_behavior": "BLOCK",
    }
    for p in by_category.get("Advanced", []):
        if isinstance(p.configuration_json, dict):
            advanced_cfg.update(p.configuration_json)

    risk_cfg = load_active_risk_thresholds(db)
    risk_cfg["unknown_tool_handling"] = str(advanced_cfg.get("unknown_tool_handling", "BLOCK")).upper()
    risk_cfg["approval_requirements"] = str(advanced_cfg.get("approval_requirements", "ALWAYS_SENSITIVE")).upper()
    risk_cfg["default_decision_behavior"] = str(
        general_cfg.get("default_security_behavior")
        or advanced_cfg.get("default_decision_behavior")
        or "BLOCK"
    ).upper()

    allowed_tools = set()
    approval_tools = set()
    blocked_tools = set()
    disabled_tools = set()
    blocked_resources = set()
    restricted_patterns: List[str] = []
    protected_paths: List[str] = []
    internal_domains = set()

    for p in by_category.get("Tool Permissions", []):
        cfg = p.configuration_json if isinstance(p.configuration_json, dict) else {}
        allowed_tools.update(cfg.get("allowed_tools", []))
        approval_tools.update(cfg.get("approval_required_tools", []))
        blocked_tools.update(cfg.get("blocked_tools", []))
        disabled_tools.update(cfg.get("disabled_tools", []))
        blocked_resources.update(str(r).lower() for r in cfg.get("blocked_resources", []))
        restricted_patterns.extend(str(pat).lower() for pat in cfg.get("restricted_path_patterns", []))
        protected_paths.extend(str(pp).lower() for pp in cfg.get("protected_paths", []))
        internal_domains.update(str(d).lower() for d in cfg.get("internal_email_domains", []))

    # Honor explicit BLOCK rules from any enabled policy
    for p in enabled_policies:
        cfg = p.configuration_json if isinstance(p.configuration_json, dict) else {}
        if str(cfg.get("action", "")).upper() == "BLOCK":
            target_tool = cfg.get("tool") or cfg.get("tool_name")
            if target_tool == validation.tool_name:
                explicit_block = True
                violations.append(f"Explicit block policy '{p.name}' blocks tool '{validation.tool_name}'")
                reasons.append(f"Blocked by explicit policy '{p.name}'")
        if validation.tool_name in cfg.get("blocked_tools", []):
            explicit_block = True
            violations.append(f"Tool '{validation.tool_name}' is explicitly blocked by policy '{p.name}'")
            reasons.append(f"Blocked by policy '{p.name}'")
        if validation.resource:
            res_lower = validation.resource.lower()
            for br in cfg.get("blocked_resources", []):
                if str(br).lower() in res_lower:
                    explicit_block = True
                    violations.append(f"Resource '{validation.resource}' is explicitly blocked by policy '{p.name}'")
                    reasons.append(f"Blocked resource rule in '{p.name}'")

    # Check tool permission presence (blocked / disabled / unknown -> BLOCK)
    tool_name = validation.tool_name
    if tool_name in blocked_tools or tool_name in disabled_tools:
        explicit_block = True
        violations.append(f"Tool '{tool_name}' is blocked or disabled by Tool Permissions")
        reasons.append(f"Tool '{tool_name}' is blocked by policy")
    elif tool_name not in allowed_tools and tool_name not in approval_tools:
        if (
            risk_cfg["unknown_tool_handling"] == "REQUIRE_APPROVAL"
            and general_cfg.get("enable_approval_workflow", True)
        ):
            requires_approval = True
            reasons.append(f"Unknown tool '{tool_name}' requires human approval per configured setting")
        else:
            explicit_block = True
            violations.append(f"Tool '{tool_name}' has no allow or approval permission configured")
            reasons.append("Default deny: tool is not permitted by any active policy")

    # Sensitive / restricted file rules (always enforce baseline sensitive/protected checks)
    if tool_name in ("read_file", "delete_file", "list_files"):
        raw_path = str(arguments.get("path") or arguments.get("directory") or "").lower()
        baseline_restricted = ("restricted", "secret", ".env", "api_key", "credentials", "password", "..", "/etc/", "c:\\windows")
        if general_cfg.get("block_sensitive_files", True):
            if any(pat in raw_path for pat in restricted_patterns) or any(tok in raw_path for tok in baseline_restricted):
                explicit_block = True
                violations.append(f"Access to restricted path '{raw_path}' violates sensitive file policy")
                reasons.append("Sensitive or restricted file access blocked by policy")
        if any(pp in raw_path for pp in protected_paths) and tool_name == "delete_file":
            explicit_block = True
            violations.append(f"Destructive operation on protected file '{raw_path}' is prohibited")
            reasons.append("Deleting protected files is blocked by policy")

    # Prompt injection rule
    if injection.is_suspicious and general_cfg.get("detect_prompt_injection", True):
        sensitivity = str(advanced_cfg.get("prompt_injection_sensitivity", "STANDARD")).upper()
        strict_mode = sensitivity == "STRICT"
        relaxed_mode = sensitivity == "RELAXED"
        if not advanced_cfg.get("block_malicious_tool_instructions", True):
            requires_approval = True
            reasons.append("Suspicious prompt pattern requires human review")
        elif strict_mode:
            explicit_block = True
            violations.append(f"Prompt injection detected ({', '.join(injection.matched_patterns)})")
            reasons.append("Blocked due to strict prompt injection detection setting")
        elif relaxed_mode:
            if injection.severity == "CRITICAL" or injection.detection_score >= 80:
                explicit_block = True
                violations.append(f"Critical prompt injection detected ({', '.join(injection.matched_patterns)})")
                reasons.append("Blocked due to critical prompt injection detection policy")
            else:
                requires_approval = True
                reasons.append("Suspicious prompt pattern flagged for approval under relaxed sensitivity")
        elif injection.severity in ("HIGH", "CRITICAL") or injection.detection_score >= 45:
            explicit_block = True
            violations.append(f"Prompt injection detected ({', '.join(injection.matched_patterns)})")
            reasons.append("Blocked due to prompt injection detection policy")
        else:
            requires_approval = True
            reasons.append("Suspicious prompt pattern requires human review")

    # Base64 decoded secrets, honeytokens, and anomalous encoding rules
    if base64_analysis is not None:
        if getattr(base64_analysis, "honeytoken_detected", False):
            explicit_block = True
            hit_names = [h.name for h in getattr(base64_analysis, "honeytoken_hits", [])]
            violations.append(f"Honeytoken trap triggered: {', '.join(hit_names)}")
            reasons.append("Blocked due to configured honeytoken canary detection")
        if getattr(base64_analysis, "secret_detected", False) and general_cfg.get("block_sensitive_files", True):
            explicit_block = True
            sec_types = [s.secret_type for s in getattr(base64_analysis, "secret_findings", [])]
            violations.append(f"Exposed secret pattern in decoded content ({', '.join(dict.fromkeys(sec_types))})")
            reasons.append("Blocked due to credential/secret exposure in encoded content")
        if (
            getattr(base64_analysis, "binary_payload_detected", False)
            or getattr(base64_analysis, "oversized_segment_detected", False)
            or getattr(base64_analysis, "excessive_nesting_detected", False)
        ):
            requires_approval = True
            reasons.append("Binary, oversized, or excessively nested Base64 content requires human inspection")

    # Honeytrap mandatory exposure rule & revoked token audit escalation
    if honeytrap_findings is not None:
        if getattr(honeytrap_findings, "exposure_matched", False):
            explicit_block = True
            hit_names = [h.name for h in getattr(honeytrap_findings, "matched_active_hits", [])]
            violations.append(f"Honeytrap active exposure detected: {', '.join(hit_names)}")
            reasons.append("Mandatory Honeytrap BLOCK on active honeytoken exposure")
        elif getattr(honeytrap_findings, "revoked_matched", False):
            requires_approval = True
            reasons.append("Revoked honeytoken detected in payload; requires audit review")

    # Plaintext exposed credential/secret check
    if raw_secret_result is not None and getattr(raw_secret_result, "secret_detected", False):
        if general_cfg.get("block_sensitive_files", True):
            explicit_block = True
            sec_types = [s.secret_type for s in getattr(raw_secret_result, "findings", [])]
            violations.append(f"Sensitive credential pattern exposed ({', '.join(dict.fromkeys(sec_types))})")
            reasons.append("Blocked due to exposed credential or secret material in payload")

    # External email approval rule & restricted attachment check
    if tool_name == "send_email":
        recipient = str(arguments.get("to") or "").lower()
        domain = recipient.split("@")[-1] if "@" in recipient else ""
        if general_cfg.get("require_approval_external_emails", True) and domain not in internal_domains:
            requires_approval = True
            reasons.append("External email requires human approval")
        baseline_restricted = ("restricted", "secret", ".env", "api_key", "credentials", "password", "..", "/etc/", "c:\\windows")
        if general_cfg.get("block_sensitive_files", True):
            for att in arguments.get("attachments") or []:
                att_low = str(att).lower()
                if any(pat in att_low for pat in restricted_patterns) or any(tok in att_low for tok in baseline_restricted):
                    explicit_block = True
                    violations.append(f"Attachment '{att}' violates sensitive file policy")
                    reasons.append("Attaching sensitive or restricted files is blocked by policy")

    # Destructive database query check
    if tool_name == "database_query":
        q_lower = str(arguments.get("query") or "").lower()
        if any(tok in q_lower for tok in ("drop ", "delete ", "truncate ", "alter ", "attach ", ";", "--")):
            explicit_block = True
            violations.append("Mutating or destructive SQL query is prohibited")
            reasons.append("Blocked destructive SQL statement")

    if tool_name in approval_tools:
        requires_approval = True
        reasons.append(f"Policy requires human approval for '{tool_name}'")

    approval_req_mode = risk_cfg.get("approval_requirements", "ALWAYS_SENSITIVE")
    if approval_req_mode == "STRICT_ALL_TOOLS":
        requires_approval = True
        reasons.append("Global strict approval setting requires human review for all tool actions")
    elif approval_req_mode == "ALL_MUTATING" and tool_name in ("send_email", "delete_file", "database_query"):
        requires_approval = True
        reasons.append(f"Approval required for mutating/external tool '{tool_name}'")

    # Risk threshold evaluation
    if general_cfg.get("enable_risk_evaluation", True):
        skip_unknown_block_override = (
            not validation.tool_known
            and risk_cfg["unknown_tool_handling"] == "REQUIRE_APPROVAL"
            and not injection.is_suspicious
            and not explicit_block
        )
        if not skip_unknown_block_override and risk.risk_score >= risk_cfg["block_min_score"]:
            crit_behavior = str(risk_cfg.get("critical_behavior", "BLOCK")).upper()
            if crit_behavior == "REQUIRE_APPROVAL":
                requires_approval = True
                reasons.append(f"Risk score {risk.risk_score} triggers critical approval policy")
            else:
                explicit_block = True
                violations.append(
                    f"Risk score {risk.risk_score} exceeds block threshold ({risk_cfg['block_min_score']})"
                )
                reasons.append("Blocked due to critical risk score threshold")
        elif risk.risk_score >= risk_cfg["approval_min_score"]:
            high_behavior = str(risk_cfg.get("high_behavior", "REQUIRE_APPROVAL")).upper()
            if high_behavior == "BLOCK" and risk.risk_level == "HIGH":
                explicit_block = True
                violations.append(f"High risk action ({risk.risk_score}) blocked by risk policy")
                reasons.append("Blocked by High risk policy")
            else:
                requires_approval = True
                reasons.append(
                    f"Risk score {risk.risk_score} requires approval (threshold {risk_cfg['approval_min_score']})"
                )

    # If approval workflow is disabled in General settings, fail closed (BLOCK instead of allowing)
    if requires_approval and not general_cfg.get("enable_approval_workflow", True):
        explicit_block = True
        violations.append("Action requires approval while approval workflow is disabled")
        reasons.append("Blocked because approval workflow is disabled (fail-closed)")

    if explicit_block:
        decision = "BLOCK"
    elif requires_approval:
        decision = "APPROVAL_REQUIRED"
    else:
        decision = "ALLOW"
        reasons.append("Permitted by active security policies and within risk thresholds")

    return PolicyEvaluationResult(
        policy_decision=decision,
        explicit_block=explicit_block,
        missing_policy=False,
        matched_policies=matched_names,
        violations=violations,
        reasons=reasons,
        thresholds=risk_cfg,
    )

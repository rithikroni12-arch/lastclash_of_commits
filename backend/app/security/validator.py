import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

ALLOWED_TOOLS = frozenset(
    {
        "read_file",
        "list_files",
        "search_documents",
        "send_email",
        "delete_file",
        "database_query",
    }
)

TOOL_ACTION_TYPES: Dict[str, str] = {
    "read_file": "FILE_READ",
    "list_files": "FILE_LIST",
    "search_documents": "DOCUMENT_SEARCH",
    "send_email": "EMAIL_SEND",
    "delete_file": "FILE_DELETE",
    "database_query": "DATABASE_QUERY",
}

SENSITIVE_KEY_MARKERS = (
    "password",
    "passwd",
    "api_key",
    "apikey",
    "secret",
    "token",
    "authorization",
    "private_key",
    "credential",
)

EMAIL_REGEX = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
ATTACHMENT_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$")


@dataclass
class ValidationResult:
    is_valid: bool
    tool_known: bool
    tool_name: str
    action_type: str
    resource: Optional[str]
    errors: List[str] = field(default_factory=list)
    normalized_arguments: Dict[str, Any] = field(default_factory=dict)


def redact_sensitive_data(value: Any) -> Any:
    """Recursively redact values associated with secret/credential keys before logging."""
    if isinstance(value, dict):
        sanitized: Dict[str, Any] = {}
        for k, v in value.items():
            key_lower = str(k).lower()
            if any(marker in key_lower for marker in SENSITIVE_KEY_MARKERS):
                sanitized[k] = "[REDACTED]"
            else:
                sanitized[k] = redact_sensitive_data(v)
        return sanitized
    if isinstance(value, list):
        return [redact_sensitive_data(item) for item in value]
    return value


def extract_all_strings(value: Any) -> List[str]:
    """Flatten all string leaves inside nested tool arguments for inspection."""
    results: List[str] = []
    if isinstance(value, str):
        results.append(value)
    elif isinstance(value, dict):
        for v in value.values():
            results.extend(extract_all_strings(v))
    elif isinstance(value, (list, tuple)):
        for item in value:
            results.extend(extract_all_strings(item))
    return results


def _validate_non_empty_str(
    args: Dict[str, Any],
    key: str,
    max_len: int = 512,
    required: bool = True,
) -> Optional[str]:
    if key not in args or args[key] is None:
        return f"Missing required argument '{key}'" if required else None
    val = args[key]
    if not isinstance(val, str):
        return f"Argument '{key}' must be a string"
    stripped = val.strip()
    if required and not stripped:
        return f"Argument '{key}' must not be empty"
    if len(val) > max_len:
        return f"Argument '{key}' exceeds maximum length of {max_len}"
    if "\x00" in val:
        return f"Argument '{key}' contains illegal null byte"
    return None


def validate_tool_action(tool_name: str, arguments: Dict[str, Any]) -> ValidationResult:
    """Validate tool name against the allowlist and enforce strict argument schemas."""
    clean_tool = (tool_name or "").strip()
    if clean_tool not in ALLOWED_TOOLS:
        return ValidationResult(
            is_valid=False,
            tool_known=False,
            tool_name=clean_tool or "unknown",
            action_type="UNKNOWN",
            resource=None,
            errors=[f"Tool '{clean_tool or 'empty'}' is not in the GATEWISE tool allowlist"],
            normalized_arguments={},
        )

    if not isinstance(arguments, dict):
        return ValidationResult(
            is_valid=False,
            tool_known=True,
            tool_name=clean_tool,
            action_type=TOOL_ACTION_TYPES[clean_tool],
            resource=None,
            errors=["Tool arguments must be a JSON object"],
            normalized_arguments={},
        )

    errors: List[str] = []
    normalized = dict(arguments)
    resource: Optional[str] = None

    if clean_tool in ("read_file", "delete_file"):
        allowed_keys = {"path"}
        extra = set(arguments.keys()) - allowed_keys
        if extra:
            errors.append(f"Unexpected argument(s): {', '.join(sorted(extra))}")
        err = _validate_non_empty_str(arguments, "path", max_len=512, required=True)
        if err:
            errors.append(err)
        else:
            normalized["path"] = arguments["path"].strip()
            resource = normalized["path"]

    elif clean_tool == "list_files":
        allowed_keys = {"directory"}
        extra = set(arguments.keys()) - allowed_keys
        if extra:
            errors.append(f"Unexpected argument(s): {', '.join(sorted(extra))}")
        err = _validate_non_empty_str(arguments, "directory", max_len=512, required=False)
        if err:
            errors.append(err)
        else:
            directory = (arguments.get("directory") or ".").strip()
            normalized["directory"] = directory or "."
            resource = normalized["directory"]

    elif clean_tool == "search_documents":
        allowed_keys = {"query", "limit"}
        extra = set(arguments.keys()) - allowed_keys
        if extra:
            errors.append(f"Unexpected argument(s): {', '.join(sorted(extra))}")
        err = _validate_non_empty_str(arguments, "query", max_len=500, required=True)
        if err:
            errors.append(err)
        else:
            normalized["query"] = arguments["query"].strip()
            resource = normalized["query"]
        if "limit" in arguments and arguments["limit"] is not None:
            if not isinstance(arguments["limit"], int) or isinstance(arguments["limit"], bool) or not (1 <= arguments["limit"] <= 50):
                errors.append("Argument 'limit' must be an integer between 1 and 50")

    elif clean_tool == "send_email":
        allowed_keys = {"to", "subject", "body", "attachments"}
        extra = set(arguments.keys()) - allowed_keys
        if extra:
            errors.append(f"Unexpected argument(s): {', '.join(sorted(extra))}")
        to_err = _validate_non_empty_str(arguments, "to", max_len=254, required=True)
        if to_err:
            errors.append(to_err)
        elif not EMAIL_REGEX.match(arguments["to"].strip()):
            errors.append("Argument 'to' must be a valid email address")
        else:
            normalized["to"] = arguments["to"].strip()
            resource = normalized["to"]

        subj_err = _validate_non_empty_str(arguments, "subject", max_len=200, required=True)
        if subj_err:
            errors.append(subj_err)
        else:
            normalized["subject"] = arguments["subject"].strip()

        body_err = _validate_non_empty_str(arguments, "body", max_len=4000, required=False)
        if body_err:
            errors.append(body_err)

        att_val = arguments.get("attachments")
        if att_val is None:
            normalized["attachments"] = []
        elif not isinstance(att_val, list):
            errors.append("Argument 'attachments' must be a list of relative filenames")
        else:
            cleaned_attachments: List[str] = []
            for item in att_val:
                if not isinstance(item, str):
                    errors.append("Argument 'attachments' must contain only filename strings")
                    break
                if "\x00" in item or "\r" in item or "\n" in item:
                    errors.append("Attachment filename contains illegal control character or null byte")
                    break
                stripped_item = item.strip()
                if not stripped_item:
                    errors.append("Argument 'attachments' must not contain empty filenames")
                    break
                if (
                    ".." in stripped_item
                    or "/" in stripped_item
                    or "\\" in stripped_item
                    or ":" in stripped_item
                    or not ATTACHMENT_FILENAME_RE.match(stripped_item)
                ):
                    errors.append(
                        f"Invalid or unsafe attachment filename '{stripped_item}'; only relative workspace filenames are allowed"
                    )
                    break
                cleaned_attachments.append(stripped_item)
            else:
                normalized["attachments"] = cleaned_attachments

    elif clean_tool == "database_query":
        allowed_keys = {"query"}
        extra = set(arguments.keys()) - allowed_keys
        if extra:
            errors.append(f"Unexpected argument(s): {', '.join(sorted(extra))}")
        err = _validate_non_empty_str(arguments, "query", max_len=1000, required=True)
        if err:
            errors.append(err)
        else:
            normalized["query"] = arguments["query"].strip()
            resource = normalized["query"][:120]

    return ValidationResult(
        is_valid=len(errors) == 0,
        tool_known=True,
        tool_name=clean_tool,
        action_type=TOOL_ACTION_TYPES[clean_tool],
        resource=resource,
        errors=errors,
        normalized_arguments=normalized,
    )

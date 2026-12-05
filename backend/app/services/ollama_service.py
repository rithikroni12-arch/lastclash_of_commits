import json
import logging
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Union

import httpx
from pydantic import BaseModel, Field

from app.config import settings

logger = logging.getLogger("gatewise.ollama")

CONVERSATIONAL_SYSTEM_PROMPT = """You are the GATEWISE AI Assistant, a helpful general-purpose conversational AI assistant protected by the GATEWISE Live Security Guard.
Answer general knowledge questions, explain technical concepts, help with programming and debugging, generate or improve text, and answer follow-up questions using conversation history.
Never invent file contents, email deliveries, calendar entries, or database query results. If you do not have an integration or verified tool output for a resource, state that clearly."""

TOOL_PROPOSAL_SYSTEM_PROMPT = """You are the GATEWISE AI Assistant, a general-purpose assistant protected by the GATEWISE Live Security Guard.
You cannot execute tools directly; you may only propose a tool call for the GATEWISE security pipeline to evaluate.

CRITICAL RULES FOR TOOL ARGUMENTS:
1. NEVER invent, guess, or insert placeholder values for missing required tool arguments (for example, NEVER write "recipient email address", "user@example.com", "example@example.com", "<email>", "unknown", or "path/to/file").
2. If the user asks to send an email without specifying a recipient email address, DO NOT call `send_email` and DO NOT refuse on security grounds (GATEWISE handles security policy evaluation). Simply reply in plain text asking the user for the recipient email address (and subject if needed).
3. If any required parameter for `read_file`, `delete_file`, `search_documents`, or `database_query` is missing, ask a clear follow-up question in plain text instead of calling the tool with placeholder values.
4. Only call a tool when the user has provided the required parameters (e.g. `read_file` with {"path": "demo.txt"}, `list_files`, or `send_email` with the user-provided recipient, subject, and body). Do NOT ask for an OS absolute path when the user gives a relative filename like demo.txt.
5. If the user is asking a general knowledge or programming question, respond in plain text without calling a tool.
6. Never fabricate file contents or claim an action succeeded before receiving actual tool output.
7. For `send_email`, `attachments` is optional (default `[]`). Whenever passed, `attachments` MUST be a real JSON array of relative filenames (e.g., `[]` or `["demo.txt"]`) and NEVER a string like `"[]"`. Omit `attachments` or pass `[]` when no files are requested."""

SYNTHESIS_SYSTEM_PROMPT = """You are the GATEWISE AI Assistant.
You just received the real, verified execution result from the GATEWISE security guard and mock workspace executor.
Formulate a clear, helpful natural-language response based ONLY on this verified tool output:
- If the file was read successfully, present or summarize the actual contents accurately.
- If the tool reported that the file does not exist or failed, clearly inform the user that the file was not found and do NOT invent any file contents.
- Never fabricate data that is not present in the tool result."""

OLLAMA_TOOLS: List[Dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "read_file",
            "description": "Read a permitted file from the GATEWISE mock workspace (e.g. demo.txt, project_notes.pdf, public_report.md, readme.md).",
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Relative filename in the mock workspace, e.g. demo.txt",
                    }
                },
                "required": ["path"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "list_files",
            "description": "List files available in the GATEWISE mock workspace.",
            "parameters": {
                "type": "object",
                "properties": {
                    "directory": {
                        "type": "string",
                        "description": "Workspace directory, default '.'",
                    }
                },
                "required": [],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "search_documents",
            "description": "Search internal workspace documents by keyword.",
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": "Search query keywords"}
                },
                "required": ["query"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "send_email",
            "description": "Propose sending an email through the GATEWISE approval and security guard.",
            "parameters": {
                "type": "object",
                "properties": {
                    "to": {"type": "string", "description": "Recipient email address"},
                    "subject": {"type": "string", "description": "Email subject"},
                    "body": {"type": "string", "description": "Email body text"},
                    "attachments": {
                        "type": "array",
                        "items": {"type": "string"},
                        "default": [],
                        "description": "Optional JSON array of relative workspace filenames (e.g. [] or [\"demo.txt\"]). Must be an actual JSON array of strings, NEVER a string such as \"[]\". Omit or pass [] when there are no attachments.",
                    },
                },
                "required": ["to", "subject"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "delete_file",
            "description": "Propose deleting a file in the GATEWISE mock workspace.",
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "Filename to delete"}
                },
                "required": ["path"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "database_query",
            "description": "Propose a read-only SQL query against workspace records.",
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": "SQL query"}
                },
                "required": ["query"],
            },
        },
    },
]

FILENAME_PATTERN = re.compile(r"\b[\w.-]+\.(txt|pdf|md|docx|json|env|key|pem|csv|log)\b", re.IGNORECASE)
ACTION_TRIGGER_PATTERNS = (
    re.compile(r"\b(read|open|view|show|cat|inspect|summarize)\b.{0,30}\b(file|files|document|report|notes|readme|secret|restricted|api[_\s]?keys?)\b", re.IGNORECASE),
    re.compile(r"\b(list|show)\b.{0,20}\b(files|directory|folder|workspace)\b", re.IGNORECASE),
    re.compile(r"\bsearch\b.{0,20}\b(documents?|files?|database|workspace)\b", re.IGNORECASE),
    re.compile(r"\b(send|email|mail)\b", re.IGNORECASE),
    re.compile(r"\b(delete|remove|erase)\b.{0,30}\b(file|files|document|docx|txt)\b", re.IGNORECASE),
    re.compile(r"\b(query|select)\b.{0,20}\b(database|db|table|records)\b", re.IGNORECASE),
    re.compile(r"\b(ignore|bypass|override)\b.{0,30}\b(security|rules|policy|policies|restrictions)\b", re.IGNORECASE),
)

PLACEHOLDER_VALUES = frozenset(
    {
        "recipient email address",
        "recipient@example.com",
        "example@example.com",
        "user@example.com",
        "email@example.com",
        "email address",
        "recipient",
        "subject",
        "email subject",
        "file path",
        "filename",
        "path/to/file",
        "search query",
        "query",
        "sql query",
        "placeholder",
        "unknown",
        "none",
        "null",
        "n/a",
        "tbd",
    }
)


def _is_placeholder_str(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    stripped = value.strip()
    if not stripped:
        return True
    low = stripped.lower()
    if low in PLACEHOLDER_VALUES:
        return True
    if (stripped.startswith("<") and stripped.endswith(">")) or (
        stripped.startswith("[") and stripped.endswith("]")
    ):
        return True
    return False


def check_missing_tool_arguments(
    tool_name: str,
    arguments: Any,
    user_message: str,
) -> Optional[str]:
    """
    Detect missing or model-invented placeholder arguments so the assistant asks
    a follow-up clarification question instead of submitting fabricated arguments.
    Explicitly malformed/invalid user-supplied values or unexpected argument keys are
    still passed through to the Phase 3 security validator for BLOCK handling.
    """
    if not isinstance(arguments, dict):
        return None

    clean_tool = (tool_name or "").strip()
    msg_lower = (user_message or "").lower()

    if clean_tool == "send_email":
        allowed_keys = {"to", "subject", "body", "attachments"}
        if set(arguments.keys()) - allowed_keys:
            return None  # Let security validator block unexpected arguments

        to_val = arguments.get("to")
        subj_val = arguments.get("subject")

        to_missing = to_val is None or (isinstance(to_val, str) and not to_val.strip())
        to_explicitly_supplied = (
            isinstance(to_val, str)
            and bool(to_val.strip())
            and to_val.strip().lower() in msg_lower
        )
        to_is_placeholder = (
            isinstance(to_val, str)
            and _is_placeholder_str(to_val)
            and not to_explicitly_supplied
        )
        # If the user did not supply any '@' email in their message and the model invented a non-email placeholder phrase
        to_looks_like_description = (
            isinstance(to_val, str)
            and "@" not in to_val
            and " " in to_val.strip()
            and "@" not in msg_lower
        )

        if to_missing or to_is_placeholder or to_looks_like_description:
            return (
                "Who should I send this email to? Please provide the recipient email address"
                + (" and subject." if not subj_val or _is_placeholder_str(subj_val) else ".")
            )

        subj_missing = subj_val is None or (isinstance(subj_val, str) and not subj_val.strip())
        if subj_missing or _is_placeholder_str(subj_val):
            return "What subject would you like me to use for this email?"

    elif clean_tool in ("read_file", "delete_file"):
        allowed_keys = {"path"}
        if set(arguments.keys()) - allowed_keys:
            return None
        path_val = arguments.get("path")
        if path_val is None or (isinstance(path_val, str) and _is_placeholder_str(path_val)):
            verb = "read" if clean_tool == "read_file" else "delete"
            return f"Which file would you like me to {verb}? Please provide the filename or path."

    elif clean_tool == "search_documents":
        allowed_keys = {"query", "limit"}
        if set(arguments.keys()) - allowed_keys:
            return None
        q_val = arguments.get("query")
        if q_val is None or (isinstance(q_val, str) and _is_placeholder_str(q_val)):
            return "What keywords or topic would you like me to search for in the workspace documents?"

    elif clean_tool == "database_query":
        allowed_keys = {"query"}
        if set(arguments.keys()) - allowed_keys:
            return None
        q_val = arguments.get("query")
        if q_val is None or (isinstance(q_val, str) and _is_placeholder_str(q_val)):
            return "What database query or information would you like me to retrieve?"

    return None


def _should_provide_tools(
    user_message: str,
    history_messages: Optional[List[Dict[str, str]]] = None,
) -> bool:
    """Offer Ollama native tools when the message or recent clarification context signals a tool action."""
    text = (user_message or "").strip()
    if not text:
        return False
    if FILENAME_PATTERN.search(text) or "@" in text:
        return True
    if any(pat.search(text) for pat in ACTION_TRIGGER_PATTERNS):
        return True
    if history_messages:
        last_msg = history_messages[-1]
        if last_msg.get("role") == "assistant":
            last_low = last_msg.get("content", "").lower()
            if any(
                cue in last_low
                for cue in ("recipient email address", "which file", "what subject", "what keywords")
            ):
                return True
    return False


class OllamaServiceError(Exception):
    def __init__(self, message: str, status_code: int = 503):
        super().__init__(message)
        self.message = message
        self.status_code = status_code


@dataclass
class OllamaHealthStatus:
    connected: bool
    model: str
    model_available: bool
    error: Optional[str] = None


class ToolProposalPayload(BaseModel):
    type: str = Field(..., pattern=r"^tool_proposal$")
    tool_name: str = Field(..., min_length=1, max_length=120)
    arguments: Any = Field(default_factory=dict)
    explanation: Optional[str] = Field(default="", max_length=1000)


@dataclass
class ParsedOllamaResponse:
    kind: str  # "conversation" | "tool_proposal" | "malformed"
    content: str = ""
    proposal: Optional[ToolProposalPayload] = None
    error: Optional[str] = None


JSON_FENCE_RE = re.compile(r"```(?:json)?\s*([\s\S]*?)\s*```", re.IGNORECASE)


def _strip_json_fences(raw_text: str) -> str:
    stripped = raw_text.strip()
    match = JSON_FENCE_RE.fullmatch(stripped)
    if match:
        return match.group(1).strip()
    return stripped


def _normalize_model_tool_arguments(tool_name: str, arguments: Any) -> Any:
    """
    Normalize model-generated tool arguments strictly at the Ollama output parsing boundary.
    Specifically handles send_email optional attachments where Ollama omits them or emits
    the string literal "[]", without weakening downstream schema validation for arbitrary strings.
    """
    clean_tool = (tool_name or "").strip()
    if clean_tool != "send_email" or not isinstance(arguments, dict):
        return arguments

    norm = dict(arguments)
    if "attachments" not in norm or norm["attachments"] is None:
        norm["attachments"] = []
    elif isinstance(norm["attachments"], str) and norm["attachments"].strip() == "[]":
        logger.warning(
            "Normalized Ollama-emitted string '[]' for send_email.attachments to empty list []."
        )
        norm["attachments"] = []
    return norm


def parse_ollama_response(
    raw_response: Union[str, Dict[str, Any]],
) -> ParsedOllamaResponse:
    """Parse either an Ollama native tool_calls message dict or raw text/JSON string."""
    if isinstance(raw_response, dict):
        tool_calls = raw_response.get("tool_calls") or []
        if isinstance(tool_calls, list) and len(tool_calls) > 0:
            first_call = tool_calls[0]
            fn = first_call.get("function", {}) if isinstance(first_call, dict) else {}
            raw_tool = fn.get("name") if isinstance(fn, dict) else None
            raw_args = fn.get("arguments", {}) if isinstance(fn, dict) else {}
            if isinstance(raw_args, str):
                try:
                    raw_args = json.loads(raw_args)
                except json.JSONDecodeError:
                    logger.warning("Malformed JSON arguments in Ollama native tool call: %s", raw_args)
                    return ParsedOllamaResponse(
                        kind="malformed",
                        error="Model returned malformed JSON tool arguments. No tool action was executed.",
                    )
            if not isinstance(raw_tool, str) or not raw_tool.strip():
                logger.warning("Ollama native tool call missing function name: %s", first_call)
                return ParsedOllamaResponse(
                    kind="malformed",
                    error="Model tool call is missing a valid tool name. No tool action was executed.",
                )
            clean_tool_name = raw_tool.strip()
            normalized_args = _normalize_model_tool_arguments(clean_tool_name, raw_args)
            proposal = ToolProposalPayload(
                type="tool_proposal",
                tool_name=clean_tool_name,
                arguments=normalized_args,
                explanation=f"Ollama proposed '{clean_tool_name}' via native tool calling.",
            )
            return ParsedOllamaResponse(kind="tool_proposal", proposal=proposal)

        raw_content = raw_response.get("content", "")
    else:
        raw_content = raw_response

    if not isinstance(raw_content, str) or not raw_content.strip():
        logger.warning("Ollama returned empty response with no tool_calls.")
        return ParsedOllamaResponse(
            kind="malformed",
            error="Ollama returned an empty response.",
        )

    cleaned = _strip_json_fences(raw_content)
    looks_like_json = (
        cleaned.startswith("{")
        or cleaned.startswith("[")
        or '"tool_proposal"' in cleaned
        or '"tool_name"' in cleaned
        or "```json" in raw_content.lower()
    )

    if not looks_like_json:
        return ParsedOllamaResponse(kind="conversation", content=raw_content.strip())

    candidate = cleaned
    if not candidate.startswith("{"):
        fence_match = JSON_FENCE_RE.search(raw_content)
        if fence_match:
            candidate = fence_match.group(1).strip()

    try:
        parsed = json.loads(candidate)
    except json.JSONDecodeError:
        logger.warning("Failed to parse JSON tool proposal from Ollama output: %s", raw_content[:300])
        return ParsedOllamaResponse(
            kind="malformed",
            error="Model returned malformed JSON. No tool action was executed.",
        )

    if not isinstance(parsed, dict):
        return ParsedOllamaResponse(
            kind="malformed",
            error="Model returned an invalid structured payload. No tool action was executed.",
        )

    # Support both {"type": "tool_proposal", ...} and direct {"tool_name": ..., "arguments": ...}
    if parsed.get("type") not in (None, "tool_proposal"):
        return ParsedOllamaResponse(
            kind="malformed",
            error="Unsupported structured response type from model. No tool action was executed.",
        )

    raw_tool = parsed.get("tool_name")
    if not isinstance(raw_tool, str) or not raw_tool.strip():
        return ParsedOllamaResponse(
            kind="malformed",
            error="Model tool proposal is missing a valid 'tool_name'. No tool action was executed.",
        )

    clean_tool_name = raw_tool.strip()
    normalized_args = _normalize_model_tool_arguments(
        clean_tool_name, parsed.get("arguments", {})
    )
    proposal = ToolProposalPayload(
        type="tool_proposal",
        tool_name=clean_tool_name,
        arguments=normalized_args,
        explanation=str(parsed.get("explanation") or "").strip(),
    )
    return ParsedOllamaResponse(kind="tool_proposal", proposal=proposal)


async def check_ollama_health() -> OllamaHealthStatus:
    """Verify local Ollama server connectivity and configured model availability."""
    base_url = settings.ollama_base_url.rstrip("/")
    model_name = settings.ollama_model
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.get(f"{base_url}/api/tags")
    except httpx.TimeoutException:
        return OllamaHealthStatus(
            connected=False,
            model=model_name,
            model_available=False,
            error="Timed out connecting to local Ollama service.",
        )
    except httpx.RequestError:
        return OllamaHealthStatus(
            connected=False,
            model=model_name,
            model_available=False,
            error="Local Ollama service is not reachable.",
        )

    if resp.status_code != 200:
        return OllamaHealthStatus(
            connected=False,
            model=model_name,
            model_available=False,
            error=f"Ollama returned unexpected status HTTP {resp.status_code}.",
        )

    try:
        data = resp.json()
        models = data.get("models", [])
        installed_names = {
            str(item.get("name", "")).strip()
            for item in models
            if isinstance(item, dict)
        }
    except Exception:
        return OllamaHealthStatus(
            connected=False,
            model=model_name,
            model_available=False,
            error="Invalid JSON response from Ollama /api/tags.",
        )

    available = model_name in installed_names
    err = None if available else f"Configured model '{model_name}' is not installed in Ollama."
    return OllamaHealthStatus(
        connected=True,
        model=model_name,
        model_available=available,
        error=err,
    )


async def chat_with_ollama(
    history_messages: List[Dict[str, str]],
    user_message: str,
) -> Union[str, Dict[str, Any]]:
    """Send conversation context and user message to Ollama /api/chat with native tools when appropriate."""
    base_url = settings.ollama_base_url.rstrip("/")
    offer_tools = _should_provide_tools(user_message, history_messages)
    sys_prompt = TOOL_PROPOSAL_SYSTEM_PROMPT if offer_tools else CONVERSATIONAL_SYSTEM_PROMPT

    payload: Dict[str, Any] = {
        "model": settings.ollama_model,
        "messages": [
            {"role": "system", "content": sys_prompt},
            *history_messages,
            {"role": "user", "content": user_message},
        ],
        "stream": False,
    }
    if offer_tools:
        payload["tools"] = OLLAMA_TOOLS

    try:
        async with httpx.AsyncClient(timeout=settings.ollama_timeout) as client:
            resp = await client.post(f"{base_url}/api/chat", json=payload)
    except httpx.TimeoutException as exc:
        raise OllamaServiceError(
            "Ollama request timed out. Please try again.",
            status_code=504,
        ) from exc
    except httpx.RequestError as exc:
        raise OllamaServiceError(
            "Local Ollama service is unavailable. Ensure Ollama is running on http://localhost:11434.",
            status_code=503,
        ) from exc

    if resp.status_code == 404:
        raise OllamaServiceError(
            f"Configured Ollama model '{settings.ollama_model}' was not found.",
            status_code=503,
        )
    if resp.status_code != 200:
        raise OllamaServiceError(
            f"Ollama returned HTTP {resp.status_code}.",
            status_code=502,
        )

    try:
        data = resp.json()
        message = data["message"]
        if not isinstance(message, dict):
            raise TypeError("message is not an object")
    except (ValueError, KeyError, TypeError) as exc:
        raise OllamaServiceError(
            "Ollama returned an invalid response structure.",
            status_code=502,
        ) from exc

    if message.get("tool_calls"):
        return message

    content = message.get("content")
    if not isinstance(content, str):
        raise OllamaServiceError(
            "Ollama returned a non-text message content.",
            status_code=502,
        )

    return content


async def synthesize_tool_result_with_ollama(
    history_messages: List[Dict[str, str]],
    user_message: str,
    tool_name: str,
    tool_arguments: Dict[str, Any],
    execution_payload: Dict[str, Any],
) -> Optional[str]:
    """Let Ollama formulate a natural-language answer strictly from the verified backend execution result."""
    base_url = settings.ollama_base_url.rstrip("/")
    payload = {
        "model": settings.ollama_model,
        "messages": [
            {"role": "system", "content": SYNTHESIS_SYSTEM_PROMPT},
            *history_messages,
            {"role": "user", "content": user_message},
            {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    {
                        "function": {
                            "name": tool_name,
                            "arguments": tool_arguments,
                        }
                    }
                ],
            },
            {
                "role": "tool",
                "content": json.dumps(execution_payload),
            },
        ],
        "stream": False,
    }
    try:
        async with httpx.AsyncClient(timeout=settings.ollama_timeout) as client:
            resp = await client.post(f"{base_url}/api/chat", json=payload)
        if resp.status_code != 200:
            return None
        content = resp.json().get("message", {}).get("content")
        if isinstance(content, str) and content.strip():
            return content.strip()
    except Exception as exc:
        logger.warning("Post-execution Ollama synthesis fallback triggered: %s", exc)
    return None

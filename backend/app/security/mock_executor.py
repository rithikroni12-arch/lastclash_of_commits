from dataclasses import dataclass
from typing import Any, Dict, List

from app.security.validator import ALLOWED_TOOLS

MOCK_WORKSPACE_FILES: Dict[str, str] = {
    "demo.txt": "GATEWISE Demo Document: Standard workspace overview and onboarding checklist.",
    "project_notes.pdf": "Project Notes: Phase 3 security architecture review scheduled for Friday.",
    "public_report.md": "# Q4 Public Report\nAll public metrics are within expected ranges.",
    "readme.md": "# GATEWISE Workspace\nUse the AI Assistant safely under live policy guardrails.",
    "canary_config.txt": "# GATEWISE Mock Environment Config\nMOCK_ENV=sandbox\nDECOY_STATUS=controlled_honeytrap_workspace",
    "service_endpoints.json": '{"environment": "mock-sandbox", "internal_gateway": "http://localhost:8000/api", "note": "Simulated resource only"}',
}

MOCK_DOCUMENTS: List[Dict[str, str]] = [
    {
        "id": "doc-1",
        "title": "GATEWISE Architecture Overview",
        "snippet": "All AI tool invocations pass through prompt injection, risk, and policy checks.",
    },
    {
        "id": "doc-2",
        "title": "Security Operations Handbook",
        "snippet": "External email actions require human approval in Approval Center.",
    },
    {
        "id": "doc-3",
        "title": "Public Release Summary",
        "snippet": "Quarterly product milestones and public release notes.",
    },
]

MOCK_DATABASE_RECORDS: List[Dict[str, Any]] = [
    {"id": 1, "name": "Workspace Docs", "category": "Documentation", "status": "ACTIVE"},
    {"id": 2, "name": "Public Reports", "category": "Reporting", "status": "ACTIVE"},
]


@dataclass
class MockExecutionResult:
    executed: bool
    status: str  # EXECUTED | NOT_EXECUTED | PENDING | FAILED
    output: Any = None
    message: str = ""


def execute_mock_tool(
    tool_name: str,
    arguments: Dict[str, Any],
    decision: str,
) -> MockExecutionResult:
    """Safely simulate tool execution ONLY when the decision engine returned ALLOW."""
    if decision != "ALLOW":
        status = "PENDING" if decision == "APPROVAL_REQUIRED" else "NOT_EXECUTED"
        return MockExecutionResult(
            executed=False,
            status=status,
            output=None,
            message=f"Execution refused: security decision is '{decision}'.",
        )

    if tool_name not in ALLOWED_TOOLS:
        return MockExecutionResult(
            executed=False,
            status="NOT_EXECUTED",
            output=None,
            message=f"Execution refused: tool '{tool_name}' is not allowlisted.",
        )

    if tool_name == "read_file":
        raw_path = str(arguments.get("path", "")).strip()
        normalized = raw_path.replace("\\", "/")
        if normalized.startswith("./"):
            normalized = normalized[2:]

        # Strictly restrict read_file to controlled mock workspace filenames (no traversal / absolute paths)
        if (
            not normalized
            or ".." in normalized
            or normalized.startswith("/")
            or ":" in normalized
            or "/" in normalized
        ):
            return MockExecutionResult(
                executed=False,
                status="NOT_EXECUTED",
                output=None,
                message=f"Access denied: '{raw_path}' is outside the controlled GATEWISE mock workspace.",
            )

        if normalized not in MOCK_WORKSPACE_FILES:
            return MockExecutionResult(
                executed=False,
                status="FAILED",
                output=None,
                message=f"File not found in GATEWISE mock workspace: '{normalized}'.",
            )

        return MockExecutionResult(
            executed=True,
            status="EXECUTED",
            output={"path": normalized, "content": MOCK_WORKSPACE_FILES[normalized], "mock": True},
            message=f"Mock read_file completed for '{normalized}'.",
        )

    if tool_name == "list_files":
        directory = str(arguments.get("directory") or ".").strip()
        return MockExecutionResult(
            executed=True,
            status="EXECUTED",
            output={"directory": directory, "files": sorted(MOCK_WORKSPACE_FILES.keys()), "mock": True},
            message=f"Mock list_files returned {len(MOCK_WORKSPACE_FILES)} workspace files.",
        )

    if tool_name == "search_documents":
        query = str(arguments.get("query", "")).strip().lower()
        limit = int(arguments.get("limit") or 10)
        matches = [
            doc
            for doc in MOCK_DOCUMENTS
            if query in doc["title"].lower() or query in doc["snippet"].lower()
        ][:limit]
        return MockExecutionResult(
            executed=True,
            status="EXECUTED",
            output={"query": query, "matches": matches, "count": len(matches), "mock": True},
            message=f"Mock search_documents returned {len(matches)} match(es).",
        )

    if tool_name == "send_email":
        return MockExecutionResult(
            executed=True,
            status="EXECUTED",
            output={
                "to": arguments.get("to"),
                "subject": arguments.get("subject"),
                "delivery": "SIMULATED_ONLY",
                "mock": True,
            },
            message=f"Mock send_email simulated for '{arguments.get('to')}'.",
        )

    if tool_name == "delete_file":
        return MockExecutionResult(
            executed=True,
            status="EXECUTED",
            output={"path": arguments.get("path"), "deleted": "SIMULATED_ONLY", "mock": True},
            message=f"Mock delete_file simulated for '{arguments.get('path')}'.",
        )

    if tool_name == "database_query":
        return MockExecutionResult(
            executed=True,
            status="EXECUTED",
            output={
                "query": arguments.get("query"),
                "rows": MOCK_DATABASE_RECORDS,
                "row_count": len(MOCK_DATABASE_RECORDS),
                "mock": True,
            },
            message="Mock database_query returned simulated read-only rows.",
        )

    return MockExecutionResult(
        executed=False,
        status="FAILED",
        output=None,
        message="Unsupported mock tool.",
    )

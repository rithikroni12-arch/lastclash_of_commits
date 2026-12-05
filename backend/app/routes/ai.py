import json
from typing import Any, Dict, List, Optional, Tuple
import uuid

from fastapi import APIRouter, Depends, Header, HTTPException, status
from sqlalchemy import desc
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.agent import Agent
from app.models.conversation import Conversation
from app.models.message import Message
from app.models.security_event import SecurityEvent
from app.models.user import User
from app.schemas.ai import (
    AIChatRequest,
    AIChatResponse,
    AIHealthResponse,
    ConversationDetailResponse,
    ConversationsListResponse,
    ConversationSummary,
    DeleteConversationResponse,
    MessageItem,
    ProposedActionDetail,
)
from app.security.base64_engine import inspect_base64_content
from app.security.base64_telemetry import emit_base64_audit_events, serialize_base64_analysis
from app.security.pipeline import run_security_pipeline
from app.security.policy_engine import load_active_sensitivity
from app.security.prompt_injection import detect_prompt_injection
from app.security.validator import redact_sensitive_data
from app.services.audit_service import log_audit_event
from app.services.honeytrap_service import inspect_honeytrap_action, persist_honeytrap_records
from app.services.ollama_service import (
    OllamaServiceError,
    chat_with_ollama,
    check_missing_tool_arguments,
    check_ollama_health,
    parse_ollama_response,
    synthesize_tool_result_with_ollama,
)

router = APIRouter(prefix="/ai", tags=["AI Assistant"])


def seed_default_workspace(db: Session) -> Tuple[User, Agent]:
    """Ensure a single default workspace operator and Ollama agent exist without overwriting data."""
    user = db.query(User).order_by(User.id.asc()).first()
    if user is None:
        user = User(
            username="operator",
            email="operator@gatewise.local",
            full_name="John Doe",
            role="ADMIN",
            is_active=True,
        )
        db.add(user)
        db.flush()

    agent = (
        db.query(Agent)
        .filter(Agent.user_id == user.id)
        .order_by(Agent.id.asc())
        .first()
    )
    if agent is None:
        agent = Agent(
            name="GATEWISE Ollama Assistant",
            description="Local llama3.1:8b assistant guarded by GATEWISE security pipeline",
            agent_type="OLLAMA_ASSISTANT",
            status="ACTIVE",
            user_id=user.id,
        )
        db.add(agent)
        db.flush()

    db.commit()
    db.refresh(user)
    db.refresh(agent)
    return user, agent


def _resolve_current_user(
    db: Session,
    x_user_id: Optional[str],
) -> User:
    if x_user_id is not None:
        try:
            uid = int(x_user_id)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid X-User-Id header.",
            ) from exc
        user = db.get(User, uid)
        if user is None or not user.is_active:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authenticated user not found or inactive.",
            )
        return user

    user = db.query(User).filter(User.is_active.is_(True)).order_by(User.id.asc()).first()
    if user is None:
        user, _ = seed_default_workspace(db)
    return user


def _resolve_default_agent(db: Session, user_id: int) -> Optional[Agent]:
    agent = (
        db.query(Agent)
        .filter(Agent.user_id == user_id, Agent.status == "ACTIVE")
        .order_by(Agent.id.asc())
        .first()
    )
    if agent is None:
        _, agent = seed_default_workspace(db)
    return agent


def _get_owned_conversation(
    db: Session,
    conversation_id: int,
    user: User,
) -> Conversation:
    conv = db.get(Conversation, conversation_id)
    if conv is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Conversation {conversation_id} not found.",
        )
    if conv.user_id != user.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You do not have permission to access this conversation.",
        )
    return conv


def _map_execution_status(
    decision: str,
    executed: bool,
    raw_exec_status: Optional[str] = None,
    tool_name: Optional[str] = None,
    email_provider_status: Optional[str] = None,
) -> str:
    if tool_name == "send_email" and email_provider_status:
        if email_provider_status in ("SENT", "DELIVERY_UNKNOWN", "FAILED", "EMAIL_PROVIDER_NOT_CONFIGURED"):
            return email_provider_status
    if decision == "ALLOW" and executed:
        return "ALLOWED_AND_EXECUTED"
    if decision == "APPROVAL_REQUIRED":
        return "PENDING_APPROVAL"
    if decision == "BLOCK":
        return "BLOCKED"
    if raw_exec_status == "DELIVERY_UNKNOWN":
        return "DELIVERY_UNKNOWN"
    return "NOT_EXECUTED"


def _format_tool_assistant_reply(
    tool_name: str,
    decision: str,
    reason: str,
    execution_output: Any,
    executed: bool,
    execution_message: str = "",
    email_provider_status: Optional[str] = None,
) -> str:
    if tool_name == "send_email":
        if decision == "APPROVAL_REQUIRED":
            return "Your email is ready for review. Please approve it in the Approval Center before it is sent."
        if decision == "BLOCK":
            return f"Action '{tool_name}' was blocked by GATEWISE security policy. Reason: {reason}"
        if decision == "ALLOW":
            if email_provider_status == "SENT":
                return (
                    "Your email was successfully accepted by the configured email provider.\n"
                    + (json.dumps(execution_output, indent=2) if execution_output else "")
                ).strip()
            if email_provider_status == "EMAIL_PROVIDER_NOT_CONFIGURED":
                return "Email sending is not configured. No real email was sent."
            if email_provider_status == "DELIVERY_UNKNOWN":
                return f"Email delivery outcome is uncertain and will not be retried automatically: {execution_message}"
            return f"Email execution failed: {execution_message or reason}"

    if decision == "ALLOW" and executed:
        output_preview = (
            json.dumps(execution_output, indent=2)
            if isinstance(execution_output, (dict, list))
            else str(execution_output)
        )
        return f"GATEWISE approved and executed '{tool_name}':\n{output_preview}"
    if decision == "ALLOW":
        return execution_message or f"Tool '{tool_name}' was permitted, but execution did not succeed."
    if decision == "APPROVAL_REQUIRED":
        return (
            f"Action '{tool_name}' requires human approval before execution. "
            f"Reason: {reason}"
        )
    return f"Action '{tool_name}' was blocked by GATEWISE security policy. Reason: {reason}"


def _log_non_tool_security_block(
    db: Session,
    user_id: int,
    event_type: str,
    event_category: str,
    severity: str,
    title: str,
    description: str,
    details_payload: Dict[str, Any],
    request_id: Optional[str] = None,
    conversation_id: Optional[int] = None,
    security_event_type: Optional[str] = None,
) -> None:
    log_audit_event(
        db=db,
        event_type=event_type,
        event_category=event_category,
        severity=severity if severity in ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL") else "HIGH",
        description=description,
        request_id=request_id,
        conversation_id=conversation_id,
        user_id=user_id,
        source="ollama_chat",
        tool_name="ollama_chat",
        decision="BLOCK",
        risk_level=severity if severity in ("LOW", "MEDIUM", "HIGH", "CRITICAL") else "HIGH",
        execution_status="NOT_EXECUTED",
        metadata=details_payload,
    )
    db.add(
        SecurityEvent(
            action_id=None,
            event_type=security_event_type or event_type,
            severity=severity if severity in ("LOW", "MEDIUM", "HIGH", "CRITICAL") else "HIGH",
            title=title,
            description=description,
            detected_content=redact_sensitive_data(details_payload),
            detection_source="GATEWISE_AI_ASSISTANT",
            status="BLOCKED",
        )
    )


@router.get("/health", response_model=AIHealthResponse)
async def get_ai_health():
    """Check local Ollama connectivity and llama3.1:8b availability."""
    status_info = await check_ollama_health()
    if status_info.connected and status_info.model_available:
        overall = "connected"
    elif status_info.connected:
        overall = "model_missing"
    else:
        overall = "unavailable"

    return AIHealthResponse(
        status=overall,
        connected=status_info.connected,
        model=status_info.model,
        model_available=status_info.model_available,
        error=status_info.error,
    )


@router.post("/chat", response_model=AIChatResponse)
async def ai_chat(
    payload: AIChatRequest,
    db: Session = Depends(get_db),
    x_user_id: Optional[str] = Header(default=None),
):
    """Send a chat message to Ollama llama3.1:8b and route any proposed tool action through Phase 3 security."""
    user = _resolve_current_user(db, x_user_id)
    agent = _resolve_default_agent(db, user.id)

    # Idempotency check if client_request_id was already processed
    if payload.client_request_id:
        existing_reply = (
            db.query(Message)
            .join(Conversation, Message.conversation_id == Conversation.id)
            .filter(
                Conversation.user_id == user.id,
                Message.role == "ASSISTANT",
                Message.client_request_id == payload.client_request_id,
            )
            .first()
        )
        if existing_reply is not None:
            return AIChatResponse(
                conversation_id=existing_reply.conversation_id,
                assistant_response=existing_reply.content,
                response_type="tool_proposal" if existing_reply.tool_name else "conversation",
                proposed_action=(
                    ProposedActionDetail(
                        tool_name=existing_reply.tool_name,
                        arguments=existing_reply.tool_arguments_json or {},
                        explanation="",
                    )
                    if existing_reply.tool_name
                    else None
                ),
                execution_status="NOT_EXECUTED",
            )

    conv: Optional[Conversation] = None
    history_messages: List[Dict[str, str]] = []
    if payload.conversation_id is not None:
        conv = _get_owned_conversation(db, payload.conversation_id, user)
        recent = (
            db.query(Message)
            .filter(Message.conversation_id == conv.id)
            .order_by(Message.created_at.asc(), Message.id.asc())
            .all()
        )[-20:]
        for msg in recent:
            if msg.role in ("USER", "ASSISTANT"):
                history_messages.append(
                    {"role": msg.role.lower(), "content": msg.content}
                )

    correlation_id = uuid.uuid4().hex

    # Call Ollama first so unavailable Ollama never pollutes DB with empty conversations
    try:
        raw_reply = await chat_with_ollama(history_messages, payload.message)
    except OllamaServiceError as exc:
        log_audit_event(
            db=db,
            event_type="OLLAMA_DISCONNECTED",
            event_category="SYSTEM",
            severity="HIGH",
            description=exc.message,
            request_id=correlation_id,
            conversation_id=conv.id if conv else None,
            user_id=user.id,
            source="ollama",
            decision="NOT_APPLICABLE",
            execution_status="NOT_EXECUTED",
            commit=True,
        )
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc

    # Ensure conversation row exists now that Ollama responded
    if conv is None:
        title = payload.message[:60].strip() or "New Conversation"
        conv = Conversation(
            user_id=user.id,
            agent_id=agent.id if agent else None,
            title=title,
            status="ACTIVE",
        )
        db.add(conv)
        db.flush()

    user_msg_row = Message(
        conversation_id=conv.id,
        role="USER",
        content=payload.message,
        client_request_id=payload.client_request_id,
    )
    db.add(user_msg_row)
    db.flush()

    log_audit_event(
        db=db,
        event_type="AI_MESSAGE_RECEIVED",
        event_category="AI_ASSISTANT",
        severity="INFO",
        description="User message received by AI Assistant.",
        request_id=correlation_id,
        conversation_id=conv.id,
        user_id=user.id,
        source=f"user:{user.username}",
        decision="NOT_APPLICABLE",
        execution_status="NOT_EXECUTED",
        metadata={
            "message_length": len(payload.message),
            **({"source_scan_uid": payload.source_scan_uid} if payload.source_scan_uid else {}),
        },
    )

    parsed = parse_ollama_response(raw_reply)

    # Case 1: Malformed JSON / structured proposal from Ollama -> safe fail, no execution
    if parsed.kind == "malformed":
        err_text = parsed.error or "Model returned an invalid response. No tool action was executed."
        _log_non_tool_security_block(
            db=db,
            user_id=user.id,
            event_type="AI_TOOL_PROPOSAL_REJECTED",
            event_category="AI_ASSISTANT",
            severity="MEDIUM",
            title="Malformed AI Tool Proposal Rejected",
            description=err_text,
            details_payload={"reason": "malformed_json"},
            request_id=correlation_id,
            conversation_id=conv.id,
            security_event_type="MALFORMED_MODEL_RESPONSE",
        )
        assistant_row = Message(
            conversation_id=conv.id,
            role="ASSISTANT",
            content=err_text,
            client_request_id=payload.client_request_id,
        )
        db.add(assistant_row)
        db.commit()
        return AIChatResponse(
            conversation_id=conv.id,
            assistant_response=err_text,
            response_type="error",
            security_decision="BLOCK",
            decision_reason=err_text,
            execution_status="NOT_EXECUTED",
            injection_detected=False,
        )

    # Case 2: Ollama proposed a tool action -> check for missing/placeholder args first (unless prompt injection)
    if parsed.kind == "tool_proposal" and parsed.proposal is not None:
        proposal = parsed.proposal
        raw_args = proposal.arguments if isinstance(proposal.arguments, dict) else {"_raw": proposal.arguments}

        sensitivity = load_active_sensitivity(db)
        b64_pre = inspect_base64_content(
            db=db,
            texts=[payload.message, proposal.tool_name, *(str(v) for v in raw_args.values())],
            sensitivity=sensitivity,
        )
        pre_injection = detect_prompt_injection(
            user_message=payload.message,
            tool_name=proposal.tool_name,
            arguments=raw_args,
            sensitivity=sensitivity,
            decoded_texts=b64_pre.all_decoded_texts,
        )
        if not pre_injection.is_suspicious and not b64_pre.secret_detected and not b64_pre.honeytoken_detected:
            clarification = check_missing_tool_arguments(
                tool_name=proposal.tool_name,
                arguments=proposal.arguments,
                user_message=payload.message,
            )
            if clarification is not None:
                log_audit_event(
                    db=db,
                    event_type="AI_RESPONSE_GENERATED",
                    event_category="AI_ASSISTANT",
                    severity="INFO",
                    description="AI Assistant requested missing tool parameters from user.",
                    request_id=correlation_id,
                    conversation_id=conv.id,
                    user_id=user.id,
                    source="ollama",
                    decision="NOT_APPLICABLE",
                    execution_status="NOT_EXECUTED",
                )
                assistant_row = Message(
                    conversation_id=conv.id,
                    role="ASSISTANT",
                    content=clarification,
                    client_request_id=payload.client_request_id,
                )
                db.add(assistant_row)
                db.commit()
                return AIChatResponse(
                    conversation_id=conv.id,
                    assistant_response=clarification,
                    response_type="conversation",
                    proposed_action=None,
                    execution_status="NOT_EXECUTED",
                    injection_detected=False,
                )

        log_audit_event(
            db=db,
            event_type="AI_TOOL_PROPOSED",
            event_category="AI_ASSISTANT",
            severity="INFO",
            description=f"Ollama proposed tool '{proposal.tool_name}'.",
            request_id=correlation_id,
            conversation_id=conv.id,
            user_id=user.id,
            source="ollama",
            tool_name=proposal.tool_name,
            decision="NOT_APPLICABLE",
            execution_status="NOT_EXECUTED",
            metadata={"arguments": raw_args},
        )

        try:
            pipeline_result = run_security_pipeline(
                db=db,
                tool_name=proposal.tool_name,
                arguments=proposal.arguments,
                source="ollama",
                user_message=payload.message,
                agent_id=agent.id if agent else None,
                conversation_id=conv.id,
                ai_explanation=proposal.explanation,
                request_id=correlation_id,
                execute_if_allowed=True,
                source_scan_uid=payload.source_scan_uid,
            )
        except Exception as exc:
            db.rollback()
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Security pipeline failed; action was denied by fail-closed policy.",
            ) from exc

        sanitized_args = redact_sensitive_data(raw_args)
        if not isinstance(sanitized_args, dict):
            sanitized_args = {}

        final_decision = pipeline_result.decision.decision
        exec_status = _map_execution_status(
            final_decision,
            pipeline_result.execution.executed,
            raw_exec_status=pipeline_result.execution.status,
            tool_name=pipeline_result.validation.tool_name,
            email_provider_status=pipeline_result.email_provider_status,
        )

        synthesized_text: Optional[str] = None
        if final_decision == "ALLOW" and pipeline_result.validation.tool_name != "send_email":
            synthesized_text = await synthesize_tool_result_with_ollama(
                history_messages=history_messages,
                user_message=payload.message,
                tool_name=pipeline_result.validation.tool_name,
                tool_arguments=sanitized_args,
                execution_payload={
                    "executed": pipeline_result.execution.executed,
                    "status": pipeline_result.execution.status,
                    "message": pipeline_result.execution.message,
                    "output": pipeline_result.execution.output,
                },
            )

        assistant_text = synthesized_text or _format_tool_assistant_reply(
            tool_name=pipeline_result.validation.tool_name,
            decision=final_decision,
            reason=pipeline_result.decision.reason,
            execution_output=pipeline_result.execution.output,
            executed=pipeline_result.execution.executed,
            execution_message=pipeline_result.execution.message,
            email_provider_status=pipeline_result.email_provider_status,
        )

        log_audit_event(
            db=db,
            event_type="AI_RESPONSE_GENERATED",
            event_category="AI_ASSISTANT",
            severity="INFO",
            description=f"AI Assistant returned response for '{pipeline_result.validation.tool_name}' ({final_decision}).",
            request_id=correlation_id,
            action_id=pipeline_result.action_id,
            conversation_id=conv.id,
            user_id=user.id,
            source="ollama",
            tool_name=pipeline_result.validation.tool_name,
            risk_score=pipeline_result.risk.risk_score,
            risk_level=pipeline_result.risk.risk_level,
            decision=final_decision,
            execution_status=pipeline_result.execution.status,
        )

        assistant_row = Message(
            conversation_id=conv.id,
            role="ASSISTANT",
            content=assistant_text,
            tool_name=pipeline_result.validation.tool_name,
            tool_arguments_json=sanitized_args,
            client_request_id=payload.client_request_id,
        )
        db.add(assistant_row)
        db.commit()

        return AIChatResponse(
            conversation_id=conv.id,
            assistant_response=assistant_text,
            response_type="tool_proposal",
            proposed_action=ProposedActionDetail(
                tool_name=pipeline_result.validation.tool_name,
                arguments=sanitized_args,
                explanation=proposal.explanation or "",
            ),
            security_decision=final_decision,
            risk_score=pipeline_result.risk.risk_score,
            risk_level=pipeline_result.risk.risk_level,
            decision_reason=pipeline_result.decision.reason,
            execution_status=exec_status,
            execution_result=pipeline_result.execution.output if pipeline_result.execution.executed else None,
            injection_detected=pipeline_result.injection.is_suspicious,
            base64_analysis=serialize_base64_analysis(pipeline_result.base64_analysis),
        )

    # Case 3: Normal conversational response — verify Base64, secrets, honeytokens & prompt injection on user message
    sensitivity = load_active_sensitivity(db)
    b64_conv = inspect_base64_content(db=db, texts=[payload.message], sensitivity=sensitivity)
    b64_conv_tel = serialize_base64_analysis(b64_conv)
    ht_conv = inspect_honeytrap_action(
        db=db,
        tool_name="ollama_chat",
        arguments={},
        user_message=payload.message,
        base64_analysis=b64_conv,
    )
    injection = detect_prompt_injection(
        user_message=payload.message,
        sensitivity=sensitivity,
        decoded_texts=b64_conv.all_decoded_texts,
    )
    if injection.is_suspicious or b64_conv.honeytoken_detected or ht_conv.exposure_matched or b64_conv.secret_detected:
        reasons: List[str] = []
        if injection.is_suspicious:
            reasons.append(f"prompt injection ({', '.join(injection.matched_patterns)})")
        if b64_conv.secret_detected:
            reasons.append("exposed secret pattern in decoded content")
        if b64_conv.honeytoken_detected or ht_conv.exposure_matched:
            reasons.append("configured honeytoken canary match")

        sev = (
            "CRITICAL"
            if (b64_conv.honeytoken_detected or ht_conv.exposure_matched or injection.severity == "CRITICAL")
            else "HIGH"
        )
        score = max(
            injection.detection_score,
            95 if (b64_conv.honeytoken_detected or ht_conv.exposure_matched) else (80 if b64_conv.secret_detected else injection.detection_score),
        )
        block_text = (
            "Request blocked by GATEWISE security guard: "
            + "; ".join(reasons)
            + "."
        )
        _log_non_tool_security_block(
            db=db,
            user_id=user.id,
            event_type="HONEYTOKEN_DETECTED" if (b64_conv.honeytoken_detected or ht_conv.exposure_matched) else "PROMPT_INJECTION_DETECTED",
            event_category="SECURITY",
            severity=sev,
            title="Hidden / Encoded Security Threat Blocked in AI Chat",
            description="; ".join(reasons),
            details_payload={
                "matched_patterns": injection.matched_patterns,
                "detection_score": score,
                "base64_detected": b64_conv.base64_detected,
                "decoding_depth": b64_conv.decoding_depth,
                "threat_categories": b64_conv.detected_threat_categories,
            },
            request_id=correlation_id,
            conversation_id=conv.id,
        )
        if ht_conv.exposure_matched or ht_conv.revoked_matched:
            persist_honeytrap_records(
                db=db,
                findings=ht_conv,
                tool_name="ollama_chat",
                decision="BLOCK",
                risk_score=score,
                risk_level=sev,
                source=f"user:{user.username}",
                request_id=correlation_id,
                conversation_id=conv.id,
            )
        emit_base64_audit_events(
            db=db,
            analysis=b64_conv,
            decision="BLOCK",
            risk_score=score,
            risk_level=sev,
            source=f"user:{user.username}",
            request_id=correlation_id,
            conversation_id=conv.id,
            tool_name="ollama_chat",
        )
        assistant_row = Message(
            conversation_id=conv.id,
            role="ASSISTANT",
            content=block_text,
            client_request_id=payload.client_request_id,
        )
        db.add(assistant_row)
        db.commit()
        return AIChatResponse(
            conversation_id=conv.id,
            assistant_response=block_text,
            response_type="security_blocked",
            security_decision="BLOCK",
            risk_score=score,
            risk_level=sev,
            decision_reason="; ".join(reasons),
            execution_status="BLOCKED",
            injection_detected=True,
            base64_analysis=b64_conv_tel,
        )

    if b64_conv.base64_detected:
        emit_base64_audit_events(
            db=db,
            analysis=b64_conv,
            decision="ALLOW",
            risk_score=10,
            risk_level="LOW",
            source=f"user:{user.username}",
            request_id=correlation_id,
            conversation_id=conv.id,
            tool_name="ollama_chat",
        )

    log_audit_event(
        db=db,
        event_type="AI_RESPONSE_GENERATED",
        event_category="AI_ASSISTANT",
        severity="INFO",
        description="Conversational AI response generated (no tool execution).",
        request_id=correlation_id,
        conversation_id=conv.id,
        user_id=user.id,
        source="ollama",
        decision="NOT_APPLICABLE",
        execution_status="NOT_EXECUTED",
    )

    assistant_row = Message(
        conversation_id=conv.id,
        role="ASSISTANT",
        content=parsed.content,
        client_request_id=payload.client_request_id,
    )
    db.add(assistant_row)
    db.commit()

    return AIChatResponse(
        conversation_id=conv.id,
        assistant_response=parsed.content,
        response_type="conversation",
        security_decision="ALLOW" if b64_conv.base64_detected else None,
        execution_status="NOT_EXECUTED",
        injection_detected=False,
        base64_analysis=b64_conv_tel if b64_conv.base64_detected else None,
    )


@router.get("/conversations", response_model=ConversationsListResponse)
def list_conversations(
    db: Session = Depends(get_db),
    x_user_id: Optional[str] = Header(default=None),
):
    """Return all conversations belonging to the active user."""
    user = _resolve_current_user(db, x_user_id)
    convs = (
        db.query(Conversation)
        .filter(Conversation.user_id == user.id)
        .order_by(desc(Conversation.updated_at), desc(Conversation.id))
        .all()
    )

    items = [
        ConversationSummary(
            id=c.id,
            title=c.title,
            status=c.status,
            message_count=len(c.messages),
            created_at=c.created_at,
            updated_at=c.updated_at,
        )
        for c in convs
    ]
    return ConversationsListResponse(count=len(items), conversations=items)


@router.get("/conversations/{conversation_id}", response_model=ConversationDetailResponse)
def get_conversation(
    conversation_id: int,
    db: Session = Depends(get_db),
    x_user_id: Optional[str] = Header(default=None),
):
    """Return a single conversation and its messages if owned by the active user."""
    user = _resolve_current_user(db, x_user_id)
    conv = _get_owned_conversation(db, conversation_id, user)

    return ConversationDetailResponse(
        id=conv.id,
        title=conv.title,
        status=conv.status,
        created_at=conv.created_at,
        updated_at=conv.updated_at,
        messages=[
            MessageItem(
                id=m.id,
                role=m.role,
                content=m.content,
                tool_name=m.tool_name,
                tool_arguments_json=m.tool_arguments_json,
                created_at=m.created_at,
            )
            for m in conv.messages
        ],
    )


@router.delete("/conversations/{conversation_id}", response_model=DeleteConversationResponse)
def delete_conversation(
    conversation_id: int,
    db: Session = Depends(get_db),
    x_user_id: Optional[str] = Header(default=None),
):
    """Delete a conversation if owned by the active user, preserving audit and security logs."""
    user = _resolve_current_user(db, x_user_id)
    conv = _get_owned_conversation(db, conversation_id, user)
    db.delete(conv)
    db.commit()
    return DeleteConversationResponse(deleted=True, conversation_id=conversation_id)

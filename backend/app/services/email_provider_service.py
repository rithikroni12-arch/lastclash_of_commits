from dataclasses import dataclass
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from pathlib import Path
import smtplib
import socket
import ssl
from typing import List, Optional

from app.config import settings


@dataclass
class EmailProviderConfig:
    configured: bool
    status: str  # CONFIGURED | EMAIL_PROVIDER_NOT_CONFIGURED
    provider_type: str  # SMTP | NONE
    mode: str  # REAL_SMTP | MOCK_SAFE_MODE
    smtp_host: str
    smtp_port: int
    smtp_username: str
    smtp_password: str
    from_email: str
    use_tls: bool
    timeout_seconds: float
    detail: str


@dataclass
class EmailProviderSendResult:
    outcome: str  # SENT | FAILED | DELIVERY_UNKNOWN | EMAIL_PROVIDER_NOT_CONFIGURED
    provider_type: str
    sender_email: Optional[str]
    provider_message_id: Optional[str] = None
    failure_reason: Optional[str] = None
    provider_response: Optional[str] = None


def _sanitize_provider_error(raw_err: str, password: str) -> str:
    clean = str(raw_err or "").strip() or "Email provider request failed."
    if password:
        clean = clean.replace(password, "[REDACTED]")
    if len(clean) > 400:
        clean = clean[:400] + "..."
    return clean


def get_email_provider_config() -> EmailProviderConfig:
    host = (getattr(settings, "smtp_host", "") or "").strip()
    port = int(getattr(settings, "smtp_port", 587) or 587)
    username = (getattr(settings, "smtp_username", "") or "").strip()
    password = (getattr(settings, "smtp_password", "") or "").strip()
    from_email = (getattr(settings, "smtp_from_email", "") or username).strip()
    use_tls = bool(getattr(settings, "smtp_use_tls", True))
    timeout_sec = max(2.0, float(getattr(settings, "smtp_timeout_seconds", 15.0) or 15.0))

    if not host or not from_email:
        return EmailProviderConfig(
            configured=False,
            status="EMAIL_PROVIDER_NOT_CONFIGURED",
            provider_type="NONE",
            mode="MOCK_SAFE_MODE",
            smtp_host=host,
            smtp_port=port,
            smtp_username=username,
            smtp_password=password,
            from_email=from_email,
            use_tls=use_tls,
            timeout_seconds=timeout_sec,
            detail="SMTP email provider is not configured (set SMTP_HOST and SMTP_FROM_EMAIL / SMTP_USERNAME). Real email delivery is disabled; safe mock mode remains active.",
        )

    if username and not password:
        return EmailProviderConfig(
            configured=False,
            status="EMAIL_PROVIDER_NOT_CONFIGURED",
            provider_type="NONE",
            mode="MOCK_SAFE_MODE",
            smtp_host=host,
            smtp_port=port,
            smtp_username=username,
            smtp_password=password,
            from_email=from_email,
            use_tls=use_tls,
            timeout_seconds=timeout_sec,
            detail="SMTP_USERNAME is set without SMTP_PASSWORD. Complete SMTP credentials in backend environment variables to enable real email delivery.",
        )

    return EmailProviderConfig(
        configured=True,
        status="CONFIGURED",
        provider_type="SMTP",
        mode="REAL_SMTP",
        smtp_host=host,
        smtp_port=port,
        smtp_username=username,
        smtp_password=password,
        from_email=from_email,
        use_tls=use_tls,
        timeout_seconds=timeout_sec,
        detail=f"SMTP provider configured ({host}:{port}, sender: {from_email}). Real emails send only after GATEWISE policy check and human approval.",
    )


def _build_email_message(
    sender_email: str,
    recipient: str,
    subject: str,
    body: str,
    attachments: Optional[List[str]] = None,
) -> tuple[EmailMessage, str]:
    domain = sender_email.split("@")[-1] if "@" in sender_email else "gatewise.local"
    msg_id = make_msgid(domain=domain)
    msg = EmailMessage()
    msg["From"] = sender_email
    msg["To"] = recipient
    msg["Subject"] = subject
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = msg_id
    msg.set_content(body or "")

    for item in attachments or []:
        safe_name = Path(str(item).strip()).name
        if not safe_name:
            continue
        from app.security.mock_executor import MOCK_WORKSPACE_FILES

        if safe_name in MOCK_WORKSPACE_FILES:
            data = MOCK_WORKSPACE_FILES[safe_name].encode("utf-8")
            msg.add_attachment(
                data,
                maintype="text",
                subtype="plain",
                filename=safe_name,
            )
    return msg, msg_id


def send_email_via_configured_provider(
    recipient: str,
    subject: str,
    body: str,
    attachments: Optional[List[str]] = None,
) -> EmailProviderSendResult:
    """
    Deliver an approved email ONLY via the configured SMTP provider to the exact recipient.
    Distinguishes unconfigured state, definite failure before/during SMTP handshake, and
    uncertain timeout delivery without ever silently retrying uncertain sends.
    """
    cfg = get_email_provider_config()
    if not cfg.configured:
        return EmailProviderSendResult(
            outcome="EMAIL_PROVIDER_NOT_CONFIGURED",
            provider_type="NONE",
            sender_email=None,
            failure_reason=cfg.detail,
        )

    msg, msg_id = _build_email_message(
        sender_email=cfg.from_email,
        recipient=recipient,
        subject=subject,
        body=body,
        attachments=attachments,
    )

    send_started = False
    server = None
    try:
        if cfg.smtp_port == 465 and cfg.use_tls:
            ctx = ssl.create_default_context()
            server = smtplib.SMTP_SSL(cfg.smtp_host, cfg.smtp_port, timeout=cfg.timeout_seconds, context=ctx)
            server.ehlo()
        else:
            server = smtplib.SMTP(cfg.smtp_host, cfg.smtp_port, timeout=cfg.timeout_seconds)
            server.ehlo()
            if cfg.use_tls:
                ctx = ssl.create_default_context()
                server.starttls(context=ctx)
                server.ehlo()

        if cfg.smtp_username and cfg.smtp_password:
            auth_password = cfg.smtp_password
            if cfg.smtp_host.lower() in ("smtp.gmail.com", "smtp.googlemail.com"):
                auth_password = auth_password.replace(" ", "")
            try:
                server.login(cfg.smtp_username, auth_password)
            except smtplib.SMTPServerDisconnected as auth_exc:
                return EmailProviderSendResult(
                    outcome="FAILED",
                    provider_type="SMTP",
                    sender_email=cfg.from_email,
                    failure_reason=(
                        "SMTP authentication failed: server rejected credentials or closed the connection during login "
                        f"({auth_exc}). Verify SMTP_USERNAME and use a valid App Password (not your regular account password) if required by your provider."
                    ),
                )

        send_started = True
        refused = server.send_message(msg, from_addr=cfg.from_email, to_addrs=[recipient])
        if refused:
            return EmailProviderSendResult(
                outcome="FAILED",
                provider_type="SMTP",
                sender_email=cfg.from_email,
                failure_reason=f"SMTP server refused recipient '{recipient}'.",
            )

        return EmailProviderSendResult(
            outcome="SENT",
            provider_type="SMTP",
            sender_email=cfg.from_email,
            provider_message_id=msg_id,
            provider_response=f"Accepted by SMTP relay {cfg.smtp_host}:{cfg.smtp_port}",
        )

    except (smtplib.SMTPRecipientsRefused, smtplib.SMTPSenderRefused, smtplib.SMTPAuthenticationError, smtplib.SMTPConnectError) as exc:
        return EmailProviderSendResult(
            outcome="FAILED",
            provider_type="SMTP",
            sender_email=cfg.from_email,
            failure_reason=_sanitize_provider_error(f"{type(exc).__name__}: {exc}", cfg.smtp_password),
        )
    except (TimeoutError, socket.timeout, smtplib.SMTPServerDisconnected) as exc:
        if send_started:
            return EmailProviderSendResult(
                outcome="DELIVERY_UNKNOWN",
                provider_type="SMTP",
                sender_email=cfg.from_email,
                provider_message_id=msg_id,
                failure_reason=(
                    "Delivery status unknown: SMTP connection timed out or disconnected while transmitting message. "
                    "Automatic retry was prevented to avoid duplicate sends. "
                    + _sanitize_provider_error(str(exc), cfg.smtp_password)
                ),
            )
        return EmailProviderSendResult(
            outcome="FAILED",
            provider_type="SMTP",
            sender_email=cfg.from_email,
            failure_reason=_sanitize_provider_error(f"{type(exc).__name__}: {exc}", cfg.smtp_password),
        )
    except (smtplib.SMTPException, ssl.SSLError, OSError) as exc:
        return EmailProviderSendResult(
            outcome="FAILED",
            provider_type="SMTP",
            sender_email=cfg.from_email,
            failure_reason=_sanitize_provider_error(f"{type(exc).__name__}: {exc}", cfg.smtp_password),
        )
    finally:
        if server is not None:
            try:
                server.quit()
            except Exception:
                pass

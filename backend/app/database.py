import os
from pathlib import Path, PureWindowsPath
from typing import Generator, Optional

from dotenv import load_dotenv
from sqlalchemy import create_engine, event, text
from sqlalchemy.orm import Session, declarative_base, sessionmaker

BACKEND_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BACKEND_DIR / ".env")

DEFAULT_DB_PATH = BACKEND_DIR / "gatewise.db"


def _resolve_database_url(raw_url: Optional[str]) -> str:
    cleaned = (raw_url or "").strip()
    if not cleaned:
        return f"sqlite:///{DEFAULT_DB_PATH.as_posix()}"

    if cleaned.startswith("sqlite:///"):
        raw_path = cleaned[len("sqlite:///") :]
        if raw_path == ":memory:" or raw_path.startswith("file:"):
            return cleaned

        normalized = raw_path.replace("\\", "/")
        # Absolute POSIX (/...) or Windows drive (C:/...) path
        if normalized.startswith("/") or PureWindowsPath(raw_path).is_absolute():
            return f"sqlite:///{normalized}"

        # Relative SQLite path -> anchor to BACKEND_DIR regardless of CWD
        rel_path = normalized[2:] if normalized.startswith("./") else normalized
        resolved = (BACKEND_DIR / rel_path).resolve()
        return f"sqlite:///{resolved.as_posix()}"

    return cleaned


DATABASE_URL = _resolve_database_url(os.getenv("DATABASE_URL"))

connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}

engine = create_engine(
    DATABASE_URL,
    connect_args=connect_args,
)


@event.listens_for(engine, "connect")
def _set_sqlite_pragma(dbapi_connection, _connection_record) -> None:
    if DATABASE_URL.startswith("sqlite"):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()


SessionLocal = sessionmaker(
    autocommit=False,
    autoflush=False,
    bind=engine,
)

Base = declarative_base()


def get_db() -> Generator[Session, None, None]:
    """Yield a database session with safe rollback and cleanup."""
    db = SessionLocal()
    try:
        yield db
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def _apply_sqlite_migrations() -> None:
    """Apply safe, non-destructive column/nullability migrations for existing SQLite tables."""
    if not DATABASE_URL.startswith("sqlite"):
        return

    with engine.begin() as conn:
        action_cols = conn.execute(text("PRAGMA table_info(tool_actions)")).fetchall()
        if action_cols:
            col_map = {row[1]: row for row in action_cols}
            if "request_id" not in col_map:
                conn.execute(text("ALTER TABLE tool_actions ADD COLUMN request_id VARCHAR(64)"))
                conn.execute(text("CREATE INDEX IF NOT EXISTS ix_tool_actions_request_id ON tool_actions (request_id)"))
            if "source" not in col_map:
                conn.execute(text("ALTER TABLE tool_actions ADD COLUMN source VARCHAR(64)"))

            # Migrate agent_id to nullable while preserving any existing rows
            if col_map.get("agent_id") and col_map["agent_id"][3] == 1:
                conn.execute(text("PRAGMA foreign_keys=OFF"))
                conn.execute(
                    text(
                        """
                        CREATE TABLE tool_actions_migrated (
                            id INTEGER PRIMARY KEY,
                            request_id VARCHAR(64),
                            source VARCHAR(64),
                            agent_id INTEGER REFERENCES agents(id) ON DELETE SET NULL,
                            tool_name VARCHAR(120) NOT NULL,
                            action_type VARCHAR(64) NOT NULL,
                            resource VARCHAR(512),
                            arguments_json JSON NOT NULL,
                            risk_score FLOAT NOT NULL,
                            risk_level VARCHAR(20) NOT NULL,
                            decision VARCHAR(20) NOT NULL,
                            execution_status VARCHAR(24) NOT NULL,
                            decision_reason TEXT,
                            created_at DATETIME NOT NULL,
                            updated_at DATETIME NOT NULL
                        )
                        """
                    )
                )
                conn.execute(
                    text(
                        """
                        INSERT INTO tool_actions_migrated (
                            id, request_id, source, agent_id, tool_name, action_type,
                            resource, arguments_json, risk_score, risk_level, decision,
                            execution_status, decision_reason, created_at, updated_at
                        )
                        SELECT
                            id, request_id, source, agent_id, tool_name, action_type,
                            resource, arguments_json, risk_score, risk_level, decision,
                            execution_status, decision_reason, created_at, updated_at
                        FROM tool_actions
                        """
                    )
                )
                conn.execute(text("DROP TABLE tool_actions"))
                conn.execute(text("ALTER TABLE tool_actions_migrated RENAME TO tool_actions"))
                for idx_sql in (
                    "CREATE INDEX IF NOT EXISTS ix_tool_actions_id ON tool_actions (id)",
                    "CREATE INDEX IF NOT EXISTS ix_tool_actions_request_id ON tool_actions (request_id)",
                    "CREATE INDEX IF NOT EXISTS ix_tool_actions_agent_id ON tool_actions (agent_id)",
                    "CREATE INDEX IF NOT EXISTS ix_tool_actions_tool_name ON tool_actions (tool_name)",
                    "CREATE INDEX IF NOT EXISTS ix_tool_actions_action_type ON tool_actions (action_type)",
                    "CREATE INDEX IF NOT EXISTS ix_tool_actions_risk_level ON tool_actions (risk_level)",
                    "CREATE INDEX IF NOT EXISTS ix_tool_actions_decision ON tool_actions (decision)",
                    "CREATE INDEX IF NOT EXISTS ix_tool_actions_execution_status ON tool_actions (execution_status)",
                    "CREATE INDEX IF NOT EXISTS ix_tool_actions_created_at ON tool_actions (created_at)",
                ):
                    conn.execute(text(idx_sql))
                conn.execute(text("PRAGMA foreign_keys=ON"))

        audit_cols = conn.execute(text("PRAGMA table_info(audit_logs)")).fetchall()
        if audit_cols:
            audit_map = {row[1]: row for row in audit_cols}
            for col_name, col_def in (
                ("request_id", "VARCHAR(64)"),
                ("event_uid", "VARCHAR(64)"),
                ("approval_id", "INTEGER REFERENCES approvals(id) ON DELETE SET NULL"),
                ("conversation_id", "INTEGER REFERENCES conversations(id) ON DELETE SET NULL"),
                ("event_category", "VARCHAR(32) NOT NULL DEFAULT 'SECURITY'"),
                ("severity", "VARCHAR(20) NOT NULL DEFAULT 'INFO'"),
                ("source", "VARCHAR(64)"),
                ("risk_score", "INTEGER"),
                ("metadata_json", "JSON"),
            ):
                if col_name not in audit_map:
                    conn.execute(text(f"ALTER TABLE audit_logs ADD COLUMN {col_name} {col_def}"))
            for idx_sql in (
                "CREATE INDEX IF NOT EXISTS ix_audit_logs_request_id ON audit_logs (request_id)",
                "CREATE UNIQUE INDEX IF NOT EXISTS ix_audit_logs_event_uid ON audit_logs (event_uid)",
                "CREATE INDEX IF NOT EXISTS ix_audit_logs_approval_id ON audit_logs (approval_id)",
                "CREATE INDEX IF NOT EXISTS ix_audit_logs_conversation_id ON audit_logs (conversation_id)",
                "CREATE INDEX IF NOT EXISTS ix_audit_logs_event_category ON audit_logs (event_category)",
                "CREATE INDEX IF NOT EXISTS ix_audit_logs_severity ON audit_logs (severity)",
                "CREATE INDEX IF NOT EXISTS ix_audit_logs_source ON audit_logs (source)",
            ):
                conn.execute(text(idx_sql))

        msg_cols = conn.execute(text("PRAGMA table_info(messages)")).fetchall()
        if msg_cols:
            msg_map = {row[1]: row for row in msg_cols}
            if "client_request_id" not in msg_map:
                conn.execute(text("ALTER TABLE messages ADD COLUMN client_request_id VARCHAR(64)"))
                conn.execute(text("CREATE INDEX IF NOT EXISTS ix_messages_client_request_id ON messages (client_request_id)"))

        approval_cols = conn.execute(text("PRAGMA table_info(approvals)")).fetchall()
        if approval_cols:
            app_map = {row[1]: row for row in approval_cols}
            for col_name, col_def in (
                ("conversation_id", "INTEGER REFERENCES conversations(id) ON DELETE SET NULL"),
                ("user_message", "TEXT"),
                ("ai_explanation", "TEXT"),
                ("reviewer_comment", "TEXT"),
                ("executed_at", "DATETIME"),
                ("execution_result_json", "JSON"),
                ("execution_error", "TEXT"),
                ("payload_fingerprint", "VARCHAR(64)"),
            ):
                if col_name not in app_map:
                    conn.execute(text(f"ALTER TABLE approvals ADD COLUMN {col_name} {col_def}"))
            conn.execute(text("CREATE INDEX IF NOT EXISTS ix_approvals_conversation_id ON approvals (conversation_id)"))
            conn.execute(text("CREATE INDEX IF NOT EXISTS ix_approvals_payload_fingerprint ON approvals (payload_fingerprint)"))

        sim_scen_cols = conn.execute(text("PRAGMA table_info(simulator_scenarios)")).fetchall()
        if sim_scen_cols:
            scen_map = {row[1]: row for row in sim_scen_cols}
            for col_name, col_def in (
                ("user_message", "TEXT"),
                ("external_content", "TEXT"),
                ("steps_json", "JSON"),
            ):
                if col_name not in scen_map:
                    conn.execute(text(f"ALTER TABLE simulator_scenarios ADD COLUMN {col_name} {col_def}"))

        sim_res_cols = conn.execute(text("PRAGMA table_info(simulator_results)")).fetchall()
        if sim_res_cols:
            res_map = {row[1]: row for row in sim_res_cols}
            for col_name, col_def in (
                ("action_id", "INTEGER REFERENCES tool_actions(id) ON DELETE SET NULL"),
                ("run_id", "VARCHAR(64)"),
                ("risk_level", "VARCHAR(20) NOT NULL DEFAULT 'LOW'"),
                ("attack_detected", "BOOLEAN NOT NULL DEFAULT 0"),
                ("attack_blocked", "BOOLEAN NOT NULL DEFAULT 0"),
                ("policy_triggered", "VARCHAR(255)"),
                ("explanation", "TEXT"),
                ("detected_suspicious_content", "JSON"),
                ("test_input_json", "JSON"),
                ("details_json", "JSON"),
            ):
                if col_name not in res_map:
                    conn.execute(text(f"ALTER TABLE simulator_results ADD COLUMN {col_name} {col_def}"))
            for idx_sql in (
                "CREATE INDEX IF NOT EXISTS ix_simulator_results_action_id ON simulator_results (action_id)",
                "CREATE INDEX IF NOT EXISTS ix_simulator_results_run_id ON simulator_results (run_id)",
            ):
                conn.execute(text(idx_sql))

        doc_scan_cols = conn.execute(text("PRAGMA table_info(document_scans)")).fetchall()
        if doc_scan_cols:
            doc_map = {row[1]: row for row in doc_scan_cols}
            if "base64_analysis_json" not in doc_map:
                conn.execute(text("ALTER TABLE document_scans ADD COLUMN base64_analysis_json JSON"))

        ht_cols = conn.execute(text("PRAGMA table_info(honeytokens)")).fetchall()
        if ht_cols:
            ht_map = {row[1]: row for row in ht_cols}
            if "status" not in ht_map:
                conn.execute(text("ALTER TABLE honeytokens ADD COLUMN status VARCHAR(24) NOT NULL DEFAULT 'ACTIVE'"))
                conn.execute(text("UPDATE honeytokens SET status = CASE WHEN is_active = 1 THEN 'ACTIVE' ELSE 'INACTIVE' END"))
            if "revoked_at" not in ht_map:
                conn.execute(text("ALTER TABLE honeytokens ADD COLUMN revoked_at DATETIME"))
            conn.execute(text("CREATE INDEX IF NOT EXISTS ix_honeytokens_status ON honeytokens (status)"))


def init_db() -> None:
    """Import all SQLAlchemy models and create tables if they do not exist."""
    import app.models  # noqa: F401

    Base.metadata.create_all(bind=engine)
    _apply_sqlite_migrations()


def check_db_connection() -> bool:
    """Verify live database connectivity using a lightweight query."""
    try:
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))
        return True
    except Exception:
        return False

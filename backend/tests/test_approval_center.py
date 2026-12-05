from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker

from app.config import settings
from app.database import Base, get_db
from app.main import app
from app.models import Approval, AuditLog, Conversation, Message, Policy, ToolAction, User
from app.routes.ai import seed_default_workspace
from app.security.mock_executor import MockExecutionResult
from app.security.policy_engine import seed_default_policies


class ApprovalCenterTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp_dir.name) / "test_phase5.db"
        self.engine = create_engine(
            f"sqlite:///{self.db_path.as_posix()}",
            connect_args={"check_same_thread": False},
        )

        @event.listens_for(self.engine, "connect")
        def _fk_on(dbapi_conn, _rec):
            cur = dbapi_conn.cursor()
            cur.execute("PRAGMA foreign_keys=ON")
            cur.close()

        Base.metadata.create_all(bind=self.engine)
        self.TestingSessionLocal = sessionmaker(
            autocommit=False, autoflush=False, bind=self.engine
        )

        db = self.TestingSessionLocal()
        try:
            seed_default_policies(db)
            self.admin_user, self.agent = seed_default_workspace(db)
            self.admin_id = self.admin_user.id
            self.agent_id = self.agent.id

            self.regular_user = User(
                username="viewer_only",
                email="viewer@gatewise.local",
                full_name="Standard User",
                role="USER",
                is_active=True,
            )
            db.add(self.regular_user)
            db.commit()
            db.refresh(self.regular_user)
            self.regular_user_id = self.regular_user.id
        finally:
            db.close()

        def override_get_db():
            session = self.TestingSessionLocal()
            try:
                yield session
            finally:
                session.close()

        app.dependency_overrides[get_db] = override_get_db
        self._smtp_mock_patch = patch.multiple(
            settings, smtp_host="", smtp_from_email="", smtp_username="", smtp_password=""
        )
        self._smtp_mock_patch.start()
        self.addCleanup(self._smtp_mock_patch.stop)
        self.client = TestClient(app)

    def tearDown(self) -> None:
        app.dependency_overrides.clear()
        self.engine.dispose()
        self.tmp_dir.cleanup()

    def _create_pending_via_ai(self, recipient: str = "partner@external.com") -> dict:
        proposal = json.dumps(
            {
                "type": "tool_proposal",
                "tool_name": "send_email",
                "arguments": {
                    "to": recipient,
                    "subject": "Project Status",
                    "body": "Weekly update summary.",
                },
                "explanation": "Send project status email to partner.",
            }
        )
        with patch("app.routes.ai.chat_with_ollama", new=AsyncMock(return_value=proposal)):
            resp = self.client.post(
                "/api/ai/chat",
                json={"message": f"Send project status email to {recipient}"},
            )
        self.assertEqual(resp.status_code, 200)
        return resp.json()

    def _latest_approval_id(self) -> int:
        db = self.TestingSessionLocal()
        try:
            app_row = db.query(Approval).order_by(Approval.id.desc()).first()
            self.assertIsNotNone(app_row)
            return app_row.id
        finally:
            db.close()

    def test_01_pending_approval_creation_no_execution(self) -> None:
        chat_data = self._create_pending_via_ai()
        self.assertEqual(chat_data["security_decision"], "APPROVAL_REQUIRED")
        self.assertEqual(chat_data["execution_status"], "PENDING_APPROVAL")
        self.assertIsNone(chat_data["execution_result"])

        db = self.TestingSessionLocal()
        try:
            approval = db.query(Approval).first()
            self.assertIsNotNone(approval)
            self.assertEqual(approval.status, "PENDING")
            self.assertEqual(approval.conversation_id, chat_data["conversation_id"])
            self.assertEqual(approval.action.execution_status, "PENDING")
        finally:
            db.close()

    def test_02_display_pending_requests_and_stats(self) -> None:
        self._create_pending_via_ai("alice@external.com")
        list_resp = self.client.get("/api/approvals", params={"status": "PENDING", "search": "alice"})
        self.assertEqual(list_resp.status_code, 200)
        data = list_resp.json()
        self.assertEqual(data["count"], 1)
        self.assertEqual(data["items"][0]["status"], "PENDING")
        self.assertEqual(data["items"][0]["tool_name"], "send_email")

        stats_resp = self.client.get("/api/approvals/stats")
        self.assertEqual(stats_resp.status_code, 200)
        self.assertEqual(stats_resp.json()["pending_count"], 1)

    def test_03_approve_valid_pending_action_executes_once_and_updates_conversation(self) -> None:
        chat_data = self._create_pending_via_ai("client@external.org")
        approval_id = self._latest_approval_id()

        # Unauthorized regular user cannot approve
        unauth_resp = self.client.post(
            f"/api/approvals/{approval_id}/approve",
            headers={"X-User-Id": str(self.regular_user_id)},
            json={"comment": "Unauthorized try"},
        )
        self.assertEqual(unauth_resp.status_code, 403)

        with patch(
            "app.services.approval_service.execute_mock_tool",
            wraps=__import__("app.security.mock_executor", fromlist=["execute_mock_tool"]).execute_mock_tool,
        ) as exec_spy:
            approve_resp = self.client.post(
                f"/api/approvals/{approval_id}/approve",
                headers={"X-User-Id": str(self.admin_id)},
                json={"comment": "Verified partner recipient"},
            )
            self.assertEqual(approve_resp.status_code, 200)
            self.assertEqual(exec_spy.call_count, 1)

        out = approve_resp.json()["approval"]
        self.assertEqual(out["status"], "EXECUTED")
        self.assertEqual(out["execution_status"], "EXECUTED")
        self.assertEqual(out["reviewer_comment"], "Verified partner recipient")
        self.assertIsNotNone(out["execution_result"])

        # Verify conversation received final execution status message
        conv_resp = self.client.get(f"/api/ai/conversations/{chat_data['conversation_id']}")
        self.assertEqual(conv_resp.status_code, 200)
        msgs = conv_resp.json()["messages"]
        self.assertTrue(any("approved" in m["content"].lower() and "executed" in m["content"].lower() for m in msgs))

    def test_04_reject_pending_action_no_execution(self) -> None:
        chat_data = self._create_pending_via_ai("unknown@external.org")
        approval_id = self._latest_approval_id()

        with patch("app.services.approval_service.execute_mock_tool") as exec_mock:
            rej_resp = self.client.post(
                f"/api/approvals/{approval_id}/reject",
                headers={"X-User-Id": str(self.admin_id)},
                json={"comment": "Unverified external recipient"},
            )
            self.assertEqual(rej_resp.status_code, 200)
            exec_mock.assert_not_called()

        out = rej_resp.json()["approval"]
        self.assertEqual(out["status"], "REJECTED")
        self.assertEqual(out["execution_status"], "NOT_EXECUTED")
        self.assertIsNone(out["execution_result"])

        conv_resp = self.client.get(f"/api/ai/conversations/{chat_data['conversation_id']}")
        msgs = conv_resp.json()["messages"]
        self.assertTrue(any("rejected" in m["content"].lower() for m in msgs))

    def test_05_attempt_to_approve_blocked_action_denied(self) -> None:
        db = self.TestingSessionLocal()
        try:
            blocked_action = ToolAction(
                request_id="req_blocked_001",
                source="api",
                agent_id=self.agent_id,
                tool_name="read_file",
                action_type="FILE_READ",
                resource="api_keys.txt",
                arguments_json={"path": "api_keys.txt"},
                risk_score=70.0,
                risk_level="HIGH",
                decision="BLOCK",
                execution_status="NOT_EXECUTED",
                decision_reason="Sensitive file blocked",
            )
            db.add(blocked_action)
            db.flush()
            app_row = Approval(
                action_id=blocked_action.id,
                requested_by="api",
                status="PENDING",
                risk_level="HIGH",
                reason="Blocked action",
            )
            db.add(app_row)
            db.commit()
            approval_id = app_row.id
        finally:
            db.close()

        with patch("app.services.approval_service.execute_mock_tool") as exec_mock:
            resp = self.client.post(f"/api/approvals/{approval_id}/approve")
            self.assertEqual(resp.status_code, 403)
            exec_mock.assert_not_called()

    def test_06_double_and_concurrent_approval_executes_at_most_once(self) -> None:
        self._create_pending_via_ai("team@external.com")
        approval_id = self._latest_approval_id()

        exec_counter = {"count": 0}
        real_exec = __import__("app.security.mock_executor", fromlist=["execute_mock_tool"]).execute_mock_tool

        def counting_exec(*args, **kwargs):
            exec_counter["count"] += 1
            return real_exec(*args, **kwargs)

        with patch("app.services.approval_service.execute_mock_tool", side_effect=counting_exec):
            def call_approve():
                return self.client.post(f"/api/approvals/{approval_id}/approve")

            with ThreadPoolExecutor(max_workers=2) as pool:
                f1 = pool.submit(call_approve)
                f2 = pool.submit(call_approve)
                r1, r2 = f1.result(), f2.result()

            # Sequential retry must also be rejected
            r3 = self.client.post(f"/api/approvals/{approval_id}/approve")

        statuses = sorted([r1.status_code, r2.status_code])
        self.assertEqual(statuses, [200, 409])
        self.assertEqual(r3.status_code, 409)
        self.assertEqual(exec_counter["count"], 1)

    def test_07_approve_already_rejected_request_fails(self) -> None:
        self._create_pending_via_ai()
        approval_id = self._latest_approval_id()
        self.client.post(f"/api/approvals/{approval_id}/reject", json={"comment": "No"})

        with patch("app.services.approval_service.execute_mock_tool") as exec_mock:
            resp = self.client.post(f"/api/approvals/{approval_id}/approve")
            self.assertEqual(resp.status_code, 409)
            exec_mock.assert_not_called()

    def test_08_approve_expired_request_rejected(self) -> None:
        self._create_pending_via_ai()
        approval_id = self._latest_approval_id()

        db = self.TestingSessionLocal()
        try:
            app_row = db.get(Approval, approval_id)
            app_row.expires_at = datetime.now(timezone.utc) - timedelta(minutes=5)
            db.commit()
        finally:
            db.close()

        with patch("app.services.approval_service.execute_mock_tool") as exec_mock:
            resp = self.client.post(f"/api/approvals/{approval_id}/approve")
            self.assertEqual(resp.status_code, 409)
            self.assertIn("expired", resp.json()["detail"].lower())
            exec_mock.assert_not_called()

        detail_resp = self.client.get(f"/api/approvals/{approval_id}")
        self.assertEqual(detail_resp.json()["status"], "EXPIRED")

    def test_09_policy_change_to_block_after_request_blocks_approval(self) -> None:
        self._create_pending_via_ai("partner@external.com")
        approval_id = self._latest_approval_id()

        db = self.TestingSessionLocal()
        try:
            db.add(
                Policy(
                    name="emergency_block_send_email",
                    category="Advanced",
                    description="Block all email sending",
                    is_enabled=True,
                    configuration_json={"action": "BLOCK", "tool_name": "send_email"},
                )
            )
            db.commit()
        finally:
            db.close()

        with patch("app.services.approval_service.execute_mock_tool") as exec_mock:
            resp = self.client.post(f"/api/approvals/{approval_id}/approve")
            self.assertEqual(resp.status_code, 403)
            self.assertIn("revalidation", resp.json()["detail"].lower())
            exec_mock.assert_not_called()

        detail = self.client.get(f"/api/approvals/{approval_id}").json()
        self.assertEqual(detail["status"], "REJECTED")

    def test_10_executor_failure_recorded_safely(self) -> None:
        self._create_pending_via_ai()
        approval_id = self._latest_approval_id()

        failed_result = MockExecutionResult(
            executed=False,
            status="FAILED",
            output=None,
            message="Mock mail relay offline.",
        )
        with patch("app.services.approval_service.execute_mock_tool", return_value=failed_result):
            resp = self.client.post(f"/api/approvals/{approval_id}/approve")

        self.assertEqual(resp.status_code, 200)
        approval = resp.json()["approval"]
        self.assertEqual(approval["status"], "EXECUTION_FAILED")
        self.assertEqual(approval["execution_status"], "FAILED")
        self.assertEqual(approval["execution_error"], "Mock mail relay offline.")
        self.assertIsNone(approval["execution_result"])

    def test_11_rejection_comment_persisted(self) -> None:
        self._create_pending_via_ai()
        approval_id = self._latest_approval_id()

        resp = self.client.post(
            f"/api/approvals/{approval_id}/reject",
            json={"comment": "Sensitive recipient domain not whitelisted"},
        )
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(
            resp.json()["approval"]["reviewer_comment"],
            "Sensitive recipient domain not whitelisted",
        )

    def test_12_audit_trail_integration_and_history_endpoint(self) -> None:
        self._create_pending_via_ai()
        approval_id = self._latest_approval_id()

        self.client.get(f"/api/approvals/{approval_id}")
        self.client.post(f"/api/approvals/{approval_id}/approve", json={"comment": "Approved"})

        hist_resp = self.client.get(f"/api/approvals/{approval_id}/history")
        self.assertEqual(hist_resp.status_code, 200)
        event_types = [ev["event_type"] for ev in hist_resp.json()["events"]]

        for expected_event in (
            "SECURITY_DECISION_APPROVAL_REQUIRED",
            "APPROVAL_REQUESTED",
            "APPROVAL_VIEWED",
            "APPROVAL_GRANTED",
            "SECURITY_REVALIDATION_PASSED",
            "EXECUTION_STARTED",
            "EXECUTION_SUCCEEDED",
        ):
            self.assertIn(expected_event, event_types)


if __name__ == "__main__":
    unittest.main()

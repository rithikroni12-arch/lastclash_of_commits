import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker

from app.database import Base, get_db
from app.main import app
from app.models import Approval, Policy
from app.routes.ai import seed_default_workspace
from app.security.policy_engine import seed_default_policies


class SecurityPoliciesTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp_dir.name) / "test_phase7.db"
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
            seed_default_workspace(db)
        finally:
            db.close()

        def override_get_db():
            session = self.TestingSessionLocal()
            try:
                yield session
            finally:
                session.close()

        app.dependency_overrides[get_db] = override_get_db
        self.client = TestClient(app)

    def tearDown(self) -> None:
        app.dependency_overrides.clear()
        self.engine.dispose()
        self.tmp_dir.cleanup()

    def test_01_retrieve_all_existing_policies(self) -> None:
        resp = self.client.get("/api/policies")
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data["count"], 4)
        names = {p["name"] for p in data["policies"]}
        self.assertEqual(
            names,
            {
                "general_security_rules",
                "tool_permissions_default",
                "risk_thresholds_default",
                "advanced_security_defaults",
            },
        )

    def test_02_create_new_valid_policy(self) -> None:
        resp = self.client.post(
            "/api/policies",
            json={
                "name": "custom_block_search",
                "category": "Advanced",
                "description": "Block search_documents temporarily",
                "configuration_json": {"action": "BLOCK", "tool_name": "search_documents"},
                "is_enabled": True,
            },
        )
        self.assertEqual(resp.status_code, 200)
        created = resp.json()
        self.assertEqual(created["name"], "custom_block_search")

        # Duplicate name rejected
        dup = self.client.post(
            "/api/policies",
            json={
                "name": "custom_block_search",
                "category": "Advanced",
                "configuration_json": {},
            },
        )
        self.assertEqual(dup.status_code, 409)

    def test_03_update_policy_persists(self) -> None:
        policies = self.client.get("/api/policies").json()["policies"]
        target = policies[0]
        upd = self.client.put(
            f"/api/policies/{target['id']}",
            json={"description": "Updated Phase 7 description"},
        )
        self.assertEqual(upd.status_code, 200)
        fetched = self.client.get(f"/api/policies/{target['id']}").json()
        self.assertEqual(fetched["description"], "Updated Phase 7 description")

    def test_04_disable_and_reenable_policy(self) -> None:
        policies = self.client.get("/api/policies").json()["policies"]
        tp = next(p for p in policies if p["name"] == "tool_permissions_default")

        dis = self.client.patch(f"/api/policies/{tp['id']}/status", json={"is_enabled": False})
        self.assertEqual(dis.status_code, 200)
        self.assertFalse(dis.json()["is_enabled"])

        # With Tool Permissions disabled, engine must fail closed (BLOCK)
        sec_while_disabled = self.client.post(
            "/api/security/execute",
            json={"tool_name": "read_file", "arguments": {"path": "demo.txt"}, "source": "api"},
        ).json()
        self.assertEqual(sec_while_disabled["final_decision"], "BLOCK")

        en = self.client.patch(f"/api/policies/{tp['id']}/status", json={"is_enabled": True})
        self.assertEqual(en.status_code, 200)
        self.assertTrue(en.json()["is_enabled"])

    def test_05_change_read_file_to_block_enforced_by_engine(self) -> None:
        # Initially read_file demo.txt is ALLOWED
        before = self.client.post(
            "/api/security/execute",
            json={"tool_name": "read_file", "arguments": {"path": "demo.txt"}, "source": "api"},
        ).json()
        self.assertEqual(before["final_decision"], "ALLOW")

        # Change read_file permission to BLOCK
        upd = self.client.put(
            "/api/policies/tool-permissions",
            json={"tools": [{"tool_name": "read_file", "action": "BLOCK", "enabled": True}]},
        )
        self.assertEqual(upd.status_code, 200)

        after = self.client.post(
            "/api/security/execute",
            json={"tool_name": "read_file", "arguments": {"path": "demo.txt"}, "source": "api"},
        ).json()
        self.assertEqual(after["final_decision"], "BLOCK")
        self.assertFalse(after["execution"]["executed"])

    def test_06_send_email_require_approval_enters_approval_center(self) -> None:
        upd = self.client.put(
            "/api/policies/tool-permissions",
            json={"tools": [{"tool_name": "send_email", "action": "REQUIRE_APPROVAL", "enabled": True}]},
        )
        self.assertEqual(upd.status_code, 200)

        res = self.client.post(
            "/api/security/execute",
            json={
                "tool_name": "send_email",
                "arguments": {"to": "team@company.com", "subject": "Notice", "body": "Hello"},
                "source": "api",
            },
        ).json()
        self.assertEqual(res["final_decision"], "APPROVAL_REQUIRED")
        pending = self.client.get("/api/approvals", params={"status": "PENDING"}).json()
        self.assertEqual(pending["count"], 1)

    def test_07_delete_file_allow_still_enforces_mandatory_restrictions(self) -> None:
        upd = self.client.put(
            "/api/policies/tool-permissions",
            json={"tools": [{"tool_name": "delete_file", "action": "ALLOW", "enabled": True}]},
        )
        self.assertEqual(upd.status_code, 200)

        # Protected file must still be BLOCKed regardless of tool ALLOW
        res = self.client.post(
            "/api/security/execute",
            json={"tool_name": "delete_file", "arguments": {"path": "important.docx"}, "source": "api"},
        ).json()
        self.assertEqual(res["final_decision"], "BLOCK")
        self.assertFalse(res["execution"]["executed"])

    def test_08_critical_risk_threshold_reclassifies_scores(self) -> None:
        # Set critical threshold to 60 (high_max=59)
        upd = self.client.put(
            "/api/policies/risk-rules",
            json={
                "low_max": 25,
                "medium_max": 45,
                "high_max": 59,
                "low_behavior": "ALLOW_IF_PERMITTED",
                "medium_behavior": "FOLLOW_TOOL_PERMISSION",
                "high_behavior": "REQUIRE_APPROVAL",
                "critical_behavior": "BLOCK",
            },
        )
        self.assertEqual(upd.status_code, 200)

        # External send_email has score 65 -> now classified CRITICAL & BLOCKed
        res = self.client.post(
            "/api/security/execute",
            json={
                "tool_name": "send_email",
                "arguments": {"to": "partner@external.com", "subject": "Update", "body": "Notes"},
                "source": "api",
            },
        ).json()
        self.assertEqual(res["risk_assessment"]["risk_score"], 65)
        self.assertEqual(res["risk_assessment"]["risk_level"], "CRITICAL")
        self.assertEqual(res["final_decision"], "BLOCK")

    def test_09_invalid_thresholds_rejected(self) -> None:
        # Overlapping / disordered thresholds
        bad1 = self.client.put(
            "/api/policies/risk-rules",
            json={"low_max": 50, "medium_max": 40, "high_max": 80},
        )
        self.assertEqual(bad1.status_code, 422)

        # Out of 0..100 bounds
        bad2 = self.client.put(
            "/api/policies/risk-rules",
            json={"low_max": 20, "medium_max": 50, "high_max": 100},
        )
        self.assertEqual(bad2.status_code, 422)

        # Disabling mandatory control rejected
        bad3 = self.client.put(
            "/api/policies/settings",
            json={"default_unknown_action": "ALLOW", "fail_closed": False},
        )
        self.assertEqual(bad3.status_code, 422)

    def test_10_unknown_tool_blocked_in_policies_and_engine(self) -> None:
        bad_reg = self.client.put(
            "/api/policies/tool-permissions",
            json={"tools": [{"tool_name": "execute_shell", "action": "ALLOW", "enabled": True}]},
        )
        self.assertEqual(bad_reg.status_code, 422)

        exec_res = self.client.post(
            "/api/security/execute",
            json={"tool_name": "execute_shell", "arguments": {"cmd": "ls"}, "source": "api"},
        ).json()
        self.assertEqual(exec_res["final_decision"], "BLOCK")

    def test_11_policy_update_recorded_in_audit_trail(self) -> None:
        self.client.put(
            "/api/policies/tool-permissions",
            json={"tools": [{"tool_name": "read_file", "action": "BLOCK", "enabled": True}]},
        )
        hist = self.client.get("/api/policies/history").json()
        self.assertGreaterEqual(hist["count"], 1)
        self.assertEqual(hist["events"][0]["event_type"], "TOOL_PERMISSION_CHANGED")

        audit = self.client.get("/api/audit/events", params={"category": "SYSTEM"}).json()
        self.assertTrue(any(e["event_type"] == "TOOL_PERMISSION_CHANGED" for e in audit["events"]))

    def test_12_policy_change_after_approval_request_revalidated(self) -> None:
        # Create pending approval for send_email
        self.client.post(
            "/api/security/execute",
            json={
                "tool_name": "send_email",
                "arguments": {"to": "partner@external.com", "subject": "Report", "body": "Hi"},
                "source": "api",
            },
        )
        db = self.TestingSessionLocal()
        try:
            approval_id = db.query(Approval).first().id
        finally:
            db.close()

        # Now change send_email permission to BLOCK
        self.client.put(
            "/api/policies/tool-permissions",
            json={"tools": [{"tool_name": "send_email", "action": "BLOCK", "enabled": True}]},
        )

        # Approving must fail revalidation and never execute
        with patch("app.services.approval_service.execute_mock_tool") as exec_mock:
            app_resp = self.client.post(f"/api/approvals/{approval_id}/approve")
            self.assertEqual(app_resp.status_code, 403)
            exec_mock.assert_not_called()

    def test_13_policy_evaluation_failure_fails_closed(self) -> None:
        with patch("app.security.pipeline.evaluate_policies", side_effect=RuntimeError("DB read error")):
            resp = self.client.post(
                "/api/security/execute",
                json={"tool_name": "read_file", "arguments": {"path": "demo.txt"}, "source": "api"},
            )
        # System fails closed: returns BLOCK and never executes
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data["final_decision"], "BLOCK")
        self.assertFalse(data["execution"]["executed"])

    def test_14_saved_policies_persist_across_engine_restart(self) -> None:
        self.client.put(
            "/api/policies/tool-permissions",
            json={"tools": [{"tool_name": "list_files", "action": "BLOCK", "enabled": True}]},
        )
        # Simulate restart by disposing engine and rebinding a fresh engine to the same SQLite file
        app.dependency_overrides.clear()
        self.engine.dispose()

        restarted_engine = create_engine(
            f"sqlite:///{self.db_path.as_posix()}",
            connect_args={"check_same_thread": False},
        )
        RestartSession = sessionmaker(autocommit=False, autoflush=False, bind=restarted_engine)

        def override_restarted():
            s = RestartSession()
            try:
                yield s
            finally:
                s.close()

        app.dependency_overrides[get_db] = override_restarted
        restarted_client = TestClient(app)
        try:
            perms = restarted_client.get("/api/policies/tool-permissions").json()["tools"]
            list_files_rule = next(t for t in perms if t["tool_name"] == "list_files")
            self.assertEqual(list_files_rule["action"], "BLOCK")
        finally:
            app.dependency_overrides.clear()
            restarted_engine.dispose()


if __name__ == "__main__":
    unittest.main()

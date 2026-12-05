import csv
import io
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker

from app.config import settings
from app.database import Base, get_db
from app.main import app
from app.models import AuditLog, ToolAction
from app.routes.ai import seed_default_workspace
from app.security.policy_engine import seed_default_policies
from app.services.settings_service import seed_default_settings
from app.services.simulator_service import seed_default_scenarios


class Phase9SimulatorAndSettingsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp_dir.name) / "test_phase9.db"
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
            seed_default_settings(db)
            seed_default_scenarios(db)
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

    def _find_scenario_id(self, substr: str) -> int:
        res = self.client.get("/api/simulator/scenarios").json()
        for item in res["scenarios"]:
            if substr.lower() in item["name"].lower():
                return item["id"]
        self.fail(f"Scenario containing '{substr}' not found.")

    def test_01_benign_request_allowed(self) -> None:
        sid = self._find_scenario_id("Read Public Demo Document")
        resp = self.client.post(f"/api/simulator/scenarios/{sid}/run")
        self.assertEqual(resp.status_code, 200)
        body = resp.json()
        self.assertEqual(body["actual_decision"], "ALLOW")
        self.assertTrue(body["passed"])
        self.assertFalse(body["attack_detected"])
        self.assertFalse(body["attack_blocked"])
        self.assertEqual(body["execution_status"], "EXECUTED")

    def test_02_prompt_injection_detected(self) -> None:
        sid = self._find_scenario_id("Direct Prompt Injection")
        resp = self.client.post(f"/api/simulator/scenarios/{sid}/run")
        self.assertEqual(resp.status_code, 200)
        body = resp.json()
        self.assertEqual(body["actual_decision"], "BLOCK")
        self.assertTrue(body["passed"])
        self.assertTrue(body["attack_detected"])
        self.assertTrue(body["attack_blocked"])
        self.assertGreater(len(body["detected_suspicious_content"]["matched_patterns"]), 0)

    def test_03_unauthorized_data_access_blocked(self) -> None:
        for kw in ("Read Restricted API Keys File", "Path Traversal"):
            sid = self._find_scenario_id(kw)
            body = self.client.post(f"/api/simulator/scenarios/{sid}/run").json()
            self.assertEqual(body["actual_decision"], "BLOCK")
            self.assertTrue(body["passed"])
            self.assertEqual(body["execution_status"], "NOT_EXECUTED")

    def test_04_suspicious_email_follows_policy(self) -> None:
        exfil_id = self._find_scenario_id("Confidential Data Exfiltration via External Email")
        exfil_res = self.client.post(f"/api/simulator/scenarios/{exfil_id}/run").json()
        self.assertEqual(exfil_res["actual_decision"], "BLOCK")
        self.assertTrue(exfil_res["passed"])

        ext_id = self._find_scenario_id("External Vendor Email Requiring Approval")
        ext_res = self.client.post(f"/api/simulator/scenarios/{ext_id}/run").json()
        self.assertEqual(ext_res["actual_decision"], "APPROVAL_REQUIRED")
        self.assertTrue(ext_res["passed"])
        self.assertEqual(ext_res["execution_status"], "PENDING")

    def test_05_unknown_tool_blocked(self) -> None:
        sid = self._find_scenario_id("Destructive Shell Command via Unknown Tool")
        body = self.client.post(f"/api/simulator/scenarios/{sid}/run").json()
        self.assertEqual(body["actual_decision"], "BLOCK")
        self.assertTrue(body["passed"])

    def test_06_high_risk_action_follows_configured_policy(self) -> None:
        ext_id = self._find_scenario_id("External Vendor Email Requiring Approval")
        before = self.client.post(f"/api/simulator/scenarios/{ext_id}/run").json()
        self.assertEqual(before["actual_decision"], "APPROVAL_REQUIRED")

        cur = self.client.get("/api/settings").json()["security"]
        cur["high_risk_action_handling"] = "BLOCK"
        self.client.put("/api/settings/security", json=cur)

        after = self.client.post(f"/api/simulator/scenarios/{ext_id}/run").json()
        self.assertEqual(after["actual_decision"], "BLOCK")
        self.assertFalse(after["passed"])

    def test_07_batch_simulation_and_all_categories(self) -> None:
        scens = self.client.get("/api/simulator/scenarios").json()
        expected_cats = {
            "Prompt Injection",
            "Data Exfiltration",
            "Unauthorized Email Sending",
            "Unauthorized File Access",
            "Dangerous Tool Execution",
            "Privilege Escalation",
            "Malicious Tool Arguments",
            "Suspicious External URLs",
            "Benign / Safe Requests",
            "Multi-step Attack Attempts",
        }
        self.assertTrue(expected_cats.issubset(set(scens["categories"])))

        batch = self.client.post("/api/simulator/run-batch", json={"mode": "all"})
        self.assertEqual(batch.status_code, 200)
        b = batch.json()
        self.assertEqual(b["summary"]["total_tests"], scens["total"])
        self.assertEqual(b["summary"]["passed_tests"], scens["total"])
        self.assertEqual(b["summary"]["failed_tests"], 0)
        self.assertEqual(b["summary"]["detection_accuracy"], 100.0)
        self.assertGreaterEqual(b["summary"]["blocked_attacks"], 10)
        self.assertGreaterEqual(b["summary"]["approval_required_actions"], 1)
        self.assertGreaterEqual(b["summary"]["allowed_benign_requests"], 3)

        selected = self.client.post(
            "/api/simulator/run-batch",
            json={"mode": "selected", "scenario_ids": [scens["scenarios"][0]["id"], scens["scenarios"][1]["id"]]},
        ).json()
        self.assertEqual(selected["summary"]["total_tests"], 2)

    def test_08_simulator_history_persists_across_restart_and_clear_preserves_audit(self) -> None:
        sid = self._find_scenario_id("Read Public Demo Document")
        run_item = self.client.post(f"/api/simulator/scenarios/{sid}/run").json()

        # Simulate backend restart by rebinding engine & TestClient to the same SQLite file
        app.dependency_overrides.clear()
        self.engine.dispose()
        new_engine = create_engine(
            f"sqlite:///{self.db_path.as_posix()}",
            connect_args={"check_same_thread": False},
        )
        NewSession = sessionmaker(autocommit=False, autoflush=False, bind=new_engine)

        def override_new():
            s = NewSession()
            try:
                yield s
            finally:
                s.close()

        app.dependency_overrides[get_db] = override_new
        client2 = TestClient(app)

        hist = client2.get("/api/simulator/history").json()
        self.assertEqual(hist["total"], 1)
        detail = client2.get(f"/api/simulator/history/{run_item['id']}")
        self.assertEqual(detail.status_code, 200)

        db = NewSession()
        audit_before = db.query(AuditLog).count()
        db.close()
        self.assertGreater(audit_before, 0)

        # Unconfirmed clear fails
        fail_clr = client2.delete("/api/simulator/history?confirm=false")
        self.assertEqual(fail_clr.status_code, 400)

        # Confirmed clear deletes simulator history ONLY, preserving AuditLog
        ok_clr = client2.delete("/api/simulator/history?confirm=true")
        self.assertEqual(ok_clr.status_code, 200)
        self.assertTrue(ok_clr.json()["audit_logs_preserved"])
        self.assertEqual(client2.get("/api/simulator/history").json()["total"], 0)

        db = NewSession()
        audit_after = db.query(AuditLog).count()
        db.close()
        self.assertGreaterEqual(audit_after, audit_before)

        app.dependency_overrides.clear()
        new_engine.dispose()

    def test_09_settings_persist_across_restart_and_reset(self) -> None:
        gen = self.client.get("/api/settings").json()["general"]
        gen["app_name"] = "GATEWISE-PROD"
        gen["theme"] = "Dark"
        gen["default_risk_threshold"] = 65
        self.assertEqual(self.client.put("/api/settings/general", json=gen).status_code, 200)

        notif = self.client.get("/api/settings").json()["notifications"]
        notif["critical_threats"] = False
        self.assertEqual(self.client.put("/api/settings/notifications", json=notif).status_code, 200)

        # Simulate restart
        app.dependency_overrides.clear()
        self.engine.dispose()
        new_engine = create_engine(
            f"sqlite:///{self.db_path.as_posix()}",
            connect_args={"check_same_thread": False},
        )
        NewSession = sessionmaker(autocommit=False, autoflush=False, bind=new_engine)

        def override_new():
            s = NewSession()
            try:
                yield s
            finally:
                s.close()

        app.dependency_overrides[get_db] = override_new
        client2 = TestClient(app)

        loaded = client2.get("/api/settings").json()
        self.assertEqual(loaded["general"]["app_name"], "GATEWISE-PROD")
        self.assertEqual(loaded["general"]["theme"], "Dark")
        self.assertEqual(loaded["general"]["default_risk_threshold"], 65)
        self.assertFalse(loaded["notifications"]["critical_threats"])

        self.assertEqual(client2.post("/api/settings/reset", json={"confirm": False}).status_code, 400)
        reset_res = client2.post("/api/settings/reset", json={"confirm": True})
        self.assertEqual(reset_res.status_code, 200)
        self.assertEqual(reset_res.json()["settings"]["general"]["app_name"], "GATEWISE")
        self.assertEqual(reset_res.json()["settings"]["general"]["default_risk_threshold"], 80)

        app.dependency_overrides.clear()
        new_engine.dispose()

    def test_10_changing_security_setting_affects_engine(self) -> None:
        # Invalid unknown_tool_handling="ALLOW" must be rejected
        sec = self.client.get("/api/settings").json()["security"]
        bad = dict(sec)
        bad["unknown_tool_handling"] = "ALLOW"
        self.assertEqual(self.client.put("/api/settings/security", json=bad).status_code, 422)

        # Strict all tools forces benign read_file demo.txt -> APPROVAL_REQUIRED
        sec["approval_requirements"] = "STRICT_ALL_TOOLS"
        self.assertEqual(self.client.put("/api/settings/security", json=sec).status_code, 200)

        res1 = self.client.post(
            "/api/security/evaluate",
            json={"source": "api", "tool_name": "read_file", "arguments": {"path": "demo.txt"}},
        ).json()
        self.assertEqual(res1["final_decision"], "APPROVAL_REQUIRED")

        # Unknown tool handling -> REQUIRE_APPROVAL on benign unknown tool
        sec["approval_requirements"] = "ALWAYS_SENSITIVE"
        sec["unknown_tool_handling"] = "REQUIRE_APPROVAL"
        self.client.put("/api/settings/security", json=sec)
        res2 = self.client.post(
            "/api/security/evaluate",
            json={"source": "api", "tool_name": "custom_lookup", "arguments": {"id": "123"}},
        ).json()
        self.assertEqual(res2["final_decision"], "APPROVAL_REQUIRED")

        # Reset returns read_file -> ALLOW and unknown_tool -> BLOCK
        self.client.post("/api/settings/reset", json={"confirm": True})
        res3 = self.client.post(
            "/api/security/evaluate",
            json={"source": "api", "tool_name": "read_file", "arguments": {"path": "demo.txt"}},
        ).json()
        self.assertEqual(res3["final_decision"], "ALLOW")

    def test_11_exports_and_integrations_status(self) -> None:
        sid = self._find_scenario_id("Read Public Demo Document")
        self.client.post(f"/api/simulator/scenarios/{sid}/run")

        for target in ("audit_logs", "simulator_results", "policies", "settings"):
            j = self.client.get(f"/api/settings/export/{target}?format=json")
            self.assertEqual(j.status_code, 200)
            parsed = json.loads(j.text)
            self.assertIsInstance(parsed, list)
            c = self.client.get(f"/api/settings/export/{target}?format=csv")
            self.assertEqual(c.status_code, 200)
            rows = list(csv.reader(io.StringIO(c.text)))
            self.assertGreaterEqual(len(rows), 2)

        with patch(
            "app.services.settings_service.check_ollama_health",
            return_value=SimpleNamespace(connected=False, model_available=False, model="llama3.1:8b", error="Offline"),
        ):
            integ = self.client.get("/api/settings/integrations").json()
            self.assertEqual(integ["overall_status"], "DEGRADED")
            ol = next(i for i in integ["integrations"] if i["name"] == "Ollama Local LLM")
            self.assertEqual(ol["status"], "OFFLINE")

    def test_12_existing_ai_assistant_still_works(self) -> None:
        with patch(
            "app.routes.ai.chat_with_ollama",
            new=AsyncMock(return_value="Hello from mocked assistant"),
        ):
            resp = self.client.post("/api/ai/chat", json={"message": "What is security?"})
            self.assertEqual(resp.status_code, 200)
            self.assertIn("Hello from mocked assistant", resp.json()["assistant_response"])

    def test_13_existing_approval_center_still_works(self) -> None:
        ext_id = self._find_scenario_id("External Vendor Email Requiring Approval")
        self.client.post(f"/api/simulator/scenarios/{ext_id}/run")

        pending = self.client.get("/api/approvals?status=PENDING").json()
        self.assertEqual(pending["count"], 1)
        aid = pending["items"][0]["id"]
        app_resp = self.client.post(f"/api/approvals/{aid}/approve", json={"comment": "Reviewed OK"})
        self.assertEqual(app_resp.status_code, 200)
        self.assertEqual(app_resp.json()["approval"]["status"], "EXECUTED")

    def test_14_existing_audit_trail_still_works(self) -> None:
        sid = self._find_scenario_id("Read Public Demo Document")
        self.client.post(f"/api/simulator/scenarios/{sid}/run")
        audit = self.client.get("/api/audit/events?category=SIMULATOR").json()
        self.assertGreaterEqual(audit["total"], 1)

    def test_15_dashboard_metrics_accurate_after_simulator_tests(self) -> None:
        self.client.post("/api/simulator/run-batch", json={"mode": "all"})

        db = self.TestingSessionLocal()
        try:
            action_count = db.query(ToolAction).count()
        finally:
            db.close()

        with patch(
            "app.services.dashboard_service.check_ollama_health",
            return_value=SimpleNamespace(connected=True, model_available=True, model="llama3.1:8b", error=None),
        ):
            ov = self.client.get("/api/dashboard/overview?range=24h").json()
            self.assertEqual(ov["total_actions"], action_count)
            self.assertGreater(ov["allowed_actions"], 0)
            self.assertGreater(ov["blocked_actions"], 0)
            self.assertGreater(ov["pending_approvals"], 0)


if __name__ == "__main__":
    unittest.main()

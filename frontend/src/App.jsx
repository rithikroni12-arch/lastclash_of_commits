import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import Layout from "./components/Layout";
import Dashboard from "./pages/Dashboard";
import AIAssistant from "./pages/AIAssistant";
import ApprovalCenter from "./pages/ApprovalCenter";
import AuditTrail from "./pages/AuditTrail";
import SecurityPolicies from "./pages/SecurityPolicies";
import AttackSimulator from "./pages/AttackSimulator";
import DocumentScanner from "./pages/DocumentScanner";
import Honeytrap from "./pages/Honeytrap";
import Incidents from "./pages/Incidents";
import Settings from "./pages/Settings";

export default function App() {
  return (
    <BrowserRouter>
      <Routes>
        <Route element={<Layout />}>
          <Route index element={<Navigate to="/dashboard" replace />} />
          <Route path="/dashboard" element={<Dashboard />} />
          <Route path="/assistant" element={<AIAssistant />} />
          <Route path="/approvals" element={<ApprovalCenter />} />
          <Route path="/approvals/:approvalIdParam" element={<ApprovalCenter />} />
          <Route path="/audit" element={<AuditTrail />} />
          <Route path="/policies" element={<SecurityPolicies />} />
          <Route path="/simulator" element={<AttackSimulator />} />
          <Route path="/scanner" element={<DocumentScanner />} />
          <Route path="/honeytrap" element={<Honeytrap />} />
          <Route path="/incidents" element={<Incidents />} />
          <Route path="/settings" element={<Settings />} />
          <Route path="*" element={<Navigate to="/dashboard" replace />} />
        </Route>
      </Routes>
    </BrowserRouter>
  );
}

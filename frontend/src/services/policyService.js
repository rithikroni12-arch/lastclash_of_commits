import api from "./api";

export async function fetchPolicies() {
  const response = await api.get("/policies");
  return response.data;
}

export async function createPolicy(payload) {
  const response = await api.post("/policies", payload);
  return response.data;
}

export async function updatePolicyStatus(policyId, isEnabled) {
  const response = await api.patch(`/policies/${policyId}/status`, {
    is_enabled: isEnabled,
  });
  return response.data;
}

export async function deletePolicy(policyId) {
  const response = await api.delete(`/policies/${policyId}`, {
    params: { confirm: true },
  });
  return response.data;
}

export async function fetchGlobalSecuritySettings() {
  const response = await api.get("/policies/settings");
  return response.data;
}

export async function saveGlobalSecuritySettings(payload) {
  const response = await api.put("/policies/settings", payload);
  return response.data;
}

export async function fetchToolPermissions() {
  const response = await api.get("/policies/tool-permissions");
  return response.data;
}

export async function saveToolPermissions(tools) {
  const response = await api.put("/policies/tool-permissions", { tools });
  return response.data;
}

export async function fetchRiskRules() {
  const response = await api.get("/policies/risk-rules");
  return response.data;
}

export async function saveRiskRules(payload) {
  const response = await api.put("/policies/risk-rules", payload);
  return response.data;
}

export async function fetchPolicyHistory(limit = 30) {
  const response = await api.get("/policies/history", { params: { limit } });
  return response.data;
}

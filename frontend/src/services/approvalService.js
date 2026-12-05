import api from "./api";

export async function fetchApprovals({ status, riskLevel, search, limit = 50, offset = 0 } = {}) {
  const params = { limit, offset };
  if (status && status !== "ALL") params.status = status;
  if (riskLevel && riskLevel !== "ALL") params.risk_level = riskLevel;
  if (search && search.trim()) params.search = search.trim();

  const response = await api.get("/approvals", { params });
  return response.data;
}

export async function fetchApprovalStats() {
  const response = await api.get("/approvals/stats");
  return response.data;
}

export async function fetchApprovalDetail(approvalId) {
  const response = await api.get(`/approvals/${approvalId}`);
  return response.data;
}

export async function fetchApprovalHistory(approvalId) {
  const response = await api.get(`/approvals/${approvalId}/history`);
  return response.data;
}

export async function approveRequest(approvalId, comment) {
  const response = await api.post(`/approvals/${approvalId}/approve`, {
    comment: comment || null,
  });
  return response.data;
}

export async function approveAndSendRequest(approvalId, comment) {
  const response = await api.post(`/approvals/${approvalId}/approve-and-send`, {
    comment: comment || null,
  });
  return response.data;
}

export async function rejectRequest(approvalId, comment) {
  const response = await api.post(`/approvals/${approvalId}/reject`, {
    comment: comment || null,
  });
  return response.data;
}

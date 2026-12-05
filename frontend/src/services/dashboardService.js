import api from "./api";

export async function fetchDashboardOverview(range = "24h") {
  const { data } = await api.get("/dashboard/overview", { params: { range } });
  return data;
}

export async function fetchDashboardActivity(range = "24h") {
  const { data } = await api.get("/dashboard/activity", { params: { range } });
  return data;
}

export async function fetchDashboardThreats(range = "24h", limit = 8) {
  const { data } = await api.get("/dashboard/threats", { params: { range, limit } });
  return data;
}

export async function fetchDashboardToolUsage(range = "24h") {
  const { data } = await api.get("/dashboard/tool-usage", { params: { range } });
  return data;
}

export async function fetchDashboardRecentActivity(limit = 12) {
  const { data } = await api.get("/dashboard/recent-activity", { params: { limit } });
  return data;
}

export async function fetchDashboardHealth() {
  const { data } = await api.get("/dashboard/health");
  return data;
}

export async function fetchDashboardApprovals() {
  const { data } = await api.get("/dashboard/approvals");
  return data;
}

export async function fetchDashboardDecisions(range = "24h") {
  const { data } = await api.get("/dashboard/decisions", { params: { range } });
  return data;
}

export async function fetchAllDashboardData(range = "24h") {
  const [
    overview,
    activity,
    decisions,
    threats,
    toolUsage,
    recentActivity,
    approvals,
    health,
  ] = await Promise.all([
    fetchDashboardOverview(range),
    fetchDashboardActivity(range),
    fetchDashboardDecisions(range),
    fetchDashboardThreats(range, 8),
    fetchDashboardToolUsage(range),
    fetchDashboardRecentActivity(12),
    fetchDashboardApprovals(),
    fetchDashboardHealth(),
  ]);

  return {
    overview,
    activity,
    decisions,
    threats,
    toolUsage,
    recentActivity,
    approvals,
    health,
  };
}

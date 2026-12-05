import api from "./api";

function buildAuditParams({
  search,
  category,
  severity,
  decision,
  dateRange,
  startDate,
  endDate,
  sortBy = "created_at",
  sortOrder = "desc",
  limit = 15,
  offset = 0,
} = {}) {
  const params = { sort_by: sortBy, sort_order: sortOrder, limit, offset };
  if (search && search.trim()) params.search = search.trim();
  if (category && category !== "ALL") params.category = category;
  if (severity && severity !== "ALL") params.severity = severity;
  if (decision && decision !== "ALL") params.decision = decision;
  if (dateRange) params.date_range = dateRange;
  if (dateRange === "custom") {
    if (startDate) params.start_date = startDate;
    if (endDate) params.end_date = endDate;
  }
  return params;
}

export async function fetchAuditEvents(filters = {}) {
  const response = await api.get("/audit/events", {
    params: buildAuditParams(filters),
  });
  return response.data;
}

export async function fetchAuditSessions(filters = {}) {
  const params = buildAuditParams(filters);
  delete params.sort_by;
  delete params.sort_order;
  const response = await api.get("/audit/sessions", { params });
  return response.data;
}

export async function fetchAuditStats() {
  const response = await api.get("/audit/stats");
  return response.data;
}

export async function fetchAuditEventDetail(eventId) {
  const response = await api.get(`/audit/events/${encodeURIComponent(eventId)}`);
  return response.data;
}

export async function fetchRelatedAuditEvents(eventId) {
  const response = await api.get(`/audit/events/${encodeURIComponent(eventId)}/related`);
  return response.data;
}

export async function downloadAuditCsv(filters = {}) {
  const params = buildAuditParams(filters);
  delete params.limit;
  delete params.offset;
  delete params.sort_by;
  delete params.sort_order;

  const response = await api.get("/audit/export", {
    params,
    responseType: "blob",
  });
  return response.data;
}

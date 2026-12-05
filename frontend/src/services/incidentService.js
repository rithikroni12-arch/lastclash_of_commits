import api from "./api";

export async function fetchIncidentsOverview() {
  const response = await api.get("/incidents/overview");
  return response.data;
}

export async function fetchIncidents({
  severity,
  status,
  sourceType,
  dateRange,
  search,
  limit = 20,
  offset = 0,
} = {}) {
  const params = { limit, offset };
  if (severity && severity !== "ALL") params.severity = severity;
  if (status && status !== "ALL") params.status = status;
  if (sourceType && sourceType !== "ALL") params.source_type = sourceType;
  if (dateRange && dateRange !== "all") params.date_range = dateRange;
  if (search && search.trim()) params.search = search.trim();

  const response = await api.get("/incidents", { params });
  return response.data;
}

export async function fetchIncidentDetail(incidentIdOrRef) {
  const response = await api.get(
    `/incidents/${encodeURIComponent(incidentIdOrRef)}`
  );
  return response.data;
}

export async function fetchIncidentTimeline(incidentIdOrRef) {
  const response = await api.get(
    `/incidents/${encodeURIComponent(incidentIdOrRef)}/timeline`
  );
  return response.data;
}

export async function fetchIncidentAttackChain(incidentIdOrRef) {
  const response = await api.get(
    `/incidents/${encodeURIComponent(incidentIdOrRef)}/attack-chain`
  );
  return response.data;
}

export async function updateIncidentStatus(incidentIdOrRef, payload) {
  const response = await api.patch(
    `/incidents/${encodeURIComponent(incidentIdOrRef)}/status`,
    payload
  );
  return response.data;
}

export async function rebuildAttackChainIncidents() {
  const response = await api.post("/incidents/rebuild");
  return response.data;
}

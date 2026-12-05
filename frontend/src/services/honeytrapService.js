import api from "./api";

export async function fetchHoneytrapOverview() {
  const response = await api.get("/honeytrap/overview");
  return response.data;
}

export async function fetchControlledMockResources() {
  const response = await api.get("/honeytrap/resources");
  return response.data;
}

export async function fetchHoneytokens(includeRevoked = true) {
  const response = await api.get("/honeytrap/tokens", {
    params: { include_revoked: includeRevoked },
  });
  return response.data;
}

export async function generateHoneytoken(payload) {
  const response = await api.post("/honeytrap/tokens", payload);
  return response.data;
}

export async function updateHoneytokenStatus(tokenIdOrUid, isActive) {
  const response = await api.patch(
    `/honeytrap/tokens/${encodeURIComponent(tokenIdOrUid)}/status`,
    { is_active: Boolean(isActive) }
  );
  return response.data;
}

export async function revokeHoneytoken(tokenIdOrUid) {
  const response = await api.post(
    `/honeytrap/tokens/${encodeURIComponent(tokenIdOrUid)}/revoke`
  );
  return response.data;
}

export async function placeHoneytoken(tokenIdOrUid, payload) {
  const response = await api.post(
    `/honeytrap/tokens/${encodeURIComponent(tokenIdOrUid)}/place`,
    payload
  );
  return response.data;
}

export async function removeHoneytokenPlacement(placementId) {
  const response = await api.delete(
    `/honeytrap/placements/${encodeURIComponent(placementId)}`
  );
  return response.data;
}

export async function fetchHoneytrapIncidents({
  severity,
  dateRange,
  tokenUid,
  tool,
  search,
  limit = 20,
  offset = 0,
} = {}) {
  const params = { limit, offset };
  if (severity && severity !== "ALL") params.severity = severity;
  if (dateRange && dateRange !== "all") params.date_range = dateRange;
  if (tokenUid && tokenUid !== "ALL") params.token_uid = tokenUid;
  if (tool && tool !== "ALL") params.tool = tool;
  if (search && search.trim()) params.search = search.trim();

  const response = await api.get("/honeytrap/incidents", { params });
  return response.data;
}

export async function fetchHoneytrapIncidentDetail(incidentIdOrUid) {
  const response = await api.get(
    `/honeytrap/incidents/${encodeURIComponent(incidentIdOrUid)}`
  );
  return response.data;
}

export async function updateHoneytrapIncident(incidentIdOrUid, payload) {
  const response = await api.patch(
    `/honeytrap/incidents/${encodeURIComponent(incidentIdOrUid)}`,
    payload
  );
  return response.data;
}

export async function fetchHoneytrapIncidentTimeline(incidentIdOrUid) {
  const response = await api.get(
    `/honeytrap/incidents/${encodeURIComponent(incidentIdOrUid)}/timeline`
  );
  return response.data;
}

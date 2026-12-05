import api from "./api";

export async function fetchEmailProviderConfig() {
  const response = await api.get("/email/config");
  return response.data;
}

export async function submitEmailSendRequest(payload) {
  const response = await api.post("/email/send-request", payload);
  return response.data;
}

export async function fetchEmailExecutions(status = "ALL", limit = 50, offset = 0) {
  const params = { limit, offset };
  if (status && status !== "ALL") params.status = status;
  const response = await api.get("/email/executions", { params });
  return response.data;
}

export async function fetchEmailExecutionDetail(executionIdOrUid) {
  const response = await api.get(
    `/email/executions/${encodeURIComponent(executionIdOrUid)}`
  );
  return response.data;
}

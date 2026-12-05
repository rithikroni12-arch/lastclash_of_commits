import api from "./api";

export async function fetchSimulatorScenarios(category = "ALL") {
  const params = {};
  if (category && category !== "ALL") {
    params.category = category;
  }
  const { data } = await api.get("/simulator/scenarios", { params });
  return data;
}

export async function runSimulatorScenario(scenarioId) {
  const { data } = await api.post(`/simulator/scenarios/${scenarioId}/run`);
  return data;
}

export async function runSimulatorBatch({ mode = "all", scenarioIds = null } = {}) {
  const { data } = await api.post("/simulator/run-batch", {
    mode,
    scenario_ids: scenarioIds,
  });
  return data;
}

export async function runCustomSimulatorTest(payload) {
  const { data } = await api.post("/simulator/run-custom", payload);
  return data;
}

export async function fetchSimulatorHistory({
  scenarioId = null,
  category = "ALL",
  decision = "ALL",
  dateRange = "all",
  limit = 40,
  offset = 0,
} = {}) {
  const params = { limit, offset };
  if (scenarioId) params.scenario_id = scenarioId;
  if (category && category !== "ALL") params.category = category;
  if (decision && decision !== "ALL") params.decision = decision;
  if (dateRange && dateRange !== "all") params.date_range = dateRange;
  const { data } = await api.get("/simulator/history", { params });
  return data;
}

export async function fetchSimulatorHistoryDetail(resultId) {
  const { data } = await api.get(`/simulator/history/${resultId}`);
  return data;
}

export async function clearSimulatorHistory() {
  const { data } = await api.delete("/simulator/history", {
    params: { confirm: true },
  });
  return data;
}

import api from "./api";

/**
 * Evaluate a proposed tool action through the GATEWISE security pipeline without executing it.
 */
export async function evaluateSecurityAction(payload) {
  const response = await api.post("/security/evaluate", payload);
  return response.data;
}

/**
 * Submit a proposed tool action through the central GATEWISE security pipeline.
 */
export async function executeSecurityAction(payload) {
  const response = await api.post("/security/execute", payload);
  return response.data;
}

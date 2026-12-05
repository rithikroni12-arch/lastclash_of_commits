import api from "./api";

/**
 * Checks FastAPI backend & SQLite database health via GET /api/health.
 * Distinguishes: connected, db_unavailable, timeout, and unavailable.
 */
export async function checkBackendHealth() {
  try {
    const response = await api.get("/health");
    const data = response?.data || {};
    if (data.status === "running" && data.service === "GATEWISE") {
      return {
        state: "connected",
        label: "Backend Connected",
        data,
      };
    }
    return {
      state: "unavailable",
      label: "Backend Unavailable",
      data,
    };
  } catch (error) {
    if (error.code === "ECONNABORTED" || error.message?.toLowerCase().includes("timeout")) {
      return {
        state: "timeout",
        label: "Request Timeout",
        error: error.message,
      };
    }

    if (error.response) {
      const status = error.response.status;
      const detail = error.response.data;
      if (status === 503 || detail?.database === "unavailable") {
        return {
          state: "db_unavailable",
          label: "Database Unavailable",
          error: detail?.detail || "Database connection check failed",
        };
      }
      return {
        state: "unavailable",
        label: "Backend Unavailable",
        error: detail?.detail || `HTTP ${status}`,
      };
    }

    return {
      state: "unavailable",
      label: "Backend Unavailable",
      error: error.message || "Network error",
    };
  }
}

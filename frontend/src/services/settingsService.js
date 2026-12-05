import api from "./api";

export async function fetchSettings() {
  const { data } = await api.get("/settings");
  return data;
}

export async function saveGeneralSettings(payload) {
  const { data } = await api.put("/settings/general", payload);
  return data;
}

export async function saveNotificationSettings(payload) {
  const { data } = await api.put("/settings/notifications", payload);
  return data;
}

export async function saveSecuritySettings(payload) {
  const { data } = await api.put("/settings/security", payload);
  return data;
}

export async function saveBackupSettings(payload) {
  const { data } = await api.put("/settings/backup", payload);
  return data;
}

export async function resetSettingsToDefaults() {
  const { data } = await api.post("/settings/reset", { confirm: true });
  return data;
}

export async function fetchIntegrationsStatus() {
  const { data } = await api.get("/settings/integrations");
  return data;
}

export async function downloadSettingsExport(target, format = "json") {
  const response = await api.get(`/settings/export/${encodeURIComponent(target)}`, {
    params: { format },
    responseType: "blob",
  });
  const disposition = response.headers?.["content-disposition"] || "";
  const match = disposition.match(/filename="([^"]+)"/);
  const filename = match ? match[1] : `gatewise_${target}.${format}`;
  return { blob: response.data, filename };
}

export async function fetchHoneytokens() {
  const { data } = await api.get("/settings/honeytokens");
  return data;
}

export async function createHoneytoken(payload) {
  const { data } = await api.post("/settings/honeytokens", payload);
  return data;
}

export async function toggleHoneytokenStatus(tokenId, isActive) {
  const { data } = await api.patch(`/settings/honeytokens/${tokenId}`, {
    is_active: isActive,
  });
  return data;
}

export async function deleteHoneytoken(tokenId) {
  const { data } = await api.delete(`/settings/honeytokens/${tokenId}`);
  return data;
}

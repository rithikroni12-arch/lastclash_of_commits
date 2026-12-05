import api from "./api";

export async function fetchAIHealth() {
  const response = await api.get("/ai/health");
  return response.data;
}

export async function sendAIChatMessage({ conversationId, message, clientRequestId }) {
  const response = await api.post(
    "/ai/chat",
    {
      conversation_id: conversationId ?? null,
      message,
      client_request_id: clientRequestId ?? null,
    },
    { timeout: 120000 }
  );
  return response.data;
}

export async function fetchConversations() {
  const response = await api.get("/ai/conversations");
  return response.data;
}

export async function fetchConversationDetail(conversationId) {
  const response = await api.get(`/ai/conversations/${conversationId}`);
  return response.data;
}

export async function deleteConversationById(conversationId) {
  const response = await api.delete(`/ai/conversations/${conversationId}`);
  return response.data;
}

export async function fetchRecentSecurityEvents(limit = 6) {
  const response = await api.get("/events", { params: { limit } });
  return response.data;
}

import api from "./api";

export async function fetchDocumentScannerConfig() {
  const { data } = await api.get("/documents/config");
  return data;
}

export async function uploadAndScanDocument(file, onUploadProgress) {
  const formData = new FormData();
  formData.append("file", file);
  const { data } = await api.post("/documents/scan", formData, {
    headers: { "Content-Type": "multipart/form-data" },
    timeout: 60000,
    onUploadProgress: (evt) => {
      if (onUploadProgress && evt.total) {
        const pct = Math.min(100, Math.round((evt.loaded / evt.total) * 100));
        onUploadProgress(pct);
      }
    },
  });
  return data;
}

export async function fetchDocumentScanHistory({
  decision = "ALL",
  dateRange = "all",
  search = "",
  limit = 40,
  offset = 0,
} = {}) {
  const params = { limit, offset };
  if (decision && decision !== "ALL") params.decision = decision;
  if (dateRange && dateRange !== "all") params.date_range = dateRange;
  if (search && search.trim()) params.search = search.trim();
  const { data } = await api.get("/documents/scans", { params });
  return data;
}

export async function fetchDocumentScanDetail(scanUid) {
  const { data } = await api.get(`/documents/scans/${encodeURIComponent(scanUid)}`);
  return data;
}

export async function downloadDocumentScanReport(scanUid, format = "json") {
  const response = await api.get(
    `/documents/scans/${encodeURIComponent(scanUid)}/export`,
    {
      params: { format },
      responseType: "blob",
    }
  );
  const disposition = response.headers?.["content-disposition"] || "";
  const match = disposition.match(/filename="([^"]+)"/);
  const filename = match ? match[1] : `gatewise_scan_${scanUid}.${format}`;
  return { blob: response.data, filename };
}

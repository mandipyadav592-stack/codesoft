import axios from "axios";

const api = axios.create({
  baseURL: import.meta.env.VITE_API_BASE_URL || "",
  timeout: 8000,
});

export const fetchHealth = () => api.get("/api/health").then((r) => r.data);
export const fetchStats = () => api.get("/api/stats").then((r) => r.data);
export const fetchAlerts = (params = {}) => api.get("/api/alerts", { params }).then((r) => r.data);
export const fetchEvents = (params = {}) => api.get("/api/events", { params }).then((r) => r.data);
export const fetchWatchlist = () => api.get("/api/watchlist").then((r) => r.data);
export const fetchResponses = () => api.get("/api/responses").then((r) => r.data);

export const acknowledgeAlert = (alertId, analyst = "soc-analyst") =>
  api.post(`/api/alerts/${alertId}/acknowledge`, { analyst }).then((r) => r.data);

export const addWatchlistIp = (ip_address, reason, analyst = "soc-analyst") =>
  api.post("/api/watchlist", { ip_address, reason, analyst }).then((r) => r.data);

export const simulateBlockIp = (ip_address, alert_id = null, reason = "Simulated containment") =>
  api
    .post("/api/responses/simulate-block", {
      ip_address,
      alert_id,
      reason,
      admin_confirmed: false,
      analyst: "soc-analyst",
    })
    .then((r) => r.data);

export const injectDemoEvents = (events) =>
  api.post("/api/demo/inject", { events }).then((r) => r.data);

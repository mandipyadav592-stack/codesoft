import React, { useCallback, useEffect, useState } from "react";
import { Play, RefreshCw, Shield } from "lucide-react";
import {
  acknowledgeAlert,
  addWatchlistIp,
  fetchAlerts,
  fetchEvents,
  fetchHealth,
  fetchResponses,
  fetchStats,
  fetchWatchlist,
  injectDemoEvents,
  simulateBlockIp,
} from "./api";
import StatsCards from "./components/StatsCards";
import TrafficCharts from "./components/TrafficCharts";
import AlertsTable from "./components/AlertsTable";
import EventsTable from "./components/EventsTable";
import ResponseLog from "./components/ResponseLog";

export default function App() {
  const [health, setHealth] = useState(null);
  const [stats, setStats] = useState(null);
  const [alerts, setAlerts] = useState([]);
  const [events, setEvents] = useState([]);
  const [watchlist, setWatchlist] = useState([]);
  const [responses, setResponses] = useState([]);
  const [banner, setBanner] = useState("");
  const [loading, setLoading] = useState(false);

  const loadAll = useCallback(async () => {
    try {
      const [h, s, a, e, w, r] = await Promise.all([
        fetchHealth(),
        fetchStats(),
        fetchAlerts({ limit: 30 }),
        fetchEvents({ limit: 30 }),
        fetchWatchlist(),
        fetchResponses(),
      ]);
      setHealth(h);
      setStats(s);
      setAlerts(a);
      setEvents(e);
      setWatchlist(w);
      setResponses(r);
    } catch {
      setBanner("Backend API unreachable. Start FastAPI on port 8000.");
    }
  }, []);

  useEffect(() => {
    loadAll();
    const timer = setInterval(loadAll, 5000);
    return () => clearInterval(timer);
  }, [loadAll]);

  const handleInjectSample = async () => {
    setLoading(true);
    const now = new Date().toISOString();
    try {
      const res = await injectDemoEvents([
        {
          timestamp: now,
          event_type: "flow",
          src_ip: "192.168.1.50",
          src_port: 52100,
          dest_ip: "1.1.1.1",
          dest_port: 443,
          proto: "TCP",
        },
        {
          timestamp: now,
          event_type: "alert",
          src_ip: "203.0.113.45",
          src_port: 49200,
          dest_ip: "192.168.1.10",
          dest_port: 22,
          proto: "TCP",
          alert: {
            signature: "NETSHIELD Repeated SSH Connection Attempts",
            signature_id: 9000003,
            category: "Attempted Administrator Privilege Gain",
            severity: 1,
          },
        },
        {
          timestamp: now,
          event_type: "alert",
          src_ip: "198.51.100.88",
          src_port: 55100,
          dest_ip: "192.168.1.20",
          dest_port: 80,
          proto: "TCP",
          alert: {
            signature: "NETSHIELD Controlled Test Indicator (testmyids)",
            signature_id: 9000007,
            category: "Not Suspicious Traffic",
            severity: 2,
          },
          http: { hostname: "testmyids.com", url: "/" },
        },
      ]);
      setBanner(`Injected ${res.inserted} controlled test event(s).`);
      await loadAll();
    } catch (err) {
      setBanner(err?.response?.data?.detail || "Failed to inject test events.");
    } finally {
      setLoading(false);
    }
  };

  const handleAck = async (id) => {
    await acknowledgeAlert(id);
    setBanner(`Alert #${id} acknowledged.`);
    loadAll();
  };

  const handleWatch = async (ip, reason) => {
    try {
      await addWatchlistIp(ip, reason);
      setBanner(`Added ${ip} to temporary watchlist.`);
      loadAll();
    } catch (err) {
      setBanner(err?.response?.data?.detail || "Unable to watchlist IP.");
    }
  };

  const handleSimBlock = async (ip, alertId, reason) => {
    try {
      const res = await simulateBlockIp(ip, alertId, reason);
      setBanner(res.details);
      loadAll();
    } catch (err) {
      setBanner(err?.response?.data?.detail || "Block action rejected by safety policy.");
    }
  };

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <header className="border-b border-slate-800 bg-slate-900/90 backdrop-blur sticky top-0 z-20">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 py-4 flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <div className="p-2.5 rounded-xl bg-sky-500/15 border border-sky-500/30">
              <Shield className="w-6 h-6 text-sky-400" />
            </div>
            <div>
              <h1 className="text-lg font-bold tracking-tight">NetShield AI</h1>
              <p className="text-xs text-slate-400">
                Real-Time Suricata NIDS &amp; Threat Monitoring Dashboard
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <span
              className={`px-3 py-1 rounded-full text-xs font-medium border ${
                health?.simulation_mode !== false
                  ? "bg-amber-500/15 text-amber-300 border-amber-500/30"
                  : "bg-emerald-500/15 text-emerald-300 border-emerald-500/30"
              }`}
            >
              {health?.simulation_mode !== false ? "Simulation Mode Active" : "Live Enforcement"}
            </span>
            <button
              onClick={handleInjectSample}
              disabled={loading}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-sky-600 hover:bg-sky-500 text-white disabled:opacity-50"
            >
              <Play className="w-3.5 h-3.5" /> Inject Test Traffic
            </button>
            <button
              onClick={loadAll}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-slate-800 hover:bg-slate-700 border border-slate-700"
            >
              <RefreshCw className="w-3.5 h-3.5" /> Refresh
            </button>
          </div>
        </div>
      </header>

      <main className="max-w-7xl mx-auto px-4 sm:px-6 py-6 space-y-6">
        {banner && (
          <div className="bg-sky-500/10 border border-sky-500/30 text-sky-200 px-4 py-2.5 rounded-lg text-xs flex justify-between items-center">
            <span>{banner}</span>
            <button onClick={() => setBanner("")} className="text-sky-400 hover:text-sky-200">
              Dismiss
            </button>
          </div>
        )}

        <StatsCards stats={stats} />
        <TrafficCharts stats={stats} />
        <AlertsTable
          alerts={alerts}
          onAcknowledge={handleAck}
          onWatchlist={handleWatch}
          onSimulateBlock={handleSimBlock}
        />
        <EventsTable events={events} />
        <ResponseLog watchlist={watchlist} responses={responses} />
      </main>
    </div>
  );
}

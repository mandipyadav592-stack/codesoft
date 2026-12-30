import React from "react";
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer,
  PieChart,
  Pie,
  Cell,
} from "recharts";

const SEVERITY_COLORS = {
  CRITICAL: "#ef4444",
  HIGH: "#f97316",
  MEDIUM: "#eab308",
  LOW: "#38bdf8",
  INFO: "#64748b",
};

export default function TrafficCharts({ stats }) {
  const severityData = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"].map((sev) => ({
    name: sev,
    count: stats?.severity_breakdown?.[sev] || 0,
  }));

  const typeData = Object.entries(stats?.event_types || {}).map(([name, value]) => ({
    name: name.toUpperCase(),
    value,
  }));

  const pieColors = ["#38bdf8", "#818cf8", "#34d399", "#fbbf24", "#f472b6"];

  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5">
        <h3 className="text-sm font-semibold text-slate-200 mb-4">Events by Severity</h3>
        <div className="h-60">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={severityData}>
              <XAxis dataKey="name" stroke="#94a3b8" fontSize={12} />
              <YAxis stroke="#94a3b8" fontSize={12} allowDecimals={false} />
              <Tooltip
                contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155", color: "#f1f5f9" }}
              />
              <Bar dataKey="count" radius={[6, 6, 0, 0]}>
                {severityData.map((entry) => (
                  <Cell key={entry.name} fill={SEVERITY_COLORS[entry.name]} />
                ))}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>

      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5">
        <h3 className="text-sm font-semibold text-slate-200 mb-4">Suricata Event Types</h3>
        <div className="h-60">
          {typeData.length === 0 ? (
            <div className="h-full flex items-center justify-center text-slate-500 text-sm">
              No telemetry recorded yet. Inject test events or start Suricata.
            </div>
          ) : (
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie data={typeData} dataKey="value" nameKey="name" outerRadius={85} label>
                  {typeData.map((entry, idx) => (
                    <Cell key={entry.name} fill={pieColors[idx % pieColors.length]} />
                  ))}
                </Pie>
                <Tooltip
                  contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155", color: "#f1f5f9" }}
                />
              </PieChart>
            </ResponsiveContainer>
          )}
        </div>
      </div>
    </div>
  );
}

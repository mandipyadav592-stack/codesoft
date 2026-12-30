import React from "react";
import { Activity, AlertTriangle, Eye, ShieldAlert } from "lucide-react";

export default function StatsCards({ stats }) {
  const cards = [
    {
      label: "Total Network Events",
      value: stats?.total_events ?? 0,
      icon: Activity,
      color: "text-sky-400",
      bg: "bg-sky-500/10",
    },
    {
      label: "Total IDS Alerts",
      value: stats?.total_alerts ?? 0,
      icon: ShieldAlert,
      color: "text-rose-400",
      bg: "bg-rose-500/10",
    },
    {
      label: "Unacknowledged Alerts",
      value: stats?.unacknowledged_alerts ?? 0,
      icon: AlertTriangle,
      color: "text-amber-400",
      bg: "bg-amber-500/10",
    },
    {
      label: "Active Watchlist IPs",
      value: stats?.watchlist_count ?? 0,
      icon: Eye,
      color: "text-emerald-400",
      bg: "bg-emerald-500/10",
    },
  ];

  return (
    <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
      {cards.map((c) => {
        const Icon = c.icon;
        return (
          <div
            key={c.label}
            className="bg-slate-900 border border-slate-800 rounded-xl p-5 flex items-center justify-between"
          >
            <div>
              <p className="text-xs uppercase tracking-wider text-slate-400">{c.label}</p>
              <p className="text-2xl font-bold text-slate-100 mt-1">{c.value}</p>
            </div>
            <div className={`p-3 rounded-lg ${c.bg}`}>
              <Icon className={`w-6 h-6 ${c.color}`} />
            </div>
          </div>
        );
      })}
    </div>
  );
}

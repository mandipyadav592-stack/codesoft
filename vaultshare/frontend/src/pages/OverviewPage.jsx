import React, { useEffect, useState } from "react";
import { FileLock2, HardDrive, Link2, Share2 } from "lucide-react";
import { BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer, PieChart, Pie, Cell } from "recharts";
import api from "../services/api";

const COLORS = ["#1e3a8a", "#2563eb", "#0ea5e9", "#10b981", "#f59e0b"];

export default function OverviewPage() {
  const [stats, setStats] = useState(null);
  const [storage, setStorage] = useState(null);
  const [activity, setActivity] = useState([]);

  useEffect(() => {
    Promise.all([
      api.get("/api/dashboard/stats"),
      api.get("/api/dashboard/storage"),
      api.get("/api/dashboard/recent-activity"),
    ]).then(([s, st, act]) => {
      setStats(s.data);
      setStorage(st.data);
      setActivity(act.data);
    });
  }, []);

  const cards = [
    { label: "Encrypted Files", value: stats?.encrypted_files ?? 0, icon: FileLock2 },
    { label: "Shared Files", value: stats?.total_shared ?? 0, icon: Share2 },
    { label: "Active Links", value: stats?.active_links ?? 0, icon: Link2 },
    {
      label: "Storage Used",
      value: `${((stats?.storage_used_bytes ?? 0) / 1024).toFixed(1)} KB`,
      icon: HardDrive,
    },
  ];

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-2xl font-bold text-slate-900">Security Overview</h2>
        <p className="text-sm text-slate-500">Live encryption metrics, storage analytics, and audit activity.</p>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        {cards.map((c) => {
          const Icon = c.icon;
          return (
            <div key={c.label} className="bg-white border border-slate-200 rounded-xl p-5 shadow-sm flex justify-between items-center">
              <div>
                <p className="text-xs uppercase font-medium text-slate-500">{c.label}</p>
                <p className="text-2xl font-bold text-slate-900 mt-1">{c.value}</p>
              </div>
              <div className="p-3 rounded-lg bg-blue-50 text-blue-700">
                <Icon className="w-5 h-5" />
              </div>
            </div>
          );
        })}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-white border border-slate-200 rounded-xl p-5 shadow-sm">
          <h3 className="text-sm font-semibold text-slate-800 mb-4">Activity Distribution</h3>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={stats?.activity_distribution || []}>
                <XAxis dataKey="action" fontSize={11} />
                <YAxis allowDecimals={false} fontSize={12} />
                <Tooltip />
                <Bar dataKey="count" fill="#1e3a8a" radius={[6, 6, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="bg-white border border-slate-200 rounded-xl p-5 shadow-sm">
          <h3 className="text-sm font-semibold text-slate-800 mb-4">File Type Distribution</h3>
          <div className="h-64">
            {(stats?.file_type_distribution || []).length === 0 ? (
              <div className="h-full flex items-center justify-center text-sm text-slate-400">
                Upload a file to see distribution.
              </div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie data={stats.file_type_distribution} dataKey="count" nameKey="name" outerRadius={85} label>
                    {stats.file_type_distribution.map((_, idx) => (
                      <Cell key={idx} fill={COLORS[idx % COLORS.length]} />
                    ))}
                  </Pie>
                  <Tooltip />
                </PieChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>
      </div>

      <div className="bg-white border border-slate-200 rounded-xl p-5 shadow-sm">
        <h3 className="text-sm font-semibold text-slate-800 mb-3">Uploads Over Time</h3>
        <div className="h-52">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={storage?.timeline || []}>
              <XAxis dataKey="date" fontSize={12} />
              <YAxis allowDecimals={false} fontSize={12} />
              <Tooltip />
              <Bar dataKey="uploads" fill="#2563eb" radius={[6, 6, 0, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>

      <div className="bg-white border border-slate-200 rounded-xl p-5 shadow-sm">
        <h3 className="text-sm font-semibold text-slate-800 mb-3">Recent Security Activity</h3>
        <div className="space-y-2 max-h-60 overflow-y-auto">
          {activity.map((a) => (
            <div key={a.id} className="flex justify-between items-center text-xs border-b border-slate-100 pb-2">
              <div>
                <span className="font-semibold text-slate-800">{a.action}</span>
                <span className="text-slate-500 ml-2">{a.details}</span>
              </div>
              <span className={`px-2 py-0.5 rounded font-medium ${a.status === "SUCCESS" ? "bg-emerald-50 text-emerald-700" : "bg-red-50 text-red-700"}`}>
                {a.status}
              </span>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

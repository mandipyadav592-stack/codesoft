import React, { useEffect, useState } from "react";
import { useAuth } from "../context/AuthContext";
import api from "../services/api";

export default function AuditLogsPage() {
  const { user } = useAuth();
  const [logs, setLogs] = useState([]);

  useEffect(() => {
    const endpoint = user?.role === "ADMIN" ? "/api/admin/audit-logs" : "/api/dashboard/recent-activity";
    api.get(endpoint).then((res) => setLogs(res.data));
  }, [user]);

  return (
    <div className="space-y-4">
      <h2 className="text-2xl font-bold text-slate-900">Security &amp; Audit Logs</h2>
      <div className="bg-white border border-slate-200 rounded-xl overflow-hidden shadow-sm">
        <table className="w-full text-left text-xs">
          <thead className="bg-slate-50 text-slate-500 uppercase border-b">
            <tr>
              <th className="px-4 py-3">Timestamp</th>
              <th className="px-4 py-3">Action</th>
              <th className="px-4 py-3">Status</th>
              <th className="px-4 py-3">Details</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {logs.map((log) => (
              <tr key={log.id}>
                <td className="px-4 py-2.5 text-slate-500">{new Date(log.timestamp).toLocaleString()}</td>
                <td className="px-4 py-2.5 font-semibold text-slate-800">{log.action}</td>
                <td className="px-4 py-2.5">
                  <span className={`px-2 py-0.5 rounded font-medium ${log.status === "SUCCESS" ? "bg-emerald-50 text-emerald-700" : "bg-red-50 text-red-700"}`}>
                    {log.status}
                  </span>
                </td>
                <td className="px-4 py-2.5 text-slate-600">{log.details}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

import React, { useEffect, useState } from "react";
import api from "../services/api";

export default function AdminPage() {
  const [users, setUsers] = useState([]);
  const [summary, setSummary] = useState(null);

  const load = () => {
    Promise.all([api.get("/api/admin/users"), api.get("/api/admin/summary")]).then(([u, s]) => {
      setUsers(u.data);
      setSummary(s.data);
    });
  };

  useEffect(() => { load(); }, []);

  const updateRole = async (id, role) => {
    await api.patch(`/api/admin/users/${id}/role`, { role });
    load();
  };

  const toggleStatus = async (id, is_active) => {
    await api.patch(`/api/admin/users/${id}/status`, { is_active: !is_active });
    load();
  };

  return (
    <div className="space-y-6">
      <h2 className="text-2xl font-bold text-slate-900">Administrator Console</h2>
      {summary && (
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
          <div className="bg-white border rounded-xl p-4">
            <div className="text-xs text-slate-500">Total Users</div>
            <div className="text-2xl font-bold">{summary.total_users} ({summary.active_users} active)</div>
          </div>
          <div className="bg-white border rounded-xl p-4">
            <div className="text-xs text-slate-500">Total Encrypted Files</div>
            <div className="text-2xl font-bold">{summary.total_files}</div>
          </div>
          <div className="bg-white border rounded-xl p-4">
            <div className="text-xs text-slate-500">Encrypted Storage</div>
            <div className="text-2xl font-bold">{(summary.total_encrypted_storage / 1024).toFixed(1)} KB</div>
          </div>
        </div>
      )}

      <div className="bg-white border border-slate-200 rounded-xl overflow-hidden shadow-sm">
        <table className="w-full text-left text-sm">
          <thead className="bg-slate-50 text-slate-500 text-xs uppercase border-b">
            <tr>
              <th className="px-4 py-3">User</th>
              <th className="px-4 py-3">Email</th>
              <th className="px-4 py-3">Role</th>
              <th className="px-4 py-3">Status</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {users.map((u) => (
              <tr key={u.id}>
                <td className="px-4 py-3 font-medium">{u.username}</td>
                <td className="px-4 py-3 text-slate-500">{u.email}</td>
                <td className="px-4 py-3">
                  <select
                    value={u.role}
                    onChange={(e) => updateRole(u.id, e.target.value)}
                    className="border border-slate-300 rounded px-2 py-1 text-xs"
                  >
                    <option value="ADMIN">ADMIN</option>
                    <option value="MANAGER">MANAGER</option>
                    <option value="USER">USER</option>
                  </select>
                </td>
                <td className="px-4 py-3">
                  <button
                    onClick={() => toggleStatus(u.id, u.is_active)}
                    className={`px-2.5 py-1 rounded text-xs font-medium ${u.is_active ? "bg-emerald-50 text-emerald-700" : "bg-red-50 text-red-700"}`}
                  >
                    {u.is_active ? "Active" : "Disabled"}
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

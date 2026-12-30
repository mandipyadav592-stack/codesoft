import React, { useEffect, useState } from "react";
import { Download, XCircle } from "lucide-react";
import api from "../services/api";

export function SharedWithMePage() {
  const [shares, setShares] = useState([]);

  useEffect(() => {
    api.get("/api/shares/received").then((res) => setShares(res.data));
  }, []);

  const handleDownload = async (s) => {
    const res = await api.get(`/api/files/${s.file_id}/download`, { responseType: "blob" });
    const url = window.URL.createObjectURL(res.data);
    const a = document.createElement("a");
    a.href = url;
    a.download = s.filename || `file-${s.file_id}`;
    a.click();
    window.URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-4">
      <h2 className="text-2xl font-bold text-slate-900">Shared With Me</h2>
      <div className="bg-white border border-slate-200 rounded-xl overflow-hidden shadow-sm">
        <table className="w-full text-left text-sm">
          <thead className="bg-slate-50 text-slate-500 text-xs uppercase border-b">
            <tr>
              <th className="px-4 py-3">Filename</th>
              <th className="px-4 py-3">Sender</th>
              <th className="px-4 py-3">Permission</th>
              <th className="px-4 py-3">Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {shares.map((s) => (
              <tr key={s.id}>
                <td className="px-4 py-3 font-medium">{s.filename}</td>
                <td className="px-4 py-3 text-slate-600">{s.owner_username}</td>
                <td className="px-4 py-3">
                  <span className="px-2 py-0.5 rounded bg-blue-50 text-blue-700 text-xs font-medium">{s.permission}</span>
                </td>
                <td className="px-4 py-3">
                  {s.permission !== "VIEW" && (
                    <button onClick={() => handleDownload(s)} className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-slate-900 text-white text-xs">
                      <Download className="w-3.5 h-3.5" /> Download
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export function SharedByMePage() {
  const [shares, setShares] = useState([]);

  const load = () => api.get("/api/shares/sent").then((res) => setShares(res.data));
  useEffect(() => { load(); }, []);

  const handleRevoke = async (id) => {
    await api.delete(`/api/shares/${id}`);
    load();
  };

  return (
    <div className="space-y-4">
      <h2 className="text-2xl font-bold text-slate-900">Shared By Me</h2>
      <div className="bg-white border border-slate-200 rounded-xl overflow-hidden shadow-sm">
        <table className="w-full text-left text-sm">
          <thead className="bg-slate-50 text-slate-500 text-xs uppercase border-b">
            <tr>
              <th className="px-4 py-3">Filename</th>
              <th className="px-4 py-3">Recipient</th>
              <th className="px-4 py-3">Permission</th>
              <th className="px-4 py-3">Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {shares.map((s) => (
              <tr key={s.id}>
                <td className="px-4 py-3 font-medium">{s.filename}</td>
                <td className="px-4 py-3 text-slate-600">{s.recipient_username}</td>
                <td className="px-4 py-3">{s.permission}</td>
                <td className="px-4 py-3">
                  <button onClick={() => handleRevoke(s.id)} className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-red-50 text-red-700 text-xs font-medium">
                    <XCircle className="w-3.5 h-3.5" /> Revoke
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

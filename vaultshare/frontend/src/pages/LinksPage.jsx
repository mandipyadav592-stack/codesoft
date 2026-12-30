import React, { useEffect, useState } from "react";
import { XCircle } from "lucide-react";
import api from "../services/api";

export default function LinksPage() {
  const [links, setLinks] = useState([]);

  const load = () => api.get("/api/links").then((res) => setLinks(res.data));
  useEffect(() => { load(); }, []);

  const handleRevoke = async (id) => {
    await api.delete(`/api/links/${id}`);
    load();
  };

  return (
    <div className="space-y-4">
      <h2 className="text-2xl font-bold text-slate-900">Secure Temporary Links</h2>
      <p className="text-sm text-slate-500">Manage expiring download links, usage limits, and revocations.</p>
      <div className="bg-white border border-slate-200 rounded-xl overflow-hidden shadow-sm">
        <table className="w-full text-left text-sm">
          <thead className="bg-slate-50 text-slate-500 text-xs uppercase border-b">
            <tr>
              <th className="px-4 py-3">File</th>
              <th className="px-4 py-3">Downloads</th>
              <th className="px-4 py-3">Expires At</th>
              <th className="px-4 py-3">Status</th>
              <th className="px-4 py-3">Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {links.map((l) => {
              const expired = new Date(l.expires_at) < new Date();
              const active = !l.is_revoked && !expired && l.download_count < l.max_downloads;
              return (
                <tr key={l.id}>
                  <td className="px-4 py-3 font-medium">{l.filename || `File #${l.file_id}`}</td>
                  <td className="px-4 py-3">{l.download_count} / {l.max_downloads}</td>
                  <td className="px-4 py-3 text-xs text-slate-500">{new Date(l.expires_at).toLocaleString()}</td>
                  <td className="px-4 py-3">
                    <span className={`px-2 py-0.5 rounded text-xs font-medium ${active ? "bg-emerald-50 text-emerald-700" : "bg-slate-100 text-slate-600"}`}>
                      {l.is_revoked ? "Revoked" : expired ? "Expired" : active ? "Active" : "Limit Reached"}
                    </span>
                  </td>
                  <td className="px-4 py-3">
                    {!l.is_revoked && (
                      <button onClick={() => handleRevoke(l.id)} className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-red-50 text-red-700 text-xs font-medium">
                        <XCircle className="w-3.5 h-3.5" /> Revoke
                      </button>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}

import React, { useEffect, useState } from "react";
import { Download, Link2, Share2, Trash2, Upload } from "lucide-react";
import api from "../services/api";

export default function MyFilesPage() {
  const [files, setFiles] = useState([]);
  const [toast, setToast] = useState("");
  const [shareTarget, setShareTarget] = useState(null);
  const [recipient, setRecipient] = useState("");
  const [permission, setPermission] = useState("DOWNLOAD");

  const loadFiles = () => {
    api.get("/api/files").then((res) => setFiles(res.data));
  };

  useEffect(() => {
    loadFiles();
  }, []);

  const handleUpload = async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const form = new FormData();
    form.append("file", file);
    try {
      await api.post("/api/files/upload", form);
      setToast(`Encrypted and uploaded '${file.name}'.`);
      loadFiles();
    } catch (err) {
      setToast(err?.response?.data?.detail || "Upload failed");
    }
  };

  const handleDownload = async (file) => {
    const res = await api.get(`/api/files/${file.id}/download`, { responseType: "blob" });
    const url = window.URL.createObjectURL(res.data);
    const a = document.createElement("a");
    a.href = url;
    a.download = file.original_filename;
    a.click();
    window.URL.revokeObjectURL(url);
  };

  const handleDelete = async (id) => {
    await api.delete(`/api/files/${id}`);
    setToast("File securely wiped and deleted.");
    loadFiles();
  };

  const handleShareSubmit = async (e) => {
    e.preventDefault();
    try {
      await api.post("/api/shares", { file_id: shareTarget.id, recipient, permission });
      setToast(`Shared '${shareTarget.original_filename}' with ${recipient}.`);
      setShareTarget(null);
      setRecipient("");
    } catch (err) {
      setToast(err?.response?.data?.detail || "Share failed");
    }
  };

  const handleQuickLink = async (file) => {
    const res = await api.post("/api/links/create", {
      file_id: file.id,
      expires_in_minutes: 60,
      max_downloads: 1,
    });
    const fullUrl = `${window.location.origin}${res.data.share_url}`;
    navigator.clipboard?.writeText(fullUrl);
    setToast(`1-time link (60m) copied: ${fullUrl}`);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-2xl font-bold text-slate-900">My Encrypted Files</h2>
          <p className="text-sm text-slate-500">All files are encrypted with AES-256-GCM before disk storage.</p>
        </div>
        <label className="cursor-pointer inline-flex items-center gap-2 px-4 py-2.5 rounded-lg bg-slate-900 hover:bg-slate-800 text-white text-sm font-semibold">
          <Upload className="w-4 h-4" /> Upload &amp; Encrypt
          <input type="file" className="hidden" onChange={handleUpload} />
        </label>
      </div>

      {toast && (
        <div className="p-3 rounded-lg bg-blue-50 border border-blue-200 text-blue-800 text-xs flex justify-between">
          <span>{toast}</span>
          <button onClick={() => setToast("")} className="font-semibold">Close</button>
        </div>
      )}

      <div className="bg-white border border-slate-200 rounded-xl overflow-hidden shadow-sm">
        <table className="w-full text-left text-sm">
          <thead className="bg-slate-50 text-slate-500 text-xs uppercase border-b border-slate-200">
            <tr>
              <th className="px-4 py-3">Filename</th>
              <th className="px-4 py-3">Size</th>
              <th className="px-4 py-3">Encryption</th>
              <th className="px-4 py-3">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {files.length === 0 ? (
              <tr>
                <td colSpan={4} className="px-4 py-8 text-center text-slate-400">
                  No encrypted files found.
                </td>
              </tr>
            ) : (
              files.map((f) => (
                <tr key={f.id} className="hover:bg-slate-50">
                  <td className="px-4 py-3 font-medium text-slate-800">{f.original_filename}</td>
                  <td className="px-4 py-3 text-slate-500">{(f.file_size / 1024).toFixed(1)} KB</td>
                  <td className="px-4 py-3">
                    <span className="px-2 py-0.5 rounded bg-emerald-50 text-emerald-700 text-xs font-medium">
                      {f.encryption_algorithm}
                    </span>
                  </td>
                  <td className="px-4 py-3 flex flex-wrap gap-2">
                    <button onClick={() => handleDownload(f)} className="p-1.5 rounded bg-slate-100 hover:bg-slate-200 text-slate-700" title="Decrypt & Download">
                      <Download className="w-4 h-4" />
                    </button>
                    <button onClick={() => setShareTarget(f)} className="p-1.5 rounded bg-blue-50 hover:bg-blue-100 text-blue-700" title="Share with User">
                      <Share2 className="w-4 h-4" />
                    </button>
                    <button onClick={() => handleQuickLink(f)} className="p-1.5 rounded bg-indigo-50 hover:bg-indigo-100 text-indigo-700" title="Create 1-Time Link">
                      <Link2 className="w-4 h-4" />
                    </button>
                    <button onClick={() => handleDelete(f.id)} className="p-1.5 rounded bg-red-50 hover:bg-red-100 text-red-700" title="Secure Delete">
                      <Trash2 className="w-4 h-4" />
                    </button>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      {shareTarget && (
        <div className="fixed inset-0 bg-slate-900/50 flex items-center justify-center p-4 z-50">
          <form onSubmit={handleShareSubmit} className="bg-white rounded-xl p-6 w-full max-w-sm space-y-4 shadow-xl">
            <h3 className="font-bold text-slate-900">Share "{shareTarget.original_filename}"</h3>
            <input
              type="text"
              required
              placeholder="Recipient username or email"
              value={recipient}
              onChange={(e) => setRecipient(e.target.value)}
              className="w-full px-3 py-2 border border-slate-300 rounded-lg text-sm"
            />
            <select
              value={permission}
              onChange={(e) => setPermission(e.target.value)}
              className="w-full px-3 py-2 border border-slate-300 rounded-lg text-sm"
            >
              <option value="VIEW">VIEW</option>
              <option value="DOWNLOAD">DOWNLOAD</option>
              <option value="EDIT_METADATA">EDIT_METADATA</option>
            </select>
            <div className="flex justify-end gap-2">
              <button type="button" onClick={() => setShareTarget(null)} className="px-3 py-1.5 rounded-lg border text-sm">
                Cancel
              </button>
              <button type="submit" className="px-3 py-1.5 rounded-lg bg-slate-900 text-white text-sm font-semibold">
                Share
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}

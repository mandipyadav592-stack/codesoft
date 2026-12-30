import React from "react";
import { CheckCircle2, Eye, ShieldBan } from "lucide-react";

const BADGE_STYLE = {
  CRITICAL: "bg-red-500/20 text-red-300 border-red-500/40",
  HIGH: "bg-orange-500/20 text-orange-300 border-orange-500/40",
  MEDIUM: "bg-yellow-500/20 text-yellow-300 border-yellow-500/40",
  LOW: "bg-sky-500/20 text-sky-300 border-sky-500/40",
  INFO: "bg-slate-700 text-slate-300 border-slate-600",
};

export default function AlertsTable({ alerts, onAcknowledge, onWatchlist, onSimulateBlock }) {
  return (
    <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
      <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
        <h3 className="text-sm font-semibold text-slate-100">Real-Time Security Alerts</h3>
        <span className="text-xs text-slate-400">{alerts.length} alert(s)</span>
      </div>
      <div className="overflow-x-auto">
        <table className="w-full text-left text-sm">
          <thead className="bg-slate-950/60 text-slate-400 text-xs uppercase">
            <tr>
              <th className="px-4 py-3">Severity</th>
              <th className="px-4 py-3">Score</th>
              <th className="px-4 py-3">Signature &amp; Explanation</th>
              <th className="px-4 py-3">Source → Dest</th>
              <th className="px-4 py-3">Status</th>
              <th className="px-4 py-3">Safe Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800">
            {alerts.length === 0 ? (
              <tr>
                <td colSpan={6} className="px-4 py-8 text-center text-slate-500">
                  No alerts detected yet.
                </td>
              </tr>
            ) : (
              alerts.map((a) => (
                <tr key={a.id} className="hover:bg-slate-800/40">
                  <td className="px-4 py-3">
                    <span
                      className={`px-2.5 py-1 rounded-full text-xs font-semibold border ${
                        BADGE_STYLE[a.severity] || BADGE_STYLE.INFO
                      }`}
                    >
                      {a.severity}
                    </span>
                  </td>
                  <td className="px-4 py-3 font-mono font-bold text-slate-200">{a.threat_score}</td>
                  <td className="px-4 py-3 max-w-md">
                    <div className="font-medium text-slate-100">{a.signature}</div>
                    <div className="text-xs text-slate-400 mt-0.5">{a.classification}</div>
                    <div className="text-xs text-slate-500 mt-1">{a.score_explanation}</div>
                  </td>
                  <td className="px-4 py-3 font-mono text-xs text-slate-300">
                    {a.src_ip || "N/A"} → {a.dest_ip || "N/A"}
                  </td>
                  <td className="px-4 py-3 text-xs">
                    {a.acknowledged ? (
                      <span className="text-emerald-400 font-medium">Ack ({a.acknowledged_by})</span>
                    ) : (
                      <span className="text-amber-400 font-medium">Open</span>
                    )}
                  </td>
                  <td className="px-4 py-3">
                    <div className="flex flex-wrap gap-1.5">
                      {!a.acknowledged && (
                        <button
                          onClick={() => onAcknowledge(a.id)}
                          className="inline-flex items-center gap-1 px-2.5 py-1 text-xs rounded bg-emerald-600/20 text-emerald-300 border border-emerald-600/40 hover:bg-emerald-600/30"
                        >
                          <CheckCircle2 className="w-3.5 h-3.5" /> Ack
                        </button>
                      )}
                      {a.src_ip && (
                        <>
                          <button
                            onClick={() => onWatchlist(a.src_ip, a.signature)}
                            className="inline-flex items-center gap-1 px-2.5 py-1 text-xs rounded bg-sky-600/20 text-sky-300 border border-sky-600/40 hover:bg-sky-600/30"
                          >
                            <Eye className="w-3.5 h-3.5" /> Watch
                          </button>
                          <button
                            onClick={() => onSimulateBlock(a.src_ip, a.id, a.signature)}
                            className="inline-flex items-center gap-1 px-2.5 py-1 text-xs rounded bg-rose-600/20 text-rose-300 border border-rose-600/40 hover:bg-rose-600/30"
                          >
                            <ShieldBan className="w-3.5 h-3.5" /> Sim Block
                          </button>
                        </>
                      )}
                    </div>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}

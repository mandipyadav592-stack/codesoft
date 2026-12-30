import React from "react";

export default function ResponseLog({ watchlist, responses }) {
  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5">
        <h3 className="text-sm font-semibold text-slate-100 mb-3">Temporary IP Watchlist</h3>
        {watchlist.length === 0 ? (
          <p className="text-xs text-slate-500">No IPs currently on the watchlist.</p>
        ) : (
          <ul className="space-y-2">
            {watchlist.map((w) => (
              <li
                key={w.id}
                className="bg-slate-950/60 border border-slate-800 rounded-lg p-3 flex justify-between items-start text-xs"
              >
                <div>
                  <span className="font-mono font-semibold text-amber-300">{w.ip_address}</span>
                  <p className="text-slate-400 mt-0.5">{w.reason}</p>
                </div>
                <span className="text-slate-500">by {w.added_by}</span>
              </li>
            ))}
          </ul>
        )}
      </div>

      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5">
        <h3 className="text-sm font-semibold text-slate-100 mb-3">Response Action Audit History</h3>
        {responses.length === 0 ? (
          <p className="text-xs text-slate-500">No response actions logged yet.</p>
        ) : (
          <ul className="space-y-2 max-h-64 overflow-y-auto pr-1">
            {responses.map((r) => (
              <li
                key={r.id}
                className="bg-slate-950/60 border border-slate-800 rounded-lg p-3 text-xs"
              >
                <div className="flex justify-between items-center">
                  <span className="font-semibold text-slate-200">{r.action_type}</span>
                  <span
                    className={`px-2 py-0.5 rounded text-[11px] font-medium ${
                      r.simulated
                        ? "bg-amber-500/20 text-amber-300"
                        : "bg-sky-500/20 text-sky-300"
                    }`}
                  >
                    {r.simulated ? "SIMULATED" : r.status}
                  </span>
                </div>
                <p className="text-slate-400 mt-1">{r.details}</p>
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  );
}

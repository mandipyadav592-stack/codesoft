import React from "react";

export default function EventsTable({ events }) {
  return (
    <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
      <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
        <h3 className="text-sm font-semibold text-slate-100">Network Event Stream</h3>
        <span className="text-xs text-slate-400">Latest {events.length} events</span>
      </div>
      <div className="overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="bg-slate-950/60 text-slate-400 uppercase">
            <tr>
              <th className="px-4 py-3">Type</th>
              <th className="px-4 py-3">Protocol</th>
              <th className="px-4 py-3">Source</th>
              <th className="px-4 py-3">Destination</th>
              <th className="px-4 py-3">Classification</th>
              <th className="px-4 py-3">Score</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800">
            {events.length === 0 ? (
              <tr>
                <td colSpan={6} className="px-4 py-6 text-center text-slate-500">
                  No network events recorded yet.
                </td>
              </tr>
            ) : (
              events.map((ev) => (
                <tr key={ev.id} className="hover:bg-slate-800/40">
                  <td className="px-4 py-2.5 font-mono uppercase text-sky-300">{ev.event_type}</td>
                  <td className="px-4 py-2.5 font-mono text-slate-300">{ev.protocol || "-"}</td>
                  <td className="px-4 py-2.5 font-mono text-slate-300">
                    {ev.src_ip || "-"}:{ev.src_port ?? "-"}
                  </td>
                  <td className="px-4 py-2.5 font-mono text-slate-300">
                    {ev.dest_ip || "-"}:{ev.dest_port ?? "-"}
                  </td>
                  <td className="px-4 py-2.5 text-slate-200">{ev.classification}</td>
                  <td className="px-4 py-2.5 font-mono font-semibold text-slate-100">
                    {ev.threat_score} ({ev.severity})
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

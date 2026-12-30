import React from "react";
import { NavLink, Outlet } from "react-router-dom";
import {
  FileLock2,
  FolderLock,
  LayoutDashboard,
  Link2,
  LogOut,
  ScrollText,
  Share2,
  ShieldCheck,
  Users,
} from "lucide-react";
import { useAuth } from "../context/AuthContext";

export default function DashboardLayout() {
  const { user, logout } = useAuth();

  const navItems = [
    { to: "/", label: "Overview", icon: LayoutDashboard },
    { to: "/files", label: "My Files", icon: FolderLock },
    { to: "/shared-with-me", label: "Shared With Me", icon: Share2 },
    { to: "/shared-by-me", label: "Shared By Me", icon: FileLock2 },
    { to: "/links", label: "Secure Links", icon: Link2 },
    { to: "/audit-logs", label: "Audit Logs", icon: ScrollText },
  ];

  if (user?.role === "ADMIN") {
    navItems.push({ to: "/admin", label: "Admin Console", icon: Users });
  }

  return (
    <div className="min-h-screen flex bg-slate-50 text-slate-900">
      <aside className="w-64 bg-slate-900 text-white flex flex-col shrink-0">
        <div className="p-5 border-b border-slate-800 flex items-center gap-3">
          <div className="p-2 rounded-lg bg-blue-600">
            <ShieldCheck className="w-6 h-6 text-white" />
          </div>
          <div>
            <h1 className="font-bold text-lg leading-tight">VaultShare</h1>
            <p className="text-xs text-slate-400">AES-256-GCM Encrypted</p>
          </div>
        </div>

        <nav className="flex-1 p-3 space-y-1">
          {navItems.map((item) => {
            const Icon = item.icon;
            return (
              <NavLink
                key={item.to}
                to={item.to}
                end={item.to === "/"}
                className={({ isActive }) =>
                  `flex items-center gap-3 px-3.5 py-2.5 rounded-lg text-sm font-medium transition ${
                    isActive
                      ? "bg-blue-600 text-white"
                      : "text-slate-300 hover:bg-slate-800 hover:text-white"
                  }`
                }
              >
                <Icon className="w-4 h-4" />
                {item.label}
              </NavLink>
            );
          })}
        </nav>

        <div className="p-4 border-t border-slate-800">
          <div className="text-xs text-slate-400">Signed in as</div>
          <div className="font-semibold text-sm truncate">{user?.username}</div>
          <span className="inline-block mt-1 px-2 py-0.5 text-[11px] rounded bg-blue-600/30 text-blue-300 border border-blue-500/30">
            {user?.role}
          </span>
          <button
            onClick={logout}
            className="mt-3 w-full flex items-center justify-center gap-2 px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs font-medium text-slate-200"
          >
            <LogOut className="w-3.5 h-3.5" /> Sign Out
          </button>
        </div>
      </aside>

      <main className="flex-1 p-6 lg:p-8 overflow-y-auto">
        <Outlet />
      </main>
    </div>
  );
}

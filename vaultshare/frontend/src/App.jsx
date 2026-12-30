import React from "react";
import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { AuthProvider, useAuth } from "./context/AuthContext";
import DashboardLayout from "./layouts/DashboardLayout";
import AdminPage from "./pages/AdminPage";
import AuditLogsPage from "./pages/AuditLogsPage";
import AuthPage from "./pages/AuthPage";
import LinksPage from "./pages/LinksPage";
import MyFilesPage from "./pages/MyFilesPage";
import OverviewPage from "./pages/OverviewPage";
import { SharedByMePage, SharedWithMePage } from "./pages/SharedPages";

function ProtectedRoutes() {
  const { user, loading } = useAuth();
  if (loading) return <div className="min-h-screen flex items-center justify-center">Loading VaultShare...</div>;
  if (!user) return <AuthPage />;

  return (
    <Routes>
      <Route element={<DashboardLayout />}>
        <Route path="/" element={<OverviewPage />} />
        <Route path="/files" element={<MyFilesPage />} />
        <Route path="/shared-with-me" element={<SharedWithMePage />} />
        <Route path="/shared-by-me" element={<SharedByMePage />} />
        <Route path="/links" element={<LinksPage />} />
        <Route path="/audit-logs" element={<AuditLogsPage />} />
        {user.role === "ADMIN" && <Route path="/admin" element={<AdminPage />} />}
        <Route path="*" element={<Navigate to="/" replace />} />
      </Route>
    </Routes>
  );
}

export default function App() {
  return (
    <AuthProvider>
      <BrowserRouter>
        <ProtectedRoutes />
      </BrowserRouter>
    </AuthProvider>
  );
}

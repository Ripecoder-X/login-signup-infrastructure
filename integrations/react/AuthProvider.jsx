// React example: authentication context provider.
// Framework note: this is a presentational example; adapt to your router/state
// library of choice. It uses the browser's fetch API only.

import { createContext, useContext, useState, useEffect } from "react";

const AuthContext = createContext(null);

const BASE_URL = import.meta.env.VITE_AUTH_BASE_URL || "http://localhost:8000";
const APP_ID = import.meta.env.VITE_AUTH_APP_ID || undefined;

async function request(path, { method = "GET", body } = {}) {
  const headers = { "Content-Type": "application/json" };
  if (APP_ID) headers["X-App-Id"] = APP_ID;
  const token = localStorage.getItem("auth_token");
  if (token) headers["Authorization"] = `Bearer ${token}`;
  const res = await fetch(`${BASE_URL}${path}`, {
    method,
    headers,
    body: body ? JSON.stringify(body) : undefined,
  });
  if (res.status === 204) return null;
  const data = await res.json().catch(() => null);
  if (!res.ok) throw new Error((data && data.message) || `Failed ${res.status}`);
  return data;
}

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const token = localStorage.getItem("auth_token");
    if (token) {
      request("/api/v1/users/me")
        .then(setUser)
        .catch(() => localStorage.removeItem("auth_token"))
        .finally(() => setLoading(false));
    } else {
      setLoading(false);
    }
  }, []);

  async function login(email, password) {
    const data = await request("/api/v1/auth/login", {
      method: "POST",
      body: { email, password },
    });
    localStorage.setItem("auth_token", data.tokens.access_token);
    localStorage.setItem("auth_refresh", data.tokens.refresh_token);
    setUser(data.user);
    return data;
  }

  async function logout() {
    await request("/api/v1/auth/logout", { method: "POST", body: {} }).catch(() => {});
    localStorage.removeItem("auth_token");
    localStorage.removeItem("auth_refresh");
    setUser(null);
  }

  async function register(email, password) {
    return request("/api/v1/auth/register", {
      method: "POST",
      body: { email, password },
    });
  }

  async function refresh() {
    const refresh = localStorage.getItem("auth_refresh");
    if (!refresh) return;
    const data = await request("/api/v1/auth/refresh", {
      method: "POST",
      body: { refresh_token: refresh },
    });
    localStorage.setItem("auth_token", data.tokens.access_token);
    localStorage.setItem("auth_refresh", data.tokens.refresh_token);
    return data;
  }

  const value = { user, loading, login, logout, register, refresh };
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used within AuthProvider");
  return ctx;
}

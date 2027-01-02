import axios from "axios";
import { useCallback, useEffect, useRef, useState } from "react";

// REACT_APP_API_URL wins when the API lives on another address. On your own PC the dev server (port 3000) talks to
// port 8000. Anywhere else the site talks to the server it was loaded from (single-container hosting).
const devServer = window.location.port === "3000";
export const API_BASE = import.meta.env.REACT_APP_API_URL || (devServer ? "http://127.0.0.1:8000" : "");

export const api = axios.create({
  baseURL: API_BASE,
  timeout: 30000,
});

// The login token lives only for this browser tab (sessionStorage) and is sent with every request.
const KEY = "cs_token";
export const getToken = () => { try { return sessionStorage.getItem(KEY); } catch { return null; } };
export const setToken = (t) => { try { sessionStorage.setItem(KEY, t); } catch { /* storage blocked: stay logged in for this page only */ } };
export const clearToken = () => { try { sessionStorage.removeItem(KEY); } catch { /* nothing to clear */ } };

api.interceptors.request.use((cfg) => {
  const t = getToken();
  if (t) cfg.headers.Authorization = `Bearer ${t}`;
  return cfg;
});

// An expired or revoked session sends the person back to the login page.
api.interceptors.response.use((r) => r, (e) => {
  if (e.response?.status === 401 && !e.config?.url?.includes("/auth/login") && getToken()) {
    clearToken();
    window.location.hash = "#/login";
  }
  return Promise.reject(e);
});

export const errorText = (e) => {
  const d = e.response?.data?.detail;
  if (typeof d === "string") return d;
  if (Array.isArray(d)) return d.map((x) => x.msg).join("; ");
  if (d) return JSON.stringify(d);
  return "Cannot reach the backend. Start it with: uvicorn app.main:app --reload";
};

// Loads a GET endpoint and refreshes it on an interval.
export function useApi(path, ms = 0) {
  const [data, setData] = useState(null);
  const [error, setError] = useState("");
  const load = useCallback(async () => {
    try {
      setData((await api.get(path)).data);
      setError("");
    } catch (e) {
      setError(errorText(e));
    }
  }, [path]);
  const ref = useRef(load);
  ref.current = load;
  useEffect(() => {
    ref.current();
    if (!ms) return;
    const t = setInterval(() => ref.current(), ms);
    return () => clearInterval(t);
  }, [path, ms]);
  return { data, error, reload: load };
}

export const SCENARIOS = [
  { id: "brute-force", label: "Brute force login" },
  { id: "port-scan", label: "Port scan" },
  { id: "privilege-escalation", label: "Privilege escalation" },
  { id: "suspicious-login", label: "Login from new country" },
  { id: "data-exfiltration", label: "Data exfiltration" },
];

export const fmtTime = (v) => (v ? new Date(v).toLocaleString() : "");
export const pretty = (s) => String(s || "").replace(/_/g, " ").toLowerCase().replace(/^./, (c) => c.toUpperCase());
// These numbers must match app/core/severity.py (a backend test fails if they drift apart).
export const riskLevel = (n) => (n >= 85 ? "critical" : n >= 65 ? "high" : n >= 40 ? "medium" : "low");

import { createContext, useContext, useEffect, useState } from "react";
import { Navigate, useLocation } from "react-router-dom";
import { api, clearToken, getToken, setToken } from "./api";

const AuthContext = createContext(null);
export const useAuth = () => useContext(AuthContext);

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [ready, setReady] = useState(!getToken());   // with no saved token there is nothing to check

  useEffect(() => {
    if (!getToken()) return;
    api.get("/auth/me")
      .then((r) => setUser(r.data))
      .catch(() => clearToken())
      .finally(() => setReady(true));
  }, []);

  const login = async (username, password) => {
    const r = await api.post("/auth/login", { username, password });
    setToken(r.data.access_token);
    setUser(r.data.user);
    return r.data.user;
  };
  const logout = () => { clearToken(); setUser(null); };

  return <AuthContext.Provider value={{ user, ready, login, logout }}>{children}</AuthContext.Provider>;
}

// Wrap a route so only logged-in people (or only admins) can open it.
export function RequireAuth({ children, admin = false }) {
  const { user, ready } = useAuth();
  const where = useLocation();
  if (!ready) return <p className="lead" style={{ padding: 40 }}>Checking your session…</p>;
  if (!user) return <Navigate to="/login" replace state={{ from: where.pathname }} />;
  if (admin && user.role !== "admin") return <Navigate to="/dashboard" replace />;
  return children;
}

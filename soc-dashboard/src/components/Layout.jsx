import { NavLink, Outlet, Link } from "react-router-dom";
import { useApi } from "../api";
import { useAuth } from "../auth";

const NAV = [
  ["/dashboard", "Dashboard"],
  ["/events", "Event console"],
  ["/incidents", "Incidents"],
  ["/detections", "Detections"],
  ["/reports", "AI reports"],
];

export default function Layout() {
  const { data: health, error } = useApi("/health", 10000);
  const { user, logout } = useAuth();
  const nav = user?.role === "admin" ? [...NAV, ["/users", "Users"], ["/audit", "Audit log"]] : NAV;
  return (
    <div className="shell">
      <aside className="side">
        <Link to="/" className="brand"><b>CS</b><div><strong>CyberSentinel</strong><small>AI security operations</small></div></Link>
        <nav>
          {nav.map(([to, label]) => (
            <NavLink key={to} to={to} className={({ isActive }) => (isActive ? "on" : "")}>{label}</NavLink>
          ))}
        </nav>
        <div className="who">
          <div className="who-row">
            <span className="avatar" aria-hidden="true">{(user?.username || "?").slice(0, 1).toUpperCase()}</span>
            <div className="who-text">
              <strong>{user?.username}</strong>
              <small>{user?.role === "admin" ? "Administrator" : "Analyst · view only"}</small>
            </div>
          </div>
          <button className="logout" onClick={logout}>Log out</button>
        </div>
      </aside>
      <main className="main">
        {error && <div className="banner">{error}</div>}
        {health?.demo && <div className="banner demo-note">Public demo with sample data. The attacks you see are simulated and nothing real is being monitored. Data resets when the server restarts.</div>}
        <Outlet />
      </main>
    </div>
  );
}

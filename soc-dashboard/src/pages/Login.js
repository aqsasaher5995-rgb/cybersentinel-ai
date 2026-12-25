import { useState } from "react";
import { Link, Navigate, useLocation, useNavigate } from "react-router-dom";
import { errorText, useApi } from "../api";
import { useAuth } from "../auth";

export default function Login() {
  const { user, login } = useAuth();
  const demo = useApi("/health").data?.demo_login;
  const nav = useNavigate();
  const from = useLocation().state?.from || "/dashboard";
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");

  if (user) return <Navigate to={from} replace />;

  const submit = async (e) => {
    e.preventDefault(); setBusy(true); setErr("");
    try { await login(username, password); nav(from, { replace: true }); }
    catch (x) { setErr(errorText(x)); }
    setBusy(false);
  };

  return (
    <div className="login">
      <form className="panel" onSubmit={submit}>
        <Link to="/" className="brand"><b>CS</b><strong>CyberSentinel AI</strong></Link>
        <h1 className="page-title">Sign in</h1>
        <p className="lead">Accounts are created by an administrator.</p>
        <label>Username<input value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username" autoFocus required /></label>
        <label>Password<input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" required /></label>
        {demo && (
          <div className="banner demo-note"><span>Try the demo: username <b>{demo.username}</b>, password <b>{demo.password}</b></span>
            <button type="button" className="btn ghost" onClick={() => { setUsername(demo.username); setPassword(demo.password); }}>Fill in</button>
          </div>
        )}
        {err && <div className="banner">{err}</div>}
        <button className="btn" disabled={busy}>{busy ? "Signing in…" : "Sign in"}</button>
      </form>
    </div>
  );
}

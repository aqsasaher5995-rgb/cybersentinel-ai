import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { api, errorText, pretty, useApi } from "../api";
import { RiskRing, Tag } from "../components/ui";
import { useAuth } from "../auth";

const STEPS = [
  ["Ingest", "Events arrive from any log source through one validated API."],
  ["Detect", "Rules flag brute force, port scans, privilege escalation, odd logins and large uploads."],
  ["Correlate", "Activity from the same IP over five minutes is linked into patterns."],
  ["Score", "Detection severity, correlation and threat intel become a 0 to 100 risk score."],
  ["Respond", "Any detection or correlated pattern opens an incident, and an AI analyst writes the report."],
];

export default function Landing() {
  const { user } = useAuth();
  const health = useApi("/health");
  const nav = useNavigate();
  const [result, setResult] = useState(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");

  const run = async () => {
    if (!user) return nav("/login");
    if (user.role !== "admin" && !health.data?.demo) return setErr("Only admins can run simulated attacks.");
    setBusy(true); setErr("");
    try { setResult((await api.post("/simulate/brute-force")).data); }
    catch (e) { setErr(errorText(e)); }
    setBusy(false);
  };

  return (
    <div className="landing">
      <header className="topbar">
        <div className="brand"><b>CS</b><strong>CyberSentinel AI</strong></div>
        <nav><Link to="/dashboard">Dashboard</Link><Link to="/reports">AI reports</Link>{user ? null : <Link to="/login">Sign in</Link>}</nav>
      </header>

      <section className="hero">
        <div>
          <h1>Catch the attack. Then read the report.</h1>
          <p>CyberSentinel is a small security operations platform. It detects suspicious events, scores the risk, opens incidents, and has an AI analyst explain what happened and what to do next.</p>
          <div className="row">
            <Link className="btn" to="/dashboard">Open the dashboard</Link>
            <button className="btn ghost" onClick={run} disabled={busy}>{busy ? "Running…" : user ? "Run a brute-force attack" : "Sign in to run a demo"}</button>
          </div>
        </div>
        <div className="demo">
          {!result && !err && <div className="empty"><strong>Live demo</strong><p>{user ? "Press “Run a brute-force attack” to send a real event through the pipeline." : "Sign in (the demo login works) to send a simulated attack through the pipeline and read the AI report."}</p></div>}
          {err && <div className="banner">{err}</div>}
          {result && (
            <>
              <RiskRing score={result.risk_score} />
              <div className="demo-info">
                <Tag level={result.detections[0]?.severity || "low"}>{pretty(result.detections[0]?.type || "No detection")}</Tag>
                <p>{result.detections[0]?.reason}</p>
                <small>{result.event.source_ip} → {result.event.target_system}</small>
                <Link className="link" to={`/events/${result.event_id}`}>Read the AI report</Link>
              </div>
            </>
          )}
        </div>
      </section>

      <section className="pipeline">
        <h2>What happens to every event</h2>
        <ol>{STEPS.map(([t, d], i) => <li key={t}><span>{i + 1}</span><strong>{t}</strong><p>{d}</p></li>)}</ol>
      </section>

      <section className="split">
        <div><h2>Run the AI on your own machine</h2><p>The AI analyst can use a local model through Ollama, so event data does not need to go to a cloud service. A built-in template analyst keeps things working where no model is installed.</p></div>
        <div><h2>Small enough to understand, easy to extend</h2><p>FastAPI backend, React frontend, SQLite storage, 130 automated tests. Each stage is a small module, so adding a new detection rule takes a few lines.</p></div>
      </section>
    </div>
  );
}

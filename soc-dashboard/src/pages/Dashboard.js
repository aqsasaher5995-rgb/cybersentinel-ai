import { useState } from "react";
import { Link } from "react-router-dom";
import { api, errorText, SCENARIOS, useApi, pretty, fmtTime } from "../api";
import { Empty, EventsTable, Panel, Tag } from "../components/ui";
import { useAuth } from "../auth";

export default function Dashboard() {
  const { user } = useAuth();
  const health = useApi("/health");
  const stats = useApi("/stats", 3000);
  const events = useApi("/events", 3000);
  const incidents = useApi("/incidents", 3000);
  const [busy, setBusy] = useState("");
  const [err, setErr] = useState("");

  const simulate = async (id) => {
    setBusy(id); setErr("");
    try { await api.post(`/simulate/${id}`); stats.reload(); events.reload(); incidents.reload(); }
    catch (e) { setErr(errorText(e)); }
    setBusy("");
  };

  const s = stats.data || { events: 0, high_risk: 0, open_incidents: 0, reports_ready: 0, by_type: {} };
  const types = Object.entries(s.by_type);
  const max = Math.max(1, ...types.map(([, n]) => n));

  return (
    <>
      <h1 className="page-title">Dashboard</h1>
      <p className="lead">Live view of everything the pipeline has processed.</p>

      <div className="cards">
        {[["Events processed", s.events], ["High-risk events", s.high_risk], ["Open incidents", s.open_incidents], ["AI reports ready", s.reports_ready]].map(([l, n]) => (
          <div className="card" key={l}><span>{l}</span><strong>{n}</strong></div>
        ))}
      </div>

      {(user?.role === "admin" || health.data?.demo) && (
      <Panel title="Simulate an attack" aside={err && <span className="err">{err}</span>}>
        <div className="row wrap">
          {SCENARIOS.map((x) => (
            <button key={x.id} className="btn ghost" disabled={!!busy} onClick={() => simulate(x.id)}>{busy === x.id ? "Sending…" : x.label}</button>
          ))}
        </div>
      </Panel>
      )}

      <div className="two">
        <Panel title="Events by type">
          {types.length === 0 ? <Empty title="Nothing to chart" hint="Simulate an attack to see activity here." /> : (
            <div className="bars">
              {types.map(([t, n]) => (
                <div key={t}><span>{pretty(t)}</span><i style={{ width: `${(n / max) * 100}%` }} /><b>{n}</b></div>
              ))}
            </div>
          )}
        </Panel>
        <Panel title="Latest incidents" aside={<Link className="link" to="/incidents">View all</Link>}>
          {!incidents.data?.length ? <Empty title="No incidents" hint="Incidents open when a detection fires." /> : (
            <ul className="list">
              {incidents.data.slice(0, 5).map((i) => (
                <li key={i.incident_id}>
                  <Link className="link" to={`/events/${i.event_id}`}>{i.title}</Link>
                  <Tag level={i.severity}>{i.severity}</Tag>
                  <small className="muted">{fmtTime(i.created_at)}</small>
                </li>
              ))}
            </ul>
          )}
        </Panel>
      </div>

      <Panel title="Recent events" aside={<Link className="link" to="/events">Open event console</Link>}>
        <EventsTable events={events.data?.slice(0, 6)} />
      </Panel>
    </>
  );
}

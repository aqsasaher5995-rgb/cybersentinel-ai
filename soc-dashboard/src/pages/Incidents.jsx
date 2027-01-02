import { useState } from "react";
import { Link } from "react-router-dom";
import { api, errorText, fmtTime, useApi } from "../api";
import { useAuth } from "../auth";
import { Empty, Panel, Tag } from "../components/ui";

const STATUSES = [["OPEN", "Open"], ["ACKNOWLEDGED", "Acknowledged"], ["CLOSED", "Closed"]];
const VIEWS = [["active", "Active"], ["closed", "Closed"], ["all", "All"]];
const inView = (view, i) => view === "all" || (view === "closed" ? i.status === "CLOSED" : i.status !== "CLOSED");

export default function Incidents() {
  const { user } = useAuth();
  const { data, reload } = useApi("/incidents", 3000);
  const [view, setView] = useState("active");
  const [err, setErr] = useState("");
  const isAdmin = user?.role === "admin";
  const all = data || [];
  const shown = all.filter((i) => inView(view, i));

  const change = async (id, status) => {
    setErr("");
    try { await api.patch(`/incidents/${id}`, { status }); reload(); }
    catch (x) { setErr(errorText(x)); }
  };

  return (
    <>
      <h1 className="page-title">Incidents</h1>
      <p className="lead">Every detection or correlated pattern opens an incident for review.{isAdmin ? " Acknowledge or close them here." : ""}</p>
      <Panel title="Incidents" aside={<span className="muted">{shown.length} shown</span>}>
        <div className="tabs" role="tablist">
          {VIEWS.map(([key, label]) => (
            <button key={key} role="tab" aria-selected={view === key} className={`tab${view === key ? " on" : ""}`} onClick={() => setView(key)}>
              {label} <span className="muted">{all.filter((i) => inView(key, i)).length}</span>
            </button>
          ))}
        </div>
        {err && <div className="banner">{err}</div>}
        {!shown.length ? <Empty title={all.length ? "Nothing in this view" : "No incidents yet"} hint={all.length ? "Try another tab." : "Simulate an attack on the dashboard to open one."} /> : (
          <div className="scroll"><table>
            <thead><tr><th>Opened</th><th>Incident</th><th>Target</th><th>Severity</th><th>Risk</th><th>Status</th><th>Events</th><th>Alerts</th></tr></thead>
            <tbody>{shown.map((i) => (
              <tr key={i.incident_id} className={i.status === "CLOSED" ? "closed-row" : ""}>
                <td className="muted">{fmtTime(i.created_at)}</td>
                <td><Link className="link" to={`/events/${i.event_id}`}>{i.title}</Link></td>
                <td>{i.target_system}</td>
                <td><Tag level={i.severity}>{i.severity}</Tag></td>
                <td>{i.risk_score}</td>
                <td>{isAdmin ? (
                  <select className="status-select" aria-label={`Status of ${i.title}`} value={i.status} onChange={(e) => change(i.incident_id, e.target.value)}>
                    {STATUSES.map(([v, label]) => <option key={v} value={v}>{label}</option>)}
                  </select>
                ) : (STATUSES.find(([v]) => v === i.status)?.[1] || i.status)}</td>
                <td>{i.event_count ?? 1}</td><td>{i.alerts?.length ?? 0}</td>
              </tr>))}</tbody>
          </table></div>
        )}
      </Panel>
    </>
  );
}

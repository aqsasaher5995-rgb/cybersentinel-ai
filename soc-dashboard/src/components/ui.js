import { Link } from "react-router-dom";
import { riskLevel, pretty, fmtTime } from "../api";

export const Tag = ({ level, children }) => (
  <span className={`tag tag-${String(level).toLowerCase()}`}>{children}</span>
);

export const RiskRing = ({ score, size = 132 }) => (
  <div className={`ring ring-${riskLevel(score)}`} style={{ width: size, height: size, "--p": `${score}%` }}>
    <div><strong>{score}</strong><span>of 100</span></div>
  </div>
);

export const Empty = ({ title, hint, children }) => (
  <div className="empty"><strong>{title}</strong><p>{hint}</p>{children}</div>
);

export const Panel = ({ title, aside, children, className = "" }) => (
  <section className={`panel ${className}`}>
    <header><h3>{title}</h3>{aside}</header>
    {children}
  </section>
);

export const AiTag = ({ status }) => (
  <span className={`ai ai-${status}`}>{status === "completed" ? "Report ready" : status === "failed" ? "Failed" : "Writing…"}</span>
);

export function EventsTable({ events }) {
  if (!events?.length) return <Empty title="No events yet" hint="Run a simulated attack or submit your own event." />;
  return (
    <div className="scroll">
      <table>
        <thead><tr><th>Time</th><th>Event</th><th>Source</th><th>Target</th><th>Risk</th><th>Detections</th><th>AI report</th></tr></thead>
        <tbody>
          {events.map((e) => (
            <tr key={e.event_id}>
              <td className="muted">{fmtTime(e.created_at)}</td>
              <td><Link className="link" to={`/events/${e.event_id}`}>{pretty(e.event.event_type)}</Link></td>
              <td>{e.event.source_ip}</td>
              <td>{e.event.target_system}</td>
              <td><Tag level={riskLevel(e.risk_score)}>{e.risk_score}</Tag></td>
              <td>{e.detections.length ? e.detections.map((d) => pretty(d.type)).join(", ") : <span className="muted">None</span>}</td>
              <td><AiTag status={e.ai_status} /></td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

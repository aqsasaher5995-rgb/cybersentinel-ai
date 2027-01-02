import { Link, useParams } from "react-router-dom";
import { useApi, pretty, fmtTime } from "../api";
import { AiTag, Empty, Panel, RiskRing, Tag } from "../components/ui";

// Models write headings in slightly different ways: "2. ATTACK TYPE", "2. ATTACK TYPE:", "**2. ATTACK TYPE:** text".
const SECTION = /\n(?=[#* ]*[1-8][.)]\s*\**(?:THREAT|ATTACK|SEVERITY|TECHNICAL|RISK|INVESTIGATION|MITIGATION|FINAL))/;
const HEADING = /^[#* ]*[1-8][.)]\s*\**([A-Z][A-Z ]*[A-Z])\**\s*:?\**\s*(.*)$/;

export function ReportBody({ text }) {
  return (
    <div className="report">
      {text.trim().split(SECTION).map((p, i) => {
        const [first, ...rest] = p.trim().split("\n");
        const m = first.match(HEADING);
        const body = (m ? [m[2], ...rest] : [first, ...rest]).join("\n").trim();
        return <section key={i}>{m && <h4>{m[1]}</h4>}<p>{body}</p></section>;
      })}
    </div>
  );
}

export default function EventDetail() {
  const { id } = useParams();
  const ev = useApi(`/events/${id}`, 2500);
  const rep = useApi(`/ai-analysis/${id}`, 2500);
  const r = ev.data;

  if (ev.error && !r) return <Empty title="Event not found" hint="It may have been cleared. Go back to the event console."><Link className="btn" to="/events">Back to events</Link></Empty>;
  if (!r) return <p className="lead">Loading…</p>;

  const status = rep.data?.status || r.ai_status;
  return (
    <>
      <Link className="link" to="/events">← All events</Link>
      <h1 className="page-title">{pretty(r.event.event_type)} from {r.event.source_ip}</h1>
      <p className="lead">{fmtTime(r.created_at)} · target {r.event.target_system} · event {r.event_id.slice(0, 8)}</p>

      <div className="two wide-left">
        <Panel title="Risk assessment">
          <div className="center"><RiskRing score={r.risk_score} /></div>
          <dl className="facts">
            <dt>Threat intel</dt><dd>{r.enrichment.reputation} · {r.enrichment.geo}</dd>
            <dt>Severity hint</dt><dd>{r.event.severity_hint}</dd>
            <dt>Correlation</dt><dd>{r.correlation ? `${pretty(r.correlation.type)} (${Math.round(r.correlation.confidence * 100)}% confidence)` : "None"}</dd>
          </dl>
        </Panel>
        <div>
          <Panel title="Detections">
            {r.detections.length === 0 ? <Empty title="No single rule matched" hint={r.correlation ? "But it is part of a pattern, see Correlation. Related events from this source add up." : "This event looks normal against the current rules."} /> : (
              <ul className="list">{r.detections.map((d) => <li key={d.type}><strong>{pretty(d.type)}</strong><Tag level={d.severity}>{d.severity}</Tag><p>{d.reason}</p></li>)}</ul>
            )}
          </Panel>
          <Panel title="Incident">
            {!r.incident ? <Empty title="No incident opened" hint="Incidents open when a detection or correlation fires." /> : (
              <dl className="facts"><dt>Title</dt><dd>{r.incident.title}</dd><dt>Status</dt><dd>{r.incident.status}</dd><dt>Severity</dt><dd><Tag level={r.incident.severity}>{r.incident.severity}</Tag></dd></dl>
            )}
          </Panel>
        </div>
      </div>

      <Panel title="AI threat report" aside={<AiTag status={status} />}>
        {status === "completed" && rep.data?.analysis ? <ReportBody text={rep.data.analysis} />
          : status === "failed" ? <Empty title="Report failed" hint={rep.data?.analysis || "Check that Ollama is running, or set AI_MODE=demo."} />
          : <Empty title="The analyst is writing" hint="This page refreshes on its own." />}
      </Panel>
    </>
  );
}
import { Link } from "react-router-dom";
import { useApi, pretty, fmtTime } from "../api";
import { AiTag, Empty, Panel } from "../components/ui";

const summary = (t) => (t || "").split("\n").slice(1, 3).join(" ").trim();

export default function Reports() {
  const reports = useApi("/reports", 3000);
  const events = useApi("/events", 3000);
  const byId = Object.fromEntries((events.data || []).map((e) => [e.event_id, e]));
  return (
    <>
      <h1 className="page-title">AI reports</h1>
      <p className="lead">Analyst-style write-ups generated for every event.</p>
      <Panel title="Reports" aside={<span className="muted">{reports.data?.length ?? 0} total</span>}>
        {!reports.data?.length ? <Empty title="No reports yet" hint="A report is written automatically for each event you submit." /> : (
          <ul className="list reports">
            {reports.data.map((r) => {
              const e = byId[r.event_id];
              return (
                <li key={r.event_id}>
                  <div><Link className="link" to={`/events/${r.event_id}`}>{e ? `${pretty(e.event.event_type)} from ${e.event.source_ip}` : r.event_id.slice(0, 8)}</Link>
                    <small className="muted"> {fmtTime(r.completed_at || e?.created_at)}</small></div>
                  <AiTag status={r.status} />
                  <p>{summary(r.analysis)}</p>
                </li>
              );
            })}
          </ul>
        )}
      </Panel>
    </>
  );
}

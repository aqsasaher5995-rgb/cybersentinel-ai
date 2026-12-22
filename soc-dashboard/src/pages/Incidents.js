import { Link } from "react-router-dom";
import { useApi, fmtTime } from "../api";
import { Empty, Panel, Tag } from "../components/ui";

export default function Incidents() {
  const { data } = useApi("/incidents", 3000);
  return (
    <>
      <h1 className="page-title">Incidents</h1>
      <p className="lead">Every detection or correlated pattern opens an incident for review.</p>
      <Panel title="Open and past incidents" aside={<span className="muted">{data?.length ?? 0} total</span>}>
        {!data?.length ? <Empty title="No incidents yet" hint="Simulate an attack on the dashboard to open one." /> : (
          <div className="scroll"><table>
            <thead><tr><th>Opened</th><th>Incident</th><th>Target</th><th>Severity</th><th>Risk</th><th>Status</th><th>Events</th><th>Alerts</th></tr></thead>
            <tbody>{data.map((i) => (
              <tr key={i.incident_id}>
                <td className="muted">{fmtTime(i.created_at)}</td>
                <td><Link className="link" to={`/events/${i.event_id}`}>{i.title}</Link></td>
                <td>{i.target_system}</td>
                <td><Tag level={i.severity}>{i.severity}</Tag></td>
                <td>{i.risk_score}</td><td>{i.status}</td><td>{i.event_count ?? 1}</td><td>{i.alerts?.length ?? 0}</td>
              </tr>))}</tbody>
          </table></div>
        )}
      </Panel>
    </>
  );
}

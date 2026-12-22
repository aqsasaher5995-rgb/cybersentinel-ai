import { useApi } from "../api";
import { Panel, Tag } from "../components/ui";

export default function Detections() {
  const { data } = useApi("/rules", 4000);
  return (
    <>
      <h1 className="page-title">Detections</h1>
      <p className="lead">The rules the engine runs on every event, and how often each has fired.</p>
      <Panel title="Detection rules">
        <div className="scroll"><table>
          <thead><tr><th>Rule</th><th>Severity</th><th>Triggers when</th><th>Hits</th></tr></thead>
          <tbody>{(data || []).map((r) => (
            <tr key={r.id}><td><strong>{r.title}</strong><br /><small className="muted">{r.id}</small></td><td><Tag level={r.severity}>{r.severity}</Tag></td><td>{r.logic}</td><td>{r.hits}</td></tr>
          ))}</tbody>
        </table></div>
      </Panel>
    </>
  );
}

import { fmtTime, pretty, useApi } from "../api";
import { Empty, Panel } from "../components/ui";

export default function Audit() {
  const log = useApi("/auth/audit", 10000);
  return (
    <>
      <h1 className="page-title">Audit log</h1>
      <p className="lead">Who did what, and from where. The latest 500 entries.</p>
      <Panel title="Activity">
        {log.error && <div className="banner">{log.error}</div>}
        {!log.data?.length ? <Empty title="Nothing recorded yet" hint="Sign-ins and changes show up here." /> : (
          <div className="scroll"><table><thead><tr><th>Time</th><th>User</th><th>Action</th><th>Target</th><th>IP address</th></tr></thead><tbody>
            {log.data.map((x, i) => (
              <tr key={`${x.time}-${i}`}>
                <td className="muted">{fmtTime(x.time)}</td><td>{x.actor}</td><td>{pretty(x.action)}</td><td>{x.target}</td><td>{x.ip}</td>
              </tr>
            ))}
          </tbody></table></div>
        )}
      </Panel>
    </>
  );
}

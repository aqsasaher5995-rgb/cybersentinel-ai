import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { api, errorText, useApi } from "../api";
import { EventsTable, Panel } from "../components/ui";
import { useAuth } from "../auth";

const TYPES = {
  LOGIN_FAILED: { label: "Failed logins", field: "attempts", kind: "number", def: 10, text: "Number of attempts" },
  PORT_SCAN: { label: "Port scan", field: "ports_scanned", kind: "number", def: 120, text: "Ports scanned" },
  PRIVILEGE_ESCALATION: { label: "Privilege escalation", field: "account", kind: "text", def: "svc-backup", text: "Account name" },
  LOGIN_SUCCESS: { label: "Successful login", field: "new_country", kind: "check", def: true, text: "Login came from a new country" },
  DATA_TRANSFER: { label: "Data transfer", field: "megabytes", kind: "number", def: 900, text: "Megabytes sent to an external host" },
};

export default function Events() {
  const { user } = useAuth();
  const events = useApi("/events", 3000);
  const nav = useNavigate();
  const [type, setType] = useState("LOGIN_FAILED");
  const [ip, setIp] = useState("192.168.1.105");
  const [target, setTarget] = useState("SOC-Server");
  const [sev, setSev] = useState("HIGH");
  const [value, setValue] = useState(TYPES.LOGIN_FAILED.def);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const t = TYPES[type];

  const pick = (v) => { setType(v); setValue(TYPES[v].def); };

  const submit = async (e) => {
    e.preventDefault(); setBusy(true); setErr("");
    const metadata = { [t.field]: t.kind === "number" ? Number(value) : value };
    if (type === "LOGIN_SUCCESS") metadata.country = "Unknown";
    if (type === "DATA_TRANSFER") metadata.external = true;
    try {
      const r = await api.post("/ingest", { event_type: type, source_ip: ip.trim(), target_system: target.trim(), severity_hint: sev, metadata });
      nav(`/events/${r.data.event_id}`);
    } catch (x) { setErr(errorText(x)); }
    setBusy(false);
  };

  return (
    <>
      <h1 className="page-title">Event console</h1>
      <p className="lead">{user?.role === "admin" ? "Send an event through the pipeline and see how it is detected and scored." : "Every event the pipeline has processed."}</p>
      {user?.role === "admin" && <Panel title="Submit a security event">
        <form className="form" onSubmit={submit}>
          <label>Event type<select value={type} onChange={(e) => pick(e.target.value)}>{Object.entries(TYPES).map(([k, v]) => <option key={k} value={k}>{v.label}</option>)}</select></label>
          <label>Severity hint<select value={sev} onChange={(e) => setSev(e.target.value)}>{["LOW", "MEDIUM", "HIGH", "CRITICAL"].map((x) => <option key={x}>{x}</option>)}</select></label>
          <label>Source IP<input value={ip} onChange={(e) => setIp(e.target.value)} required minLength={7} /></label>
          <label>Target system<input value={target} onChange={(e) => setTarget(e.target.value)} required /></label>
          <label className="wide">{t.text}
            {t.kind === "check"
              ? <input type="checkbox" checked={value} onChange={(e) => setValue(e.target.checked)} />
              : <input type={t.kind} value={value} onChange={(e) => setValue(e.target.value)} required />}
          </label>
          <div className="wide row"><button className="btn" disabled={busy}>{busy ? "Analysing…" : "Analyse event"}</button>{err && <span className="err">{err}</span>}</div>
        </form>
      </Panel>}
      <Panel title="All events" aside={<span className="muted">{events.data?.length ?? 0} total</span>}>
        <EventsTable events={events.data} />
      </Panel>
    </>
  );
}

import { useState } from "react";
import { api, errorText, fmtTime, useApi } from "../api";
import { useAuth } from "../auth";
import { Empty, Panel, Tag } from "../components/ui";

export default function Users() {
  const { user: me } = useAuth();
  const users = useApi("/auth/users");
  const [form, setForm] = useState({ username: "", password: "", role: "analyst" });
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState({ text: "", bad: false });
  const set = (k) => (e) => setForm({ ...form, [k]: e.target.value });

  const create = async (e) => {
    e.preventDefault(); setBusy(true); setMsg({ text: "", bad: false });
    try {
      await api.post("/auth/users", form);
      setMsg({ text: `Created ${form.username.trim().toLowerCase()}.`, bad: false });
      setForm({ username: "", password: "", role: "analyst" });
      users.reload();
    } catch (x) { setMsg({ text: errorText(x), bad: true }); }
    setBusy(false);
  };

  const remove = async (name) => {
    if (!window.confirm(`Delete the account "${name}"? They will be logged out immediately.`)) return;
    try { await api.delete(`/auth/users/${encodeURIComponent(name)}`); users.reload(); setMsg({ text: `Deleted ${name}.`, bad: false }); }
    catch (x) { setMsg({ text: errorText(x), bad: true }); }
  };

  return (
    <>
      <h1 className="page-title">Users</h1>
      <p className="lead">Admins can see everything and run tests. Analysts can only view.</p>
      <Panel title="Add a user">
        <form className="form" onSubmit={create}>
          <label>Username<input value={form.username} onChange={set("username")} required minLength={3} maxLength={32} autoComplete="off" /></label>
          <label>Role<select value={form.role} onChange={set("role")}><option value="analyst">Analyst (view only)</option><option value="admin">Admin</option></select></label>
          <label className="wide">Password (10 or more characters)<input type="password" value={form.password} onChange={set("password")} required minLength={10} autoComplete="new-password" /></label>
          <div className="wide row"><button className="btn" disabled={busy}>{busy ? "Creating…" : "Create user"}</button>{msg.text && <span className={msg.bad ? "err" : "muted"}>{msg.text}</span>}</div>
        </form>
      </Panel>
      <Panel title="Accounts" aside={<span className="muted">{users.data?.length ?? 0} total</span>}>
        {users.error && <div className="banner">{users.error}</div>}
        {users.data?.length === 0 ? <Empty title="No users" hint="Create one above." /> : (
          <div className="scroll"><table className="table"><thead><tr><th>Username</th><th>Role</th><th>Created</th><th /></tr></thead><tbody>
            {(users.data || []).map((u) => (
              <tr key={u.username}>
                <td>{u.username}{u.username === me.username && <span className="muted"> (you)</span>}</td>
                <td><Tag level={u.role === "admin" ? "high" : "low"}>{u.role}</Tag></td>
                <td>{fmtTime(u.created_at)}</td>
                <td>{u.username !== me.username && <button className="btn ghost" onClick={() => remove(u.username)}>Delete</button>}</td>
              </tr>
            ))}
          </tbody></table></div>
        )}
      </Panel>
    </>
  );
}

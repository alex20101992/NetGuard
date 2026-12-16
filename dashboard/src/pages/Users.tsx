import { useState } from "react";
import { api, fmtDateTime, ROLE_LABELS, type Role, type User } from "../api";
import { useMe } from "../auth";
import { ErrorBox, useAsync } from "../components";
import { Table } from "../table";

const ROLE_HELP: Record<Role, string> = {
  Admin: "Tot: utilizatori, setări, token de înrolare, revocare stații, threat intel.",
  Operator: "Monitorizare + blocări, izolare, gestionarea alertelor.",
  Viewer: "Doar vizualizare (auditori, management).",
};

export default function Users() {
  const { me } = useMe();
  const { data, error, reload } = useAsync(() => api<User[]>("/api/users"), []);
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState<Role>("Operator");
  const [msg, setMsg] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);

  const run = async (fn: () => Promise<unknown>, ok?: string) => {
    setErr(null);
    setMsg(null);
    try {
      await fn();
      if (ok) setMsg(ok);
      reload();
    } catch (e) {
      setErr((e as Error).message);
    }
  };

  const create = (e: React.FormEvent) => {
    e.preventDefault();
    run(async () => {
      await api("/api/users", "POST", { username, password, role });
      setUsername("");
      setPassword("");
    }, "Utilizator creat.");
  };

  return (
    <div>
      <h2>Utilizatori și roluri</h2>
      <form className="card form" onSubmit={create}>
        <h3>Utilizator nou</h3>
        <div className="form-grid">
          <label className="field"><span>Utilizator</span>
            <input value={username} onChange={(e) => setUsername(e.target.value)} required pattern="[a-zA-Z0-9._\-]{3,64}" autoComplete="off" /></label>
          <label className="field"><span>Parolă inițială (min. 12)</span>
            <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} required minLength={12} autoComplete="new-password" /></label>
          <label className="field"><span>Rol</span>
            <select value={role} onChange={(e) => setRole(e.target.value as Role)}>
              {(Object.keys(ROLE_LABELS) as Role[]).map((r) => <option key={r} value={r}>{ROLE_LABELS[r]}</option>)}
            </select></label>
        </div>
        <p className="muted small">{ROLE_HELP[role]}</p>
        <button type="submit" className="primary">Creează</button>
      </form>
      <ErrorBox error={error ?? err} />
      {msg && <div className="ok-msg">{msg}</div>}

      <div className="table-wrap">
        <Table>
          <thead><tr><th>Utilizator</th><th>Rol</th><th>MFA</th><th>Stare</th><th>Creat</th><th>Acțiuni</th></tr></thead>
          <tbody>
            {(data ?? []).map((u) => {
              const self = u.username === me?.username;
              return (
                <tr key={u.id} className={u.disabled ? "closed" : undefined}>
                  <td><b>{u.username}</b>{self && <span className="muted small"> (tu)</span>}</td>
                  <td>
                    <select value={u.role} disabled={self}
                      onChange={(e) => run(() => api(`/api/users/${u.id}`, "PUT", { role: e.target.value }), "Rol actualizat.")}>
                      {(Object.keys(ROLE_LABELS) as Role[]).map((r) => <option key={r} value={r}>{ROLE_LABELS[r]}</option>)}
                    </select>
                  </td>
                  <td>{u.mfaEnabled ? <span className="badge good">activ</span> : <span className="badge warnb">inactiv</span>}</td>
                  <td>{u.disabled ? <span className="badge bad">dezactivat</span> : <span className="badge good">activ</span>}</td>
                  <td className="small">{fmtDateTime(u.createdAt)}</td>
                  <td className="actions">
                    {!self && (
                      <button onClick={() => run(() => api(`/api/users/${u.id}`, "PUT", { disabled: !u.disabled }))}>
                        {u.disabled ? "Activează" : "Dezactivează"}
                      </button>
                    )}
                    <button onClick={() => {
                      const p = prompt(`Parolă nouă pentru ${u.username} (min. 12 caractere):`);
                      if (p) run(() => api(`/api/users/${u.id}/password`, "POST", { newPassword: p }), "Parolă resetată.");
                    }}>Resetează parola</button>
                    {u.mfaEnabled && (
                      <button onClick={() => confirm(`Resetezi MFA pentru ${u.username}? Va trebui reconfigurat.`) &&
                        run(() => api(`/api/users/${u.id}/reset-mfa`, "POST"), "MFA resetat.")}>Resetează MFA</button>
                    )}
                    {!self && (
                      <button className="danger" onClick={() => confirm(`Ștergi utilizatorul ${u.username}?`) &&
                        run(() => api(`/api/users/${u.id}`, "DELETE"), "Utilizator șters.")}>Șterge</button>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </Table>
      </div>
    </div>
  );
}

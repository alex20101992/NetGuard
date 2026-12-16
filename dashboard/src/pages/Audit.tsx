import { api, fmtDateTime, type AuditEntry } from "../api";
import { ErrorBox, useAsync } from "../components";
import { Table } from "../table";

export default function Audit() {
  const { data, error, reload } = useAsync(() => api<AuditEntry[]>("/api/audit"), []);
  return (
    <div>
      <h2>Jurnal de audit <button onClick={reload}>↻</button></h2>
      <p className="muted small">Fiecare acțiune administrativă și fiecare autentificare este înregistrată (cine, ce, când, de unde).</p>
      <ErrorBox error={error} />
      <div className="table-wrap">
        <Table>
          <thead><tr><th>Data</th><th>Utilizator</th><th>Acțiune</th><th>Detalii</th><th>IP</th></tr></thead>
          <tbody>
            {(data ?? []).map((a) => (
              <tr key={a.id} className={a.action.includes("failed") || a.action.includes("denied") ? "row-bad" : undefined}>
                <td className="mono small">{fmtDateTime(a.timestamp)}</td>
                <td>{a.user}</td>
                <td className="mono small">{a.action}</td>
                <td className="small">{a.details}</td>
                <td className="mono small">{a.ip}</td>
              </tr>
            ))}
          </tbody>
        </Table>
      </div>
    </div>
  );
}

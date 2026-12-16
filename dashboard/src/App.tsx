import { useCallback, useEffect, useState } from "react";
import { api, type Alert, type Me } from "./api";
import { MeContext } from "./auth";
import { SeverityBadge } from "./components";
import { startLive, stopLive, subscribe } from "./live";
import Overview from "./pages/Overview";
import Live from "./pages/Live";
import { EndpointDetail, EndpointList } from "./pages/Endpoints";
import Alerts from "./pages/Alerts";
import Notifications from "./pages/Notifications";
import Incidents from "./pages/Incidents";
import Processes from "./pages/Processes";
import Integrations from "./pages/Integrations";
import Rules from "./pages/Rules";
import Groups from "./pages/Groups";
import BlockPage from "./pages/BlockPage";
import Categories from "./pages/Categories";
import LinkCheck from "./pages/LinkCheck";
import ThreatIntel from "./pages/ThreatIntel";
import Dns from "./pages/Dns";
import Audit from "./pages/Audit";
import Users from "./pages/Users";
import Settings from "./pages/Settings";
import Sidebar, { Brand } from "./Sidebar";

function useHashRoute() {
  const get = () => window.location.hash.replace(/^#/, "") || "/overview";
  const [route, setRoute] = useState(get);
  useEffect(() => {
    const on = () => setRoute(get());
    window.addEventListener("hashchange", on);
    return () => window.removeEventListener("hashchange", on);
  }, []);
  return [route, (p: string) => (window.location.hash = p)] as const;
}

function Login({ onLogin }: { onLogin: () => void }) {
  const [username, setUsername] = useState("admin");
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [mfa, setMfa] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const r = await api<{ mfaRequired?: boolean }>("/api/auth/login", "POST", {
        username, password, totpCode: mfa ? code : undefined,
      });
      if (r?.mfaRequired) {
        setMfa(true);
        return;
      }
      onLogin();
    } catch (err) {
      const msg = (err as Error).message;
      setError(msg === "Neautentificat" ? "Utilizator sau parolă greșită." : msg);
      if (mfa) setCode("");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="login">
      <form className="card" onSubmit={submit}>
        <Brand big />
        <p className="muted small">Consolă de monitorizare și control al traficului de rețea</p>
        {!mfa ? (
          <>
            <label className="field"><span>Utilizator</span>
              <input value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username" required /></label>
            <label className="field"><span>Parolă</span>
              <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" required autoFocus /></label>
          </>
        ) : (
          <label className="field"><span>Cod din aplicația de autentificare</span>
            <input value={code} onChange={(e) => setCode(e.target.value)} inputMode="numeric" autoComplete="one-time-code"
              pattern="[0-9 ]{6,7}" required autoFocus placeholder="123456" /></label>
        )}
        {error && <div className="error">{error}</div>}
        <button className="primary" disabled={busy}>{busy ? "Se verifică…" : mfa ? "Verifică codul" : "Autentificare"}</button>
        {mfa && <button type="button" style={{ marginTop: 8 }} onClick={() => { setMfa(false); setCode(""); }}>Înapoi</button>}
      </form>
    </div>
  );
}

interface Toast { id: number; alert: Alert }

export default function App() {
  const [me, setMe] = useState<Me | null | undefined>(undefined);
  const [route, navigate] = useHashRoute();
  const [liveStatus, setLiveStatus] = useState("…");
  const [openIncidents, setOpenIncidents] = useState(0);
  const [openAlerts, setOpenAlerts] = useState(0);
  const [toasts, setToasts] = useState<Toast[]>([]);
  const [collapsed, setCollapsed] = useState(() => localStorage.getItem("netguard.sidebar") === "collapsed");
  const toggleSidebar = () => setCollapsed((c) => {
    localStorage.setItem("netguard.sidebar", c ? "expanded" : "collapsed");
    return !c;
  });

  const loadMe = useCallback(() => {
    api<Me>("/api/auth/me").then(setMe).catch(() => setMe(null));
  }, []);

  useEffect(() => {
    loadMe();
    const onUnauth = () => {
      stopLive();
      setMe(null);
    };
    window.addEventListener("netguard:unauthorized", onUnauth);
    return () => window.removeEventListener("netguard:unauthorized", onUnauth);
  }, [loadMe]);

  useEffect(() => {
    if (!me) return;
    startLive();
    const loadCount = () => api<{ total: number }>("/api/alerts/summary").then((s) => setOpenAlerts(s.total)).catch(() => {});
    loadCount();
    const loadIncidents = () => api<{ open: number }>("/api/incidents/summary").then((s) => setOpenIncidents(s.open)).catch(() => {});
    loadIncidents();
    return subscribe({
      status: setLiveStatus,
      alertsChanged: loadCount,
      incidentsChanged: loadIncidents,
      alert: (a) => {
        if (a.severity !== "High" && a.severity !== "Critical") return;
        const id = Date.now() + Math.random();
        setToasts((t) => [...t.slice(-3), { id, alert: a }]);
        setTimeout(() => setToasts((t) => t.filter((x) => x.id !== id)), 10000);
      },
    });
  }, [me]);

  if (me === undefined) return null;
  if (me === null) return <Login onLogin={loadMe} />;

  const logout = async () => {
    await api("/api/auth/logout", "POST").catch(() => {});
    stopLive();
    setMe(null);
  };

  const canOperate = me.role === "Admin" || me.role === "Operator";

  let page: React.ReactNode;
  const m = route.match(/^\/endpoints\/([0-9a-f-]{36})$/i);
  const inc = route.match(/^\/incidents\/(\d+)$/);
  if (m) page = <EndpointDetail id={m[1]} navigate={navigate} />;
  else if (inc) page = <Incidents id={Number(inc[1])} />;
  else if (route === "/incidents") page = <Incidents />;
  else if (route === "/processes") page = <Processes />;
  else if (route === "/live") page = <Live />;
  else if (route === "/alerts") page = <Alerts />;
  else if (route === "/notifications") page = <Notifications />;
  else if (route === "/endpoints") page = <EndpointList navigate={navigate} />;
  else if (route === "/dns") page = <Dns />;
  else if (route === "/rules") page = <Rules />;
  else if (route === "/groups") page = <Groups />;
  else if (route === "/blockpage") page = <BlockPage />;
  else if (route === "/categories") page = <Categories />;
  else if (route === "/linkcheck") page = <LinkCheck />;
  else if (route === "/threatintel") page = <ThreatIntel />;
  else if (route === "/integrations") page = <Integrations />;
  else if (route === "/audit" && canOperate) page = <Audit />;
  else if (route === "/users" && me.role === "Admin") page = <Users />;
  else if (route === "/settings") page = <Settings onMeChange={loadMe} />;
  else page = <Overview />;

  return (
    <MeContext.Provider value={me}>
      <div className="layout">
        <Sidebar me={me} route={route} openAlerts={openAlerts} openIncidents={openIncidents} liveStatus={liveStatus}
          collapsed={collapsed} onToggle={toggleSidebar} onLogout={logout} />
        <main className="content">{page}</main>
        <div className="toasts">
          {toasts.map((t) => (
            <div key={t.id} className={`toast sev-${t.alert.severity.toLowerCase()}`} onClick={() => navigate("/alerts")}>
              <SeverityBadge s={t.alert.severity} /> <b>{t.alert.hostname}</b>
              <div className="small">{t.alert.title}</div>
            </div>
          ))}
        </div>
      </div>
    </MeContext.Provider>
  );
}

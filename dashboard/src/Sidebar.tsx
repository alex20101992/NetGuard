import {
  Activity, Boxes, Globe, Link2, OctagonX, Radar, Tags, LayoutDashboard, LogOut, Monitor, PanelLeftClose, PanelLeftOpen, Plug,
  ScrollText, Settings, ShieldAlert, ShieldBan, ShieldCheck, TriangleAlert, Users, type LucideIcon, BellRing, Siren, SquareTerminal,
} from "lucide-react";
import { ROLE_LABELS, type Me } from "./api";

interface NavItem {
  path: string;
  label: string;
  icon: LucideIcon;
  visible: boolean;
  badge?: number;
}

/** Logo: scut pe fundal în degrade (folosit și pe pagina de login). */
export function Brand({ big, collapsed }: { big?: boolean; collapsed?: boolean }) {
  return (
    <div className={`brand ${big ? "big" : ""}`}>
      <div className="brand-mark"><ShieldCheck size={big ? 26 : 20} strokeWidth={2.2} /></div>
      {!collapsed && (
        <div className="brand-text">
          <div className="brand-name">NetGuard</div>
          <div className="brand-sub">Security Console</div>
        </div>
      )}
    </div>
  );
}

export default function Sidebar({ me, route, openAlerts, openIncidents, liveStatus, collapsed, onToggle, onLogout }: {
  me: Me;
  route: string;
  openAlerts: number;
  openIncidents: number;
  liveStatus: string;
  collapsed: boolean;
  onToggle: () => void;
  onLogout: () => void;
}) {
  const canOperate = me.role === "Admin" || me.role === "Operator";
  const sections: { title: string; items: NavItem[] }[] = [
    {
      title: "Monitorizare",
      items: [
        { path: "/overview", label: "Ansamblu", icon: LayoutDashboard, visible: true },
        { path: "/incidents", label: "Incidente", icon: Siren, visible: true, badge: openIncidents },
        { path: "/alerts", label: "Alerte", icon: ShieldAlert, visible: true, badge: openAlerts },
        { path: "/notifications", label: "Notificări active", icon: BellRing, visible: me.role === "Admin" },
        { path: "/live", label: "Trafic live", icon: Activity, visible: true },
        { path: "/endpoints", label: "Stații", icon: Monitor, visible: true },
        { path: "/dns", label: "Site-uri (DNS)", icon: Globe, visible: true },
        { path: "/processes", label: "Procese și terminale", icon: SquareTerminal, visible: true },
      ],
    },
    {
      title: "Control",
      items: [
        { path: "/rules", label: "Politici", icon: ShieldBan, visible: true },
        { path: "/groups", label: "Grupuri", icon: Boxes, visible: true },
        { path: "/categories", label: "Categorii de site-uri", icon: Tags, visible: true },
        { path: "/linkcheck", label: "Verificare linkuri", icon: Link2, visible: true },
        { path: "/threatintel", label: "Threat intelligence", icon: Radar, visible: true },
        { path: "/blockpage", label: "Pagina de blocare", icon: OctagonX, visible: true },
      ],
    },
    {
      title: "Administrare",
      items: [
        { path: "/integrations", label: "Integrări", icon: Plug, visible: true },
        { path: "/audit", label: "Audit", icon: ScrollText, visible: canOperate },
        { path: "/users", label: "Utilizatori", icon: Users, visible: me.role === "Admin" },
        { path: "/settings", label: "Setări", icon: Settings, visible: true },
      ],
    },
  ];
  const live = liveStatus === "live";
  const initials = me.username.slice(0, 2).toUpperCase();

  return (
    <aside className={`sidebar ${collapsed ? "collapsed" : ""}`}>
      <div className="sidebar-head">
        <Brand collapsed={collapsed} />
        <button className="icon-btn" onClick={onToggle} title={collapsed ? "Extinde meniul" : "Restrânge meniul"}>
          {collapsed ? <PanelLeftOpen size={18} /> : <PanelLeftClose size={18} />}
        </button>
      </div>

      <nav>
        {sections.map((s) => {
          const items = s.items.filter((i) => i.visible);
          if (items.length === 0) return null;
          return (
            <div className="nav-section" key={s.title}>
              {!collapsed && <div className="nav-title">{s.title}</div>}
              {items.map(({ path, label, icon: Icon, badge }) => {
                const active = route.startsWith(path);
                return (
                  <a key={path} href={`#${path}`} className={`nav-item ${active ? "active" : ""}`} title={collapsed ? label : undefined}>
                    <Icon size={18} strokeWidth={active ? 2.3 : 1.9} className="nav-icon" />
                    {!collapsed && <span className="nav-label">{label}</span>}
                    {!!badge && badge > 0 && <span className={`nav-count ${collapsed ? "dot" : ""}`}>{badge > 99 ? "99+" : badge}</span>}
                  </a>
                );
              })}
            </div>
          );
        })}
      </nav>

      <div className="sidebar-foot">
        {!me.mfaEnabled && (
          <a href="#/settings" className="mfa-warn" title="Autentificarea în doi pași nu e activată">
            <TriangleAlert size={16} />{!collapsed && <span>MFA neactivat</span>}
          </a>
        )}
        <div className="user-card">
          <div className="avatar" title={`${me.username} · ${ROLE_LABELS[me.role]}`}>
            {initials}
            <span className={`presence ${live ? "on" : ""}`} title={live ? "Conectat live" : `Live: ${liveStatus}`} />
          </div>
          {!collapsed && (
            <div className="user-info">
              <div className="user-name">{me.username}</div>
              <div className="user-role">{ROLE_LABELS[me.role]} · <span className={live ? "live-on" : ""}>{live ? "live" : liveStatus}</span></div>
            </div>
          )}
          <button className="icon-btn" onClick={onLogout} title="Deconectare"><LogOut size={17} /></button>
        </div>
      </div>
    </aside>
  );
}

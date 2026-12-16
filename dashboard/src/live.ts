import * as signalR from "@microsoft/signalr";
import type { Alert, ConnectionEvent, DnsQuery } from "./api";

export interface AgentMeta {
  agentId: string;
  hostname: string;
}

export type LiveConnection = ConnectionEvent & { agentId: string; hostname: string; key: string };
export type LiveDns = DnsQuery & { agentId: string; hostname: string; key: string };

type Listener = {
  connections?: (items: LiveConnection[]) => void;
  dns?: (items: LiveDns[]) => void;
  agents?: () => void;
  rules?: () => void;
  groups?: () => void;
  alert?: (a: Alert) => void;
  alertsChanged?: () => void;
  incidentsChanged?: () => void;
  commands?: (agentId: string) => void;
  status?: (s: string) => void;
};

let seq = 0;
const listeners = new Set<Listener>();
let connection: signalR.HubConnection | null = null;
let status = "deconectat";

function setStatus(s: string) {
  status = s;
  listeners.forEach((l) => l.status?.(s));
}

/** Conexiune SignalR unică, partajată de toate paginile. */
export function startLive() {
  if (connection) return;
  connection = new signalR.HubConnectionBuilder()
    .withUrl("/hubs/live")
    .withAutomaticReconnect([0, 2000, 5000, 10000, 30000])
    .configureLogging(signalR.LogLevel.Warning)
    .build();

  connection.on("connections", (meta: AgentMeta, items: ConnectionEvent[]) => {
    const mapped = items.map((e) => ({ ...e, ...meta, key: `c${++seq}` }));
    listeners.forEach((l) => l.connections?.(mapped));
  });
  connection.on("dns", (meta: AgentMeta, items: DnsQuery[]) => {
    const mapped = items.map((e) => ({ ...e, ...meta, key: `d${++seq}` }));
    listeners.forEach((l) => l.dns?.(mapped));
  });
  connection.on("agentsChanged", () => listeners.forEach((l) => l.agents?.()));
  connection.on("agentSeen", () => listeners.forEach((l) => l.agents?.()));
  connection.on("rulesChanged", () => listeners.forEach((l) => l.rules?.()));
  connection.on("groupsChanged", () => listeners.forEach((l) => l.groups?.()));
  connection.on("alert", (a: Alert) => listeners.forEach((l) => { l.alert?.(a); l.alertsChanged?.(); }));
  connection.on("alertsChanged", () => listeners.forEach((l) => l.alertsChanged?.()));
  connection.on("incidentsChanged", () => listeners.forEach((l) => l.incidentsChanged?.()));
  connection.on("commandsChanged", (id: string) => listeners.forEach((l) => l.commands?.(id)));
  connection.onreconnecting(() => setStatus("se reconectează…"));
  connection.onreconnected(() => setStatus("live"));
  connection.onclose(() => setStatus("deconectat"));

  connection
    .start()
    .then(() => setStatus("live"))
    .catch(() => setStatus("eroare conexiune"));
}

export function stopLive() {
  connection?.stop();
  connection = null;
}

export function subscribe(l: Listener) {
  listeners.add(l);
  l.status?.(status);
  return () => {
    listeners.delete(l);
  };
}


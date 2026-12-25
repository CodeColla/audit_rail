import { Bar, Card, Empty, Loading, Pill, Table, Td } from "../../../../lib/ui";
import type { PanelProps } from "../types";
import { Nothing, Tile, num, summaryOf, useObjects } from "../byoKit";

const PROBLEM_SEVERITIES = [
  ["disaster", "Disaster", "bad"], ["high", "High", "bad"], ["average", "Average", "warn"],
  ["warning", "Warning", "warn"], ["information", "Information", "info"],
  ["not_classified", "Not classified", "na"],
] as const;
const AVAIL: Record<string, [string, string]> = {
  ONLINE: ["ok", "Available"], OFFLINE: ["bad", "Unavailable"], NEVER_SEEN: ["na", "Unknown"],
};
const KIND: Record<string, string> = {
  router: "Router", firewall: "Firewall", switch: "Switch", network_device: "Network device",
};

type HostRow = {
  hostid: string; name: string; kind: string; subtype: string | null; monitored: boolean;
  availability: string; active_problems: number; problems_by_severity: Record<string, number>;
};

/**
 * Zabbix at a glance: hosts and network devices by kind, availability, active problems by
 * severity, and an asset-health table built from the hosts the connector inventoried. Loaded by
 * IntegrationDetail through import.meta.glob; the file name is the connector type key.
 */
export default function ZabbixPanel({ connector, evidence }: PanelProps) {
  const cov = summaryOf(evidence, "zabbix.monitoring_coverage");
  const inv = summaryOf(evidence, "zabbix.host_inventory");
  const probs = summaryOf(evidence, "zabbix.active_problems_summary");
  const objects = useObjects(connector.id, ["zabbix.host", "zabbix.network_device"]);
  if (!cov && !inv && !probs) return <Nothing title="Zabbix" what="hosts, devices and problems" />;

  const hosts = (objects.data ?? []).map((o) => o.payload as HostRow)
    .sort((a, b) => b.active_problems - a.active_problems || a.name.localeCompare(b.name));
  const types: Record<string, number> = {};
  for (const h of hosts) if (h.kind === "NETWORK_DEVICE") types[h.subtype ?? "network_device"] = (types[h.subtype ?? "network_device"] ?? 0) + 1;
  const pct = Number(cov?.availability_pct ?? 0);
  const by = (probs?.by_severity ?? {}) as Record<string, number>;

  return (
    <Card>
      <div className="eyebrow mb-2.5">Zabbix · {connector.name}</div>
      <div className="grid grid-cols-2 gap-2.5 md:grid-cols-4">
        <Tile label="Servers" value={num(cov?.servers ?? inv?.servers)} />
        <Tile label="Network devices" value={num(cov?.network_devices ?? inv?.network_devices)}
          note={Object.entries(types).map(([k, n]) => `${n} ${(KIND[k] ?? k).toLowerCase()}${n === 1 ? "" : "s"}`).join(" · ") || undefined} />
        <div className="rounded-lg border border-bd bg-canvas px-3 py-2.5">
          <div className="text-caption text-txt3">Availability</div>
          <div className="mt-0.5 text-body font-semibold tnum" data-testid="zabbix-availability">{pct}%</div>
          <div className="mt-1"><Bar pct={pct} /></div>
          <div className="mt-1 text-caption text-txt3">{num(cov?.online)} of {num(cov?.monitored)} monitored hosts</div>
        </div>
        <Tile label="Active problems" value={num(probs?.active)}
          tone={(by.high ?? 0) + (by.disaster ?? 0) > 0 ? "bad" : (probs?.active ?? 0) > 0 ? "warn" : "ok"}
          note={probs ? `${num(probs.hosts_with_problems)} hosts · ${num(probs.triggers_monitored)} triggers` : undefined} />
      </div>
      <div className="mt-3 flex flex-wrap gap-1.5">
        {PROBLEM_SEVERITIES.map(([key, label, tone]) => (
          <Pill key={key} tone={(by[key] ?? 0) > 0 ? tone : "na"}>{label}: {by[key] ?? 0}</Pill>
        ))}
      </div>
      <div className="mt-4">
        <div className="mb-1.5 text-label font-semibold text-txt2">Asset health</div>
        {objects.isLoading ? <Loading /> : hosts.length === 0 ? <Empty>No hosts collected.</Empty> : (
          <Table head={["Host", "Kind", "Availability", "Active problems"]}>
            {hosts.map((h) => {
              const [tone, label] = h.monitored ? AVAIL[h.availability] ?? ["na", h.availability] : ["na", "Not monitored"];
              return (
                <tr key={h.hostid}>
                  <Td className="font-medium">{h.name}</Td>
                  <Td className="text-txt2">{h.kind === "NETWORK_DEVICE" ? KIND[h.subtype ?? "network_device"] ?? "Network device" : "Server"}</Td>
                  <Td><Pill tone={tone}>{label}</Pill></Td>
                  <Td className={h.active_problems ? "tnum font-medium text-bad" : "tnum text-txt3"}>
                    {h.active_problems}
                    {h.active_problems > 0 && (
                      <span className="ml-1.5 text-caption font-normal text-txt3">
                        {PROBLEM_SEVERITIES.filter(([k]) => h.problems_by_severity?.[k]).map(([k, l]) => `${h.problems_by_severity[k]} ${l.toLowerCase()}`).join(", ")}
                      </span>)}
                  </Td>
                </tr>);
            })}
          </Table>)}
      </div>
    </Card>
  );
}

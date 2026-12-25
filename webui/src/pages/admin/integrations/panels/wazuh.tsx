import { Bar, Card, Table, Td } from "../../../../lib/ui";
import type { PanelProps } from "../types";
import { Nothing, Tile, num, summaryOf } from "../byoKit";

const BANDS = [
  ["critical", "Critical", "12–15"], ["high", "High", "8–11"],
  ["medium", "Medium", "4–7"], ["low", "Low", "0–3"],
] as const;

/**
 * Wazuh at a glance, from the latest snapshot summaries: agent coverage, alerts by severity over
 * 24 h and 7 d, the category tiles and the SCA (CIS) score. Loaded by IntegrationDetail through
 * import.meta.glob; the file name is the connector type key.
 */
export default function WazuhPanel({ connector, evidence }: PanelProps) {
  const cov = summaryOf(evidence, "wazuh.agent_coverage");
  const alerts = summaryOf(evidence, "wazuh.alert_summary");
  const fim = summaryOf(evidence, "wazuh.fim_summary");
  const auth = summaryOf(evidence, "wazuh.auth_summary");
  const malware = summaryOf(evidence, "wazuh.malware_summary");
  const ids = summaryOf(evidence, "wazuh.ids_summary");
  const sca = summaryOf(evidence, "wazuh.sca_summary");
  if (!cov && !alerts && !sca) return <Nothing title="Wazuh" what="agents, alerts and CIS scores" />;

  const total = Number(cov?.total ?? 0);
  const active = Number(cov?.active ?? 0);
  const pct = total ? Math.round((100 * active) / total) : 0;
  const d24 = (alerts?.["24h"] ?? null) as Record<string, any> | null;
  const d7 = (alerts?.["7d"] ?? null) as Record<string, any> | null;
  const score = typeof sca?.average_score === "number" ? sca.average_score : null;

  return (
    <Card>
      <div className="eyebrow mb-2.5">Wazuh · {connector.name}</div>
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <div>
          <div className="mb-1 flex items-baseline justify-between text-label">
            <span className="font-semibold text-txt2">Agent coverage</span>
            <span className="tnum text-txt2" data-testid="wazuh-coverage">{active} of {total} agents active</span>
          </div>
          <Bar pct={pct} />
          <div className="mt-1.5 text-caption text-txt3">
            {num(cov?.disconnected)} disconnected · {num(cov?.never_connected)} never connected
          </div>
          <div className="mt-4 grid grid-cols-2 gap-2.5">
            <Tile label="File integrity (FIM)" value={`${num(fim?.alerts_24h)} / ${num(fim?.alerts_7d)}`}
              note={`alerts 24 h / 7 d · ${num(fim?.monitored_files)} files monitored`} />
            <Tile label="Authentication failures" value={`${num(auth?.failed_24h)} / ${num(auth?.failed_7d)}`}
              tone={Number(auth?.failed_24h ?? 0) > 0 ? "warn" : undefined}
              note={`24 h / 7 d · ${num(auth?.success_7d)} successful logins in 7 d`} />
            <Tile label="Malware / rootcheck" value={`${num(malware?.alerts_24h)} / ${num(malware?.alerts_7d)}`}
              tone={Number(malware?.alerts_7d ?? 0) > 0 ? "bad" : undefined} note="alerts 24 h / 7 d" />
            <Tile label="IDS / Suricata" value={`${num(ids?.alerts_24h)} / ${num(ids?.alerts_7d)}`}
              note="alerts 24 h / 7 d" />
          </div>
        </div>
        <div>
          <div className="mb-1.5 text-label font-semibold text-txt2">Alerts by severity</div>
          {d24 || d7 ? (
            <Table head={["Severity", "Rule level", "24 h", "7 d"]}>
              {BANDS.map(([key, label, levels]) => (
                <tr key={key}>
                  <Td className={key === "critical" || key === "high" ? "font-medium text-bad" : key === "medium" ? "text-warn" : ""}>{label}</Td>
                  <Td className="text-txt3 tnum">{levels}</Td>
                  <Td className="tnum">{num(d24?.by_severity?.[key])}</Td>
                  <Td className="tnum">{num(d7?.by_severity?.[key])}</Td>
                </tr>))}
              <tr>
                <Td className="font-semibold">Total</Td><Td />
                <Td className="tnum font-semibold">{num(d24?.total)}</Td>
                <Td className="tnum font-semibold">{num(d7?.total)}</Td>
              </tr>
            </Table>
          ) : <p className="text-label text-txt3">The indexer was not reachable on the last sync.</p>}
          <div className="mt-4 grid grid-cols-2 gap-2.5">
            <Tile label="SCA (CIS) average score" value={score == null ? "—" : `${score}%`}
              tone={score == null ? undefined : score >= Number(sca?.pass_score ?? 80) ? "ok" : "warn"}
              note={sca ? `${num(sca.passing)} passing · ${num(sca.failing)} below ${num(sca.pass_score)}%` : undefined} />
            <Tile label="Agents assessed" value={num(sca?.agents_assessed)}
              note={sca ? `${num(sca.policies)} policy results` : undefined} />
          </div>
        </div>
      </div>
    </Card>
  );
}

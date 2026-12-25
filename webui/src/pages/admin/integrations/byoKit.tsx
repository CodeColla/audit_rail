import type { ReactNode } from "react";
import { Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { get } from "../../../lib/api";
import { Card, Empty, Pill, Table, Td, cn } from "../../../lib/ui";
import type { CollectedEvidence, ConnObject, PanelProps } from "./types";

/**
 * Building blocks shared by the #70 BYO panels (Wazuh, Zabbix, Nessus, OpenVAS). Lives beside
 * `panels/`, not in it: IntegrationDetail globs `panels/*.tsx` and treats each file as the panel
 * of the connector type it is named after.
 */

export type Summary = Record<string, any> | null;

export const summaryOf = (evidence: CollectedEvidence[], key: string): Summary =>
  (evidence.find((e) => e.evidence_key === key)?.summary ?? null) as Summary;

export const num = (v: unknown) =>
  typeof v === "number" && Number.isFinite(v) ? v.toLocaleString() : "—";

export function Tile({ label, value, note, tone }: {
  label: string; value: ReactNode; note?: ReactNode; tone?: "ok" | "warn" | "bad";
}) {
  return (
    <div className="rounded-lg border border-bd bg-canvas px-3 py-2.5">
      <div className="text-caption text-txt3">{label}</div>
      <div className={cn("mt-0.5 text-body font-semibold tnum",
        tone === "bad" && "text-bad", tone === "warn" && "text-warn", tone === "ok" && "text-ok")}>{value}</div>
      {note && <div className="text-caption text-txt3">{note}</div>}
    </div>
  );
}

export function Nothing({ title, what }: { title: string; what: string }) {
  return (
    <Card>
      <div className="eyebrow mb-1.5">{title}</div>
      <p className="text-label text-txt3">Nothing collected yet — run a sync to see {what} here.</p>
    </Card>
  );
}

export const SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"] as const;
export const SEV_TONE: Record<string, string> = {
  CRITICAL: "bad", HIGH: "bad", MEDIUM: "warn", LOW: "info", INFO: "na",
};
export const SEV_LABEL: Record<string, string> = {
  CRITICAL: "Critical", HIGH: "High", MEDIUM: "Medium", LOW: "Low", INFO: "Info",
};

/** Objects of the given types, for panels that list what the connector inventoried. */
export function useObjects(connectorId: string, types: string[]) {
  return useQuery({
    queryKey: ["connectors", connectorId, "objects", "panel", types.join(",")],
    queryFn: async () => {
      const pages = await Promise.all(types.map((t) =>
        get<{ objects: ConnObject[] }>(`/connectors/${connectorId}/objects?type=${encodeURIComponent(t)}&limit=1000`)));
      return pages.flatMap((p) => p.objects);
    },
  });
}

/** Nessus and OpenVAS: scans imported, findings by severity, top deduplicated findings. */
export function VulnPanel({ evidence, prefix, title }: PanelProps & { prefix: string; title: string }) {
  const scans = summaryOf(evidence, `${prefix}.scan_summary`);
  const vulns = summaryOf(evidence, `${prefix}.vulnerability_summary`);
  if (!scans && !vulns) return <Nothing title={title} what="its scans and findings" />;
  const by = (vulns?.by_severity ?? {}) as Record<string, number>;
  const recent = (scans?.recent ?? []) as { name: string; scan_date: string | null; findings: number }[];
  const top = (vulns?.top_findings ?? []) as {
    title: string; severity: string; rule_id: string | null; cvss_score: number | null;
    cve_ids: string[]; hosts: number;
  }[];
  return (
    <Card>
      <div className="eyebrow mb-2.5">{title}</div>
      <div className="grid grid-cols-2 gap-2.5 md:grid-cols-6">
        <Tile label="Scans imported" value={num(scans?.scans)}
          note={scans?.latest_scan ? `latest ${String(scans.latest_scan).slice(0, 10)}` : undefined} />
        {SEVERITIES.map((s) => (
          <Tile key={s} label={SEV_LABEL[s]} value={num(by[s] ?? 0)}
            tone={(by[s] ?? 0) > 0 ? (s === "CRITICAL" || s === "HIGH" ? "bad" : s === "MEDIUM" ? "warn" : undefined) : undefined} />
        ))}
      </div>
      <div className="mt-1.5 text-caption text-txt3">
        {num(vulns?.findings)} deduplicated findings on {num(vulns?.hosts_affected)} hosts.{" "}
        {/* [1.4.0 #70 ↔ #69] prefix is the register's rule_source (nessus | openvas). */}
        <Link to={`/vulnerabilities?source=${encodeURIComponent(prefix)}`} className="text-accent hover:underline">
          View in Vulnerabilities
        </Link>
      </div>
      {recent.length > 0 && (
        <div className="mt-4">
          <div className="mb-1.5 text-label font-semibold text-txt2">Last scans imported</div>
          <Table head={["Scan", "Finished", "Findings"]}>
            {recent.map((r, i) => (
              <tr key={i}>
                <Td>{r.name}</Td>
                <Td className="whitespace-nowrap text-txt2">{r.scan_date ? r.scan_date.replace("T", " ").replace("Z", " UTC") : "—"}</Td>
                <Td className="tnum">{num(r.findings)}</Td>
              </tr>))}
          </Table>
        </div>)}
      <div className="mt-4">
        <div className="mb-1.5 text-label font-semibold text-txt2">Top findings</div>
        {top.length === 0 ? <Empty>No findings in the imported scans.</Empty> : (
          <Table head={["Finding", "Severity", "CVSS", "Hosts", "CVEs"]}>
            {top.map((f, i) => (
              <tr key={i}>
                <Td><span className="font-medium">{f.title}</span>
                  {f.rule_id && <span className="ml-1.5 font-mono text-caption text-txt3">{f.rule_id}</span>}</Td>
                <Td><Pill tone={SEV_TONE[f.severity]}>{SEV_LABEL[f.severity] ?? f.severity}</Pill></Td>
                <Td className="tnum">{f.cvss_score ?? "—"}</Td>
                <Td className="tnum">{f.hosts}</Td>
                <Td className="font-mono text-caption">{f.cve_ids.slice(0, 3).join(", ") || "—"}
                  {f.cve_ids.length > 3 && <span className="text-txt3"> +{f.cve_ids.length - 3}</span>}</Td>
              </tr>))}
          </Table>)}
      </div>
    </Card>
  );
}

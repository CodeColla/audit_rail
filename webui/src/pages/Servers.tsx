import { useEffect, useMemo, useRef, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { ChevronDown, Download, Info, Plus, Server } from "lucide-react";
import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, blobErrText, downloadFile, errText, get } from "../lib/api";
import { useCan } from "../lib/auth";
import { DataTable, Column } from "../components/DataTable";
import { cn, inputCls, Loading, PageHead, Pill } from "../lib/ui";
import {
  ago, assetCandidate, KIND_LABEL, osText, STATUS_LABEL, STATUS_TONE, type AssetCandidate, type ServerRow,
  type ServerSummary,
} from "../lib/servers";
import { ServerDrawer } from "./servers/ServerDrawer";
import { AddServerWizard } from "./servers/AddServerWizard";
import { EnrollmentsTab } from "./servers/EnrollmentsTab";

const REPORTS: { path: string; label: string; name: string }[] = [
  { path: "/servers/report.pdf", label: "Posture report (PDF)", name: "servers-posture.pdf" },
  { path: "/servers/inventory.csv", label: "Inventory (CSV)", name: "servers-inventory.csv" },
  { path: "/servers/posture.csv", label: "Check results (CSV)", name: "servers-posture.csv" },
];

const SOURCE_LABEL: Record<string, string> = { fleet: "Fleet (osquery)", wazuh: "Wazuh", zabbix: "Zabbix" };

function ReportsMenu() {
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState("");
  const [err, setErr] = useState("");
  const box = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent) => { if (box.current && !box.current.contains(e.target as Node)) setOpen(false); };
    document.addEventListener("mousedown", onDown);
    return () => document.removeEventListener("mousedown", onDown);
  }, [open]);

  async function go(r: (typeof REPORTS)[number]) {
    setBusy(r.path); setErr("");
    try {
      await downloadFile(r.path, r.name);
      setOpen(false);
    } catch (e) {
      setErr(await blobErrText(e, "Could not build the report."));
    } finally {
      setBusy("");
    }
  }

  return (
    <div ref={box} className="relative">
      <button onClick={() => setOpen((o) => !o)} className="btn" aria-haspopup="menu" aria-expanded={open}>
        <Download size={15} strokeWidth={2} /> Reports <ChevronDown size={14} />
      </button>
      {open && (
        <div role="menu" className="absolute right-0 top-full z-30 mt-1.5 w-60 rounded-xl border border-bd bg-paper p-1.5 shadow-drawer">
          {REPORTS.map((r) => (
            <button key={r.path} role="menuitem" onClick={() => go(r)} disabled={!!busy}
              className="block w-full rounded-md px-3 py-2 text-left text-label text-txt2 hover:bg-canvas hover:text-ink disabled:opacity-60">
              {busy === r.path ? "Building…" : r.label}</button>))}
          {err && <div className="m-1.5 rounded-md bg-bad-bg px-2.5 py-1.5 text-caption text-bad">{err}</div>}
        </div>
      )}
    </div>
  );
}

/** Shown until the bundled agent is paired, so "Add server" never looks like a dead end. */
function BundledBanner({ s }: { s: ServerSummary["bundled"] }) {
  const can = useCan();
  if (s.enabled) return null;
  return (
    <div className="mb-5 flex items-start gap-3 rounded-xl border border-info/30 bg-info-bg px-4 py-3 text-label text-ink"
      data-testid="bundled-banner">
      <Info size={17} className="mt-0.5 shrink-0 text-info" />
      <div className="flex-1">
        {s.available ? (
          <>
            <span className="font-semibold">The AuditRail agent is not enabled yet.</span>{" "}
            Enable the bundled agent once in Integrations; then <em>Add server</em> builds an offline installer for
            each server, served only from this AuditRail.
          </>
        ) : (
          <>
            <span className="font-semibold">The bundled AuditRail agent is not available here.</span>{" "}
            {s.reason} Servers reported by a connected Fleet, Wazuh or Zabbix still appear below.
          </>
        )}
      </div>
      {s.available && can("connectors", "add") && (
        <Link to="/admin/integrations" className="btn btn-primary shrink-0 py-1.5">Enable in Integrations</Link>)}
    </div>
  );
}

/** The table's asset column (#97): the linked asset, or one click to create one from the server.
 * When the register already holds an asset with this hostname, offer to link that one instead. */
function AssetCell({ r }: { r: ServerRow }) {
  const can = useCan();
  const qc = useQueryClient();
  const [candidate, setCandidate] = useState<AssetCandidate | null>(null);
  const [err, setErr] = useState("");
  const done = () => { setCandidate(null); setErr(""); qc.invalidateQueries({ queryKey: ["servers"] }); qc.invalidateQueries({ queryKey: ["assets"] }); };
  const create = useMutation({
    mutationFn: () => api.post(`/servers/${r.id}/asset`),
    onSuccess: done,
    onError: (e) => { const c = assetCandidate(e); if (c) setCandidate(c); else setErr(errText(e, "Could not create the asset.")); },
  });
  const link = useMutation({
    mutationFn: (asset_id: string) => api.patch(`/servers/${r.id}`, { asset_id }),
    onSuccess: done, onError: (e) => setErr(errText(e, "Could not link the asset.")),
  });
  if (r.asset_name) return <span className="text-txt2">{r.asset_name}</span>;
  if (!can("servers", "edit") || !can("assets", "add") || r.status === "REMOVED") return <span className="text-txt3">—</span>;
  const stop = (e: React.MouseEvent) => e.stopPropagation();
  if (candidate) return (
    <span className="text-caption text-txt2" onClick={stop} data-testid="asset-candidate">
      <span className="font-medium">{candidate.candidate_asset_name}</span> exists ·{" "}
      <button className="text-accent hover:underline" disabled={link.isPending}
        onClick={() => link.mutate(candidate.candidate_asset_id)}>Link existing</button>{" "}
      <button className="text-txt3 hover:text-ink" onClick={() => setCandidate(null)}>Cancel</button>
    </span>);
  return (
    <span onClick={stop}>
      <button className="text-label text-accent hover:underline" disabled={create.isPending}
        onClick={() => create.mutate()} title="Create an asset in the register from this server and link it"
        data-testid="create-asset">{create.isPending ? "Creating…" : "Create & link"}</button>
      {err && <span className="ml-2 text-caption text-bad">{err}</span>}
    </span>);
}

function StatCard({ label, value, tone, hint, onClick, active }: {
  label: string; value: number | null | undefined; tone?: "bad" | "warn" | "ok"; hint?: string;
  onClick?: () => void; active?: boolean;
}) {
  const color = value && tone ? { bad: "text-bad", warn: "text-warn", ok: "text-ok" }[tone] : "text-ink";
  const body = (
    <>
      <div className="text-caption text-txt3">{label}</div>
      <div className={cn("mt-0.5 text-title font-semibold tnum", value == null ? "text-txt3" : color)}>
        {value == null ? "–" : value}</div>
      {hint && <div className="mt-0.5 truncate text-micro text-txt3" title={hint}>{hint}</div>}
    </>
  );
  return onClick ? (
    <button onClick={onClick} aria-pressed={active}
      className={cn("card p-3 text-left transition-colors hover:border-accent", active && "border-accent ring-2 ring-accent/20")}>
      {body}</button>
  ) : <div className="card p-3">{body}</div>;
}

export default function Servers() {
  const can = useCan();
  const nav = useNavigate();
  const { id: openId } = useParams();
  const [tab, setTab] = useState<"servers" | "packages">("servers");
  const [status, setStatus] = useState("");
  const [source, setSource] = useState("");
  const [os, setOs] = useState("");
  const [failing, setFailing] = useState("");
  const [kind, setKind] = useState("");
  const [q, setQ] = useState("");
  const [adding, setAdding] = useState(false);

  const qs = useMemo(() => {
    const p = new URLSearchParams();
    if (status) p.set("status", status);
    if (source) p.set("source", source);
    if (os) p.set("os", os);
    if (failing) p.set("failing_check", failing);
    if (kind) p.set("host_kind", kind);
    if (q) p.set("q", q);
    return p.toString();
  }, [status, source, os, failing, kind, q]);
  const summary = useQuery({ queryKey: ["servers", "summary"], queryFn: () => get<ServerSummary>("/servers/summary") });
  const list = useQuery({
    queryKey: ["servers", "list", qs], queryFn: () => get<ServerRow[]>(`/servers${qs ? `?${qs}` : ""}`),
    placeholderData: keepPreviousData,
  });
  const open = (next: string | null) => nav(next ? `/servers/view/${next}` : "/servers");
  const s = summary.data;
  const bundledReady = !!s?.bundled.enabled;

  const columns: Column<ServerRow>[] = [
    { key: "hostname", label: "Server", sortValue: (r) => (r.hostname ?? r.external_id).toLowerCase(),
      render: (r) => (
        <div className="min-w-0">
          <div className="font-medium">{r.hostname ?? r.external_id}</div>
          <div className="truncate font-mono text-caption text-txt3">{r.ip_addresses.join(", ") || "—"}</div>
        </div>) },
    { key: "kind", label: "Type", sortValue: (r) => r.effective_kind,
      render: (r) => (
        <span className="whitespace-nowrap text-txt2" title={r.host_kind_override
          ? `Set by hand (detected: ${KIND_LABEL[r.host_kind] ?? r.host_kind})` : "Detected from the OS"}>
          {KIND_LABEL[r.effective_kind] ?? r.effective_kind}{r.host_kind_override && <span className="text-txt3"> *</span>}
        </span>) },
    { key: "os", label: "OS", sortValue: (r) => osText(r).toLowerCase(),
      render: (r) => <span className="text-txt2">{osText(r)}</span> },
    { key: "status", label: "Status", sortValue: (r) => r.status,
      render: (r) => <Pill tone={STATUS_TONE[r.status]}>{STATUS_LABEL[r.status] ?? r.status}</Pill> },
    { key: "seen", label: "Last seen", sortValue: (r) => r.last_seen_at ?? "",
      render: (r) => <span className="whitespace-nowrap text-txt2" title={r.last_seen_at ?? ""}>{ago(r.last_seen_at)}</span> },
    { key: "failing", label: "Failing checks", sortValue: (r) => r.failing_checks,
      render: (r) => <span className={cn("tnum", r.failing_checks ? "font-semibold text-bad" : "text-txt3")}>{r.failing_checks || "—"}</span> },
    { key: "agent", label: "Agent", sortValue: (r) => r.agent_version ?? "",
      render: (r) => <span className="text-txt2">{r.agent_version ? `${r.agent_name ?? "agent"} ${r.agent_version}` : "—"}</span> },
    { key: "source", label: "Source", sortValue: (r) => r.connector_name,
      render: (r) => <span className="text-txt2">{r.connector_mode === "BUNDLED" ? "AuditRail agent" : r.connector_name}</span> },
    { key: "asset", label: "Asset", sortValue: (r) => r.asset_name ?? "",
      render: (r) => <AssetCell r={r} /> },
  ];
  const filtered = !!(status || source || os || failing || kind || q);
  const rows = list.data ?? [];
  const select = (value: string, set: (v: string) => void, label: string, opts: { v: string; l: string }[]) => (
    <select value={value} onChange={(e) => set(e.target.value)} aria-label={label}
      className={cn(inputCls, "w-auto min-w-[9rem]", value && "border-accent")}>
      <option value="">{label}: any</option>
      {opts.map((o) => <option key={o.v} value={o.v}>{o.l}</option>)}
    </select>);

  return (
    <>
      <PageHead eyebrow="Security" title="Servers"
        lead="Every server AuditRail watches: hardening checks, patch state, admins, open ports, antivirus and host CVEs — collected by the AuditRail agent on your own network."
        action={
          <div className="flex gap-2">
            <ReportsMenu />
            {can("servers", "add") && (
              <button onClick={() => setAdding(true)} className="btn btn-primary" disabled={!bundledReady}
                title={bundledReady ? undefined : "Enable the bundled agent in Integrations first"}>
                <Plus size={15} strokeWidth={2.4} /> Add server</button>)}
          </div>} />

      {s && <BundledBanner s={s.bundled} />}

      <div className="mb-5 grid grid-cols-2 gap-3 md:grid-cols-5" data-testid="server-summary">
        <StatCard label="Enrolled" value={s?.enrolled} />
        <StatCard label="Online (24 h)" value={s?.online_24h} tone="ok"
          onClick={() => setStatus(status === "ONLINE" ? "" : "ONLINE")} active={status === "ONLINE"} />
        <StatCard label="Failing checks" value={s?.failing_checks} tone="bad" />
        <StatCard label="Servers failing" value={s?.failing_hosts} tone="warn" />
        <StatCard label="Critical CVEs" value={s?.critical_cves ?? null} tone="bad"
          hint={s?.cve_data_as_of ? `CVE data as of ${s.cve_data_as_of}` : "CVE data: none loaded yet"} />
      </div>
      {bundledReady && (
        <p className="-mt-3 mb-5 text-caption text-txt3" data-testid="sync-note">
          AuditRail syncs with the bundled agent every 15 minutes, which refreshes online status and the latest
          results. The checks themselves do not run that often: the agent evaluates hardening and patch policies about
          once an hour and collects inventories (users, ports, file hashes) once a day.
        </p>)}

      <div className="mb-4 flex gap-1 border-b border-bd">
        {([["servers", "Servers"], ["packages", "Enrolment packages"]] as const).map(([k, label]) => (
          <button key={k} onClick={() => setTab(k)}
            className={cn("-mb-px border-b-2 px-3.5 py-2.5 text-sm font-medium",
              tab === k ? "border-accent text-ink" : "border-transparent text-txt2")}>{label}</button>))}
      </div>

      {tab === "packages" ? <EnrollmentsTab bundledReady={bundledReady} onAdd={() => setAdding(true)} /> : (
        <>
          <div className="mb-3 flex flex-wrap items-center gap-2">
            <div role="group" aria-label="Type" className="flex gap-1" data-testid="kind-chips">
              {([["", "All"], ["SERVER", "Servers"], ["WORKSTATION", "Workstations"]] as const).map(([v, label]) => {
                const n = v ? s?.by_kind?.[v] : s?.enrolled;
                return (
                  <button key={v || "all"} onClick={() => setKind(v)} aria-pressed={kind === v}
                    className={cn("rounded-full border px-3 py-1 text-label",
                      kind === v ? "border-accent bg-accent/10 text-ink" : "border-bd text-txt2 hover:border-accent")}>
                    {label}{n != null && <span className="ml-1 tnum text-txt3">{n}</span>}
                  </button>);
              })}
            </div>
            {select(status, setStatus, "Status", [
              { v: "ONLINE", l: "Online" }, { v: "OFFLINE", l: "Offline" }, { v: "NEVER_SEEN", l: "Never seen" },
              { v: "REMOVED", l: "Removed" }])}
            {select(os, setOs, "OS", [
              { v: "ubuntu", l: "Ubuntu" }, { v: "debian", l: "Debian" }, { v: "rhel", l: "RHEL" },
              { v: "rocky", l: "Rocky" }, { v: "windows", l: "Windows" }, { v: "darwin", l: "macOS" }])}
            {(s?.sources.length ?? 0) > 1 && select(source, setSource, "Source",
              (s?.sources ?? []).map((v) => ({ v, l: SOURCE_LABEL[v] ?? v })))}
            {(s?.failing_check_keys.length ?? 0) > 0 && select(failing, setFailing, "Failing check",
              (s?.failing_check_keys ?? []).map((f) => ({ v: f.check_key, l: `${f.check_name} (${f.hosts})` })))}
            {filtered && (
              <button onClick={() => { setStatus(""); setSource(""); setOs(""); setFailing(""); setKind(""); }}
                className="text-label text-txt3 hover:text-accent">Clear filters</button>)}
          </div>
          {list.isLoading ? <Loading /> : rows.length === 0 && !filtered ? (
            <div className="rounded-xl border border-dashed border-bd bg-paper p-10 text-center text-sm text-txt2">
              <Server size={22} className="mx-auto mb-2 text-txt3" />
              No servers yet.{" "}
              {bundledReady
                ? "Add a server to build its offline installer; it appears here within minutes of installing."
                : "Once the AuditRail agent is enabled, add your servers here."}
            </div>
          ) : (
            <DataTable rows={rows} getId={(r) => r.id} columns={columns}
              onSearch={setQ} searchPlaceholder="Search hostname, IP…"
              onRowClick={(r) => open(r.id)}
              emptyMessage="No servers." noMatchMessage="No server matches these filters." />
          )}
        </>
      )}

      {adding && <AddServerWizard lanHost={s?.bundled.lan_host ?? null} onClose={() => setAdding(false)}
        onDone={() => { setAdding(false); setTab("packages"); }} />}
      {openId && <ServerDrawer id={openId} onClose={() => open(null)} />}
    </>
  );
}

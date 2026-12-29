import { ComponentType, Suspense, lazy, useEffect, useMemo, useRef, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { AlertTriangle, Download, RefreshCw } from "lucide-react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, downloadFile, errText, get } from "../../../lib/api";
import { useCan } from "../../../lib/auth";
import { Card, Drawer, Empty, Loading, Pill, Table, Td, cn } from "../../../lib/ui";
import { ConnectModal } from "./ConnectModal";
import { TypeMark, useConnectorTypes } from "./Integrations";
import {
  STATUS_TONE, duration, intervalLabel, relative, titleCase, when,
  type CollectedEvidence, type ConnObject, type Connector, type Host, type PanelProps,
  type Sync, type SyncError,
} from "./types";

/**
 * Per-type panels: `./panels/<connector type key>.tsx`, default export, PanelProps. Globbed so a
 * new connector (Wave 2: Wazuh, Zabbix, Nessus, OpenVAS, Fleet) adds a file, not an edit here.
 */
const PANELS = import.meta.glob<{ default: ComponentType<PanelProps> }>("./panels/*.tsx");
const panelCache = new Map<string, ComponentType<PanelProps>>();

function TypePanel(props: PanelProps) {
  const key = `./panels/${props.connector.connector_type}.tsx`;
  const Comp = useMemo(() => {
    const loader = PANELS[key];
    if (!loader) return null;
    if (!panelCache.has(key)) panelCache.set(key, lazy(loader));
    return panelCache.get(key)!;
  }, [key]);
  if (!Comp) return null;
  return (
    <Suspense fallback={<div className="h-24 animate-pulse rounded-xl border border-bd bg-paper" />}>
      <Comp {...props} />
    </Suspense>
  );
}

type Tab = "overview" | "history" | "errors" | "evidence" | "objects" | "hosts";

function Row({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex items-start gap-2 border-t border-bd py-1.5 text-label first:border-t-0">
      <span className="w-36 shrink-0 text-txt3">{label}</span>
      <span className="min-w-0 flex-1 break-words">{children}</span>
    </div>
  );
}

function Overview({ c, evidence }: { c: Connector; evidence: CollectedEvidence[] }) {
  const types = useConnectorTypes();
  const type = types.data?.find((t) => t.key === c.connector_type);
  const label = (name: string) =>
    type?.config_fields.find((f) => f.name === name)?.label ?? name;
  return (
    <div className="flex flex-col gap-4">
      <TypePanel connector={c} type={type} evidence={evidence} />
      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        <Card>
          <div className="eyebrow mb-2">Connection</div>
          <Row label="Type">{c.type_display_name}{!c.type_installed && " (not installed on this server)"}</Row>
          <Row label="Mode">{titleCase(c.mode)}</Row>
          {/* A bundled tool's address is a private Docker hostname — meaningless to an admin
              and never something to open. */}
          <Row label="Base URL">{c.mode === "BUNDLED" && type?.bundled_setup_path
            ? "Internal to this AuditRail (not exposed)"
            : <span className="font-mono">{c.base_url ?? "—"}</span>}</Row>
          {Object.entries(c.config).map(([k, v]) => (
            <Row key={k} label={label(k)}>
              <span className="font-mono">{typeof v === "boolean" ? (v ? "yes" : "no")
                : typeof v === "string" && v.includes("-----BEGIN") ? "PEM certificate"
                : String(v ?? "—") || "—"}</span>
            </Row>))}
          <Row label="TLS">
            {c.verify_tls
              ? (c.ca_pem ? "Verified against a custom CA" : "Verified")
              : <span className="inline-flex items-center gap-1 text-bad"><AlertTriangle size={13} /> Verification off</span>}
          </Row>
        </Card>
        <Card>
          <div className="eyebrow mb-2">Credentials and schedule</div>
          <Row label="Credentials">
            {c.credentials_set ? <>Stored <span className="font-mono">{c.credentials_hint ?? ""}</span></>
              : <span className="text-txt3">None stored</span>}
          </Row>
          <Row label="Sync every">{intervalLabel(c.sync_interval_minutes)}{c.auto_sync ? "" : " (automatic sync off)"}</Row>
          <Row label="Next sync">{c.auto_sync && c.status !== "DISABLED" && c.status !== "DISCONNECTED"
            ? `${relative(c.next_sync_at)} · ${when(c.next_sync_at)}` : "—"}</Row>
          <Row label="Last success">{c.last_success_at ? `${relative(c.last_success_at)} · ${when(c.last_success_at)}` : "Never"}</Row>
          {c.consecutive_failures > 0 && <Row label="Failures in a row">{c.consecutive_failures}</Row>}
          {c.last_error && <Row label="Last error"><span className="text-bad">{c.last_error}</span></Row>}
          {c.disconnected_at && <Row label="Disconnected">{when(c.disconnected_at)}</Row>}
        </Card>
      </div>
    </div>
  );
}

function History({ c }: { c: Connector }) {
  const syncs = useQuery({
    queryKey: ["connectors", c.id, "syncs"], queryFn: () => get<Sync[]>(`/connectors/${c.id}/syncs?limit=200`),
  });
  const [err, setErr] = useState("");
  if (syncs.isLoading) return <Loading />;
  const rows = syncs.data ?? [];
  return (
    <>
      <div className="mb-2 flex justify-end">
        <button className="btn py-1.5" onClick={() =>
          downloadFile(`/connectors/${c.id}/syncs.csv`, "sync-history.csv").catch((e) => setErr(errText(e, "Download failed.")))}>
          <Download size={14} /> CSV</button>
      </div>
      {err && <div className="mb-2 rounded-md bg-bad-bg px-3 py-2 text-label text-bad">{err}</div>}
      {rows.length === 0 ? <Empty>No syncs yet.</Empty> : (
        <Table head={["Started", "Trigger", "Status", "Objects", "Evidence", "Hosts", "Errors", "Duration"]}>
          {rows.map((s) => (
            <tr key={s.id} title={s.summary ?? ""}>
              <Td className="whitespace-nowrap text-txt2">{when(s.started_at)}</Td>
              <Td>{titleCase(s.trigger)}</Td>
              <Td><Pill tone={STATUS_TONE[s.status]}>{titleCase(s.status)}</Pill></Td>
              <Td className="tnum">{s.objects_seen} <span className="text-txt3">({s.objects_changed} changed)</span></Td>
              <Td className="tnum">{s.evidence_created} new · {s.evidence_updated} updated</Td>
              <Td className="tnum">{s.hosts_upserted}</Td>
              <Td className={cn("tnum", s.error_count && "text-bad")}>{s.error_count}</Td>
              <Td className="text-txt2">{duration(s.started_at, s.finished_at)}</Td>
            </tr>))}
        </Table>)}
    </>
  );
}

function Errors({ c }: { c: Connector }) {
  const errors = useQuery({
    queryKey: ["connectors", c.id, "errors"], queryFn: () => get<SyncError[]>(`/connectors/${c.id}/errors`),
  });
  if (errors.isLoading) return <Loading />;
  const rows = errors.data ?? [];
  if (!rows.length) return <Empty>No API errors recorded.</Empty>;
  return (
    <Table head={["Time", "Kind", "HTTP", "Endpoint", "Message"]}>
      {rows.map((e) => (
        <tr key={e.id}>
          <Td className="whitespace-nowrap text-txt2">{when(e.occurred_at)}</Td>
          <Td><Pill tone={e.kind === "RATE_LIMIT" || e.kind === "TIMEOUT" ? "warn" : "bad"}>{e.kind}</Pill></Td>
          <Td className="tnum text-txt2">{e.http_status ?? "—"}</Td>
          <Td><span className="font-mono text-caption">{e.endpoint ?? "—"}</span></Td>
          <Td className="text-txt2">{e.message}</Td>
        </tr>))}
    </Table>
  );
}

function EvidenceTab({ c, evidence }: { c: Connector; evidence: CollectedEvidence[] }) {
  const qc = useQueryClient();
  const can = useCan();
  const [err, setErr] = useState("");
  const link = useMutation({
    mutationFn: (p: { evidence_id: string; control_id: string }) =>
      api.post(`/evidence/${p.evidence_id}/controls`, { control_id: p.control_id }),
    onSuccess: () => {
      setErr("");
      qc.invalidateQueries({ queryKey: ["connectors", c.id, "evidence"] });
      qc.invalidateQueries({ queryKey: ["evidence"] });
    },
    onError: (e: any) => setErr(errText(e, "Could not link the control.")),
  });
  if (!evidence.length) return <Empty>Nothing collected yet. Run a sync.</Empty>;
  const canLink = can("evidence", "edit");
  return (
    <>
      {err && <div className="mb-2 rounded-md bg-bad-bg px-3 py-2 text-label text-bad">{err}</div>}
      <Table head={["Evidence", "Collected", "Status", "Controls", "Suggested"]}>
        {evidence.map((e) => (
          <tr key={e.id}>
            <Td>
              <Link to={`/evidence/view/${e.id}`} className="font-medium hover:text-accent">{e.title}</Link>
              {e.description && <div className="text-caption text-txt3">{e.description}</div>}
            </Td>
            <Td className="whitespace-nowrap text-txt2" >
              <span title={when(e.last_collected_at)}>{relative(e.last_collected_at)}</span>
              <div className="text-caption text-txt3">{e.snapshot_count} version{e.snapshot_count === 1 ? "" : "s"}</div>
            </Td>
            <Td><Pill tone={e.status}>{e.status}</Pill></Td>
            <Td>
              {e.linked_controls.length ? e.linked_controls.map((lc) => (
                <Link key={lc.id} to={`/controls/view/${lc.id}`}
                  className="mr-1.5 font-mono text-label font-semibold text-accent hover:underline">{lc.code}</Link>))
                : <span className="text-txt3">—</span>}
            </Td>
            <Td>
              <span className="flex flex-wrap gap-1.5">
                {e.suggested_controls.map((s) => s.linked ? (
                  <span key={s.code} className="rounded-full border border-bd bg-ok-bg px-2 py-0.5 font-mono text-caption text-ok">✓ {s.code}</span>
                ) : s.control_id ? (
                  <button key={s.code} disabled={!canLink || link.isPending}
                    title={canLink ? `Link ${s.code} to this evidence` : "Needs evidence edit permission"}
                    onClick={() => link.mutate({ evidence_id: e.id, control_id: s.control_id! })}
                    className="rounded-full border border-accent px-2 py-0.5 font-mono text-caption text-accent hover:bg-[rgba(249,115,22,0.09)] disabled:border-bd disabled:text-txt3">
                    Link {s.code}</button>
                ) : (
                  <span key={s.code} title="Not in this organisation's control library"
                    className="rounded-full border border-dashed border-bd px-2 py-0.5 font-mono text-caption text-txt3">{s.code}</span>
                ))}
              </span>
            </Td>
          </tr>))}
      </Table>
    </>
  );
}

function Objects({ c }: { c: Connector }) {
  const [type, setType] = useState("");
  const [q, setQ] = useState("");
  const [open, setOpen] = useState<ConnObject | null>(null);
  const params = new URLSearchParams({ ...(type ? { type } : {}), ...(q.trim() ? { q: q.trim() } : {}) });
  const objects = useQuery({
    queryKey: ["connectors", c.id, "objects", type, q.trim()],
    queryFn: () => get<{ objects: ConnObject[]; counts: Record<string, number> }>(`/connectors/${c.id}/objects?${params}`),
  });
  const counts = objects.data?.counts ?? {};
  return (
    <>
      <div className="mb-3 flex flex-wrap gap-2">
        <select value={type} onChange={(e) => setType(e.target.value)} aria-label="Object type"
          className="rounded-md border border-bd bg-paper px-3 py-2 text-sm">
          <option value="">All types</option>
          {Object.entries(counts).map(([t, n]) => <option key={t} value={t}>{t} ({n})</option>)}
        </select>
        <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search name or id…"
          className="min-w-[240px] flex-1 rounded-md border border-bd bg-paper px-3 py-2 text-sm" />
      </div>
      {objects.isLoading ? <Loading /> : !(objects.data?.objects.length) ? <Empty>No objects.</Empty> : (
        <Table head={["Name", "Type", "External id", "Last seen", "Last changed"]}>
          {objects.data!.objects.map((o) => (
            <tr key={o.id} className="cursor-pointer hover:bg-canvas" onClick={() => setOpen(o)}>
              <Td className="font-medium">{o.display_name ?? o.external_id}</Td>
              <Td><span className="font-mono text-caption">{o.object_type}</span></Td>
              <Td><span className="font-mono text-caption text-txt2">{o.external_id}</span></Td>
              <Td className="text-txt2">{relative(o.last_seen_at)}</Td>
              <Td className="text-txt2">{relative(o.last_changed_at)}</Td>
            </tr>))}
        </Table>)}
      <Drawer open={!!open} onClose={() => setOpen(null)} title={open?.display_name ?? open?.external_id ?? ""}
        sub={open?.object_type}>
        {open && (
          <>
            <div className="text-caption text-txt3">First seen {when(open.first_seen_at)} · last changed {when(open.last_changed_at)}</div>
            <pre className="overflow-x-auto rounded-md border border-bd bg-paper p-3 font-mono text-caption">
              {JSON.stringify(open.payload, null, 2)}</pre>
          </>)}
      </Drawer>
    </>
  );
}

function Hosts({ c }: { c: Connector }) {
  const hosts = useQuery({ queryKey: ["connectors", c.id, "hosts"], queryFn: () => get<Host[]>(`/connectors/${c.id}/hosts`) });
  if (hosts.isLoading) return <Loading />;
  const rows = hosts.data ?? [];
  if (!rows.length) return <Empty>No hosts reported.</Empty>;
  return (
    <Table head={["Host", "Kind", "Addresses", "OS", "Agent", "Status", "Checks", "Last seen"]}>
      {rows.map((h) => (
        <tr key={h.id}>
          <Td className="font-medium">{h.hostname ?? h.external_id}</Td>
          <Td className="text-txt2">
            <span title={h.host_kind_override ? `Set by hand in Servers (detected: ${titleCase(h.host_kind.replace(/_/g, " "))})` : undefined}>
              {titleCase(h.effective_kind.replace(/_/g, " "))}{h.host_kind_override && <span className="text-txt3"> *</span>}</span></Td>
          <Td><span className="font-mono text-caption">{h.ip_addresses.join(", ") || "—"}</span></Td>
          <Td className="text-txt2">{[h.os_name, h.os_version].filter(Boolean).join(" ") || "—"}</Td>
          <Td className="text-txt2">{[h.agent_name, h.agent_version].filter(Boolean).join(" ") || "—"}</Td>
          <Td><Pill tone={h.status === "ONLINE" ? "ok" : h.status === "OFFLINE" ? "bad" : "na"}>{titleCase(h.status.replace(/_/g, " "))}</Pill></Td>
          <Td className="tnum">
            <span className="text-ok">{h.checks.PASS ?? 0} pass</span> ·{" "}
            <span className={cn((h.checks.FAIL ?? 0) > 0 && "text-bad")}>{h.checks.FAIL ?? 0} fail</span>
          </Td>
          <Td className="text-txt2">{relative(h.last_seen_at)}</Td>
        </tr>))}
    </Table>
  );
}

export default function IntegrationDetail() {
  const { id = "" } = useParams();
  const nav = useNavigate();
  const qc = useQueryClient();
  const can = useCan();
  const [tab, setTab] = useState<Tab>("overview");
  const [editing, setEditing] = useState(false);
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const types = useConnectorTypes();
  const conn = useQuery({
    queryKey: ["connectors", id], queryFn: () => get<Connector>(`/connectors/${id}`),
    refetchInterval: (q) => (q.state.data?.running ? 2500 : false),
  });
  const evidence = useQuery({
    queryKey: ["connectors", id, "evidence"], enabled: can("evidence", "view") && !!conn.data,
    queryFn: () => get<CollectedEvidence[]>(`/connectors/${id}/evidence`),
  });
  const refresh = () => qc.invalidateQueries({ queryKey: ["connectors"] });
  // A sync runs in the background, so the tab queries go stale when it finishes, not when it is
  // started. Keyed on the last sync too: a fast sync can finish before `running` is ever seen.
  const syncMark = conn.data ? `${conn.data.running}:${conn.data.last_sync?.id}:${conn.data.last_sync?.status}` : "";
  const prevMark = useRef("");
  useEffect(() => {
    if (prevMark.current && syncMark && prevMark.current !== syncMark) {
      qc.invalidateQueries({ predicate: (q) => q.queryKey[0] === "connectors" && q.queryKey[1] === id && q.queryKey.length > 2 });
      qc.invalidateQueries({ queryKey: ["evidence"] });
    }
    prevMark.current = syncMark;
  }, [syncMark, id, qc]);
  const sync = useMutation({
    mutationFn: () => api.post(`/connectors/${id}/sync`),
    onSuccess: () => { setMsg(null); refresh(); },
    onError: (e: any) => setMsg({ ok: false, text: errText(e, "Could not start a sync.") }),
  });
  const test = useMutation({
    mutationFn: () => api.post(`/connectors/${id}/test`),
    onSuccess: (r) => { setMsg({ ok: r.data.ok, text: r.data.message }); refresh(); },
    onError: (e: any) => setMsg({ ok: false, text: errText(e, "Could not test the connection.") }),
  });
  const disconnect = useMutation({
    mutationFn: () => api.delete(`/connectors/${id}`),
    onSuccess: () => { refresh(); setMsg({ ok: true, text: "Disconnected. Collected evidence and history are kept." }); },
    onError: (e: any) => setMsg({ ok: false, text: errText(e, "Could not disconnect.") }),
  });

  if (conn.isLoading || types.isLoading) return <Loading />;
  const c = conn.data;
  if (conn.isError || !c) return (
    <>
      <Link to="/admin/integrations" className="text-sm text-txt2 hover:text-ink">← Integrations</Link>
      <div className="mt-6"><Empty>That connection no longer exists, or you do not have access to it.</Empty></div>
    </>
  );
  const type = types.data?.find((t) => t.key === c.connector_type);
  const canEdit = can("connectors", "edit");
  const gone = c.status === "DISCONNECTED";
  const runnable = !gone && c.status !== "DISABLED";
  const tabs: [Tab, string][] = [
    ["overview", "Overview"], ["history", "Sync history"], ["errors", "Errors"],
    ...(can("evidence", "view") ? [["evidence", `Evidence${c.evidence_count ? ` · ${c.evidence_count}` : ""}`] as [Tab, string]] : []),
    ["objects", "Objects"],
    ...(type?.emits_hosts ? [["hosts", "Hosts"] as [Tab, string]] : []),
  ];

  return (
    <>
      <Link to="/admin/integrations" className="text-sm text-txt2 hover:text-ink">← Integrations</Link>
      <div className="mb-1 mt-2 flex flex-wrap items-center gap-3">
        <TypeMark name={c.type_display_name} />
        <h1 className="text-title font-semibold tracking-[-0.01em]">{c.name}</h1>
        <Pill tone={STATUS_TONE[c.status]}>{titleCase(c.status)}</Pill>
        {!c.verify_tls && <Pill tone="bad">TLS verification off</Pill>}
      </div>
      <p className="mb-4 flex flex-wrap items-center gap-x-1.5 gap-y-2 text-sm text-txt2">
        <span>{c.type_display_name} · {titleCase(c.mode)}</span>
        <span>·</span>
        {c.running
          ? <span className="inline-flex items-center gap-1.5 text-info"><RefreshCw size={13} className="animate-spin" /> Syncing…</span>
          : <span data-testid="last-sync">Last sync {c.last_sync
              ? `${relative(c.last_sync.finished_at ?? c.last_sync.started_at)} (${titleCase(c.last_sync.status)})` : "never"}</span>}
        {canEdit && runnable && (
          <>
            <button onClick={() => sync.mutate()} disabled={c.running || sync.isPending} className="btn btn-primary ml-2 py-1.5 disabled:opacity-50">Sync now</button>
            <button onClick={() => test.mutate()} disabled={c.running || test.isPending} className="btn py-1.5 disabled:opacity-50">
              {test.isPending ? "Testing…" : "Test"}</button>
          </>)}
        {/* A paired bundled tool holds credentials AuditRail generated; the form would only let
            someone overwrite them. Re-pairing goes through the Integrations card instead. */}
        {canEdit && type && !(c.mode === "BUNDLED" && type.bundled_setup_path) && (
          <button onClick={() => setEditing(true)} className="btn py-1.5">{gone ? "Reconnect" : "Edit"}</button>)}
        {canEdit && !gone && (
          <button onClick={() => api.patch(`/connectors/${id}`, { enabled: c.status === "DISABLED" })
            .then(refresh).catch((e) => setMsg({ ok: false, text: errText(e, "Could not change it.") }))}
            className="btn py-1.5">{c.status === "DISABLED" ? "Enable" : "Disable"}</button>)}
        {can("connectors", "delete") && !gone && (
          <button onClick={() => {
            if (confirm(`Disconnect "${c.name}"?\n\nIts stored credentials are deleted and it stops syncing. ` +
              "Everything it already collected — evidence, history, objects — is kept.")) disconnect.mutate();
          }} className="btn py-1.5 text-bad hover:border-bad">Disconnect</button>)}
        {can("connectors", "delete") && gone && !c.evidence_count && (
          <button onClick={() => {
            if (confirm(`Delete "${c.name}" permanently? It never produced evidence.`))
              api.delete(`/connectors/${id}?hard=true`).then(() => { refresh(); nav("/admin/integrations"); })
                .catch((e) => setMsg({ ok: false, text: errText(e, "Could not delete.") }));
          }} className="btn py-1.5 text-bad hover:border-bad">Delete</button>)}
      </p>
      {msg && (
        <div className={cn("mb-4 rounded-md px-3 py-2 text-label", msg.ok ? "bg-ok-bg text-ok" : "bg-bad-bg text-bad")}>{msg.text}</div>)}

      <div className="mb-4 flex flex-wrap gap-1.5 border-b border-bd pb-2" role="tablist">
        {tabs.map(([k, label]) => (
          <button key={k} role="tab" aria-selected={tab === k} onClick={() => setTab(k)}
            className={cn("rounded-md px-3 py-1.5 text-sm font-medium",
              tab === k ? "bg-[rgba(249,115,22,0.09)] text-ink" : "text-txt2 hover:bg-canvas")}>{label}</button>))}
      </div>

      {tab === "overview" && <Overview c={c} evidence={evidence.data ?? []} />}
      {tab === "history" && <History c={c} />}
      {tab === "errors" && <Errors c={c} />}
      {tab === "evidence" && (evidence.isLoading ? <Loading /> : <EvidenceTab c={c} evidence={evidence.data ?? []} />)}
      {tab === "objects" && <Objects c={c} />}
      {tab === "hosts" && <Hosts c={c} />}

      {editing && type && (
        <ConnectModal type={type} existing={c} onClose={() => setEditing(false)}
          onSaved={(_c, t) => {
            setEditing(false);
            if (t) setMsg({ ok: t.ok, text: t.message });
            refresh();
          }} />)}
    </>
  );
}

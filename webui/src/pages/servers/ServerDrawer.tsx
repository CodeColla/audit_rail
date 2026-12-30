import { useState } from "react";
import { Link } from "react-router-dom";
import { ExternalLink } from "lucide-react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, errText, get } from "../../lib/api";
import { useCan } from "../../lib/auth";
import { cn, Drawer, inputCls, Loading, Pill } from "../../lib/ui";
import {
  ago, assetCandidate, fmtWhen, HOST_KINDS, KIND_LABEL, osText, REPORT_LABEL, SEVERITIES, STATUS_LABEL,
  STATUS_TONE, type AssetCandidate, type Check, type HostKind, type ServerDetail,
} from "../../lib/servers";

type AssetOpt = { id: string; name: string; hostname: string | null };

function Section({ title, aside, children }: { title: string; aside?: React.ReactNode; children: React.ReactNode }) {
  return (
    <section className="card p-4">
      <div className="mb-2.5 flex items-baseline justify-between gap-3">
        <h4 className="text-sm font-semibold">{title}</h4>
        {aside && <div className="text-caption text-txt3">{aside}</div>}
      </div>
      {children}
    </section>
  );
}

function CheckRow({ c }: { c: Check }) {
  const [open, setOpen] = useState(false);
  const fix = c.result === "FAIL" ? c.detail?.resolution : null;
  return (
    <li className="border-b border-bd py-2 last:border-0">
      <div className="flex items-start gap-2.5">
        <div className="min-w-0 flex-1">
          <div className="text-sm">{c.check_name}</div>
          {c.result === "FAIL" && c.first_failed_at && (
            <div className="text-caption text-txt3">Failing since {fmtWhen(c.first_failed_at)}</div>)}
        </div>
        {fix && (
          <button onClick={() => setOpen((o) => !o)} className="text-caption text-accent hover:underline">
            {open ? "Hide fix" : "How to fix"}</button>)}
        {/* [1.6.0 #92] a custom check carries the severity its author gave it */}
        {c.severity && <span className="text-caption text-txt3" title="Severity of this custom check">{c.severity.toLowerCase()}</span>}
        <Pill tone={STATUS_TONE[c.result]}>{c.result === "NOT_APPLICABLE" ? "N/A" : c.result.toLowerCase()}</Pill>
      </div>
      {open && fix && <p className="mt-1.5 rounded-md bg-canvas px-2.5 py-2 text-label text-txt2">{fix}</p>}
    </li>
  );
}

/** Each fleet.* report is a list of flat rows; render them as a compact table of the first
 * columns so a 400-package inventory does not swamp the drawer. */
function ReportTable({ rows }: { rows: Record<string, string>[] }) {
  const [all, setAll] = useState(false);
  if (!rows.length) return <div className="text-label text-txt3">Nothing reported.</div>;
  const cols = Object.keys(rows[0]).slice(0, 4);
  const shown = all ? rows : rows.slice(0, 8);
  return (
    <>
      <div className="overflow-x-auto">
        <table className="w-full text-label">
          <thead><tr>{cols.map((c) => <th key={c} className="border-b border-bd py-1 pr-3 text-left font-semibold text-txt2">{c}</th>)}</tr></thead>
          <tbody>
            {shown.map((r, i) => (
              <tr key={i}>{cols.map((c) => <td key={c} className="border-b border-bd py-1 pr-3 font-mono text-caption text-txt2">{String(r[c] ?? "")}</td>)}</tr>))}
          </tbody>
        </table>
      </div>
      {rows.length > 8 && (
        <button onClick={() => setAll((a) => !a)} className="mt-1.5 text-caption text-accent hover:underline">
          {all ? "Show fewer" : `Show all ${rows.length}`}</button>)}
    </>
  );
}

export function ServerDrawer({ id, onClose }: { id: string; onClose: () => void }) {
  const can = useCan();
  const qc = useQueryClient();
  const [err, setErr] = useState("");
  const [confirmRemove, setConfirmRemove] = useState(false);
  const [candidate, setCandidate] = useState<AssetCandidate | null>(null);
  const { data: s, isLoading, error } = useQuery({
    queryKey: ["servers", "detail", id], queryFn: () => get<ServerDetail>(`/servers/${id}`) });
  const assets = useQuery({
    queryKey: ["assets", "options"], queryFn: () => get<AssetOpt[]>("/assets"),
    enabled: can("servers", "edit") && can("assets", "view") });

  const done = () => { qc.invalidateQueries({ queryKey: ["servers"] }); setErr(""); setCandidate(null); };
  const link = useMutation({
    mutationFn: (asset_id: string | null) => api.patch(`/servers/${id}`, { asset_id }),
    onSuccess: done, onError: (e) => setErr(errText(e, "Could not link the asset.")) });
  const createAsset = useMutation({
    mutationFn: () => api.post(`/servers/${id}/asset`),
    onSuccess: () => { done(); qc.invalidateQueries({ queryKey: ["assets"] }); },
    onError: (e) => { const c = assetCandidate(e); if (c) { setCandidate(c); setErr(""); } else setErr(errText(e, "Could not create the asset.")); } });
  const setKind = useMutation({
    mutationFn: (host_kind_override: HostKind | null) => api.patch(`/servers/${id}`, { host_kind_override }),
    onSuccess: done, onError: (e) => setErr(errText(e, "Could not change the type.")) });
  const remove = useMutation({
    mutationFn: () => api.delete(`/servers/${id}`),
    onSuccess: () => { done(); onClose(); },
    onError: (e) => setErr(errText(e, "Could not remove the server.")) });

  const title = s ? (s.hostname ?? s.external_id) : "Server";
  return (
    <Drawer open onClose={onClose} title={title} sub={s ? osText(s) : undefined}>
      {isLoading ? <Loading /> : error || !s ? (
        <div className="text-sm text-bad">{errText(error, "Could not load this server.")}</div>
      ) : (
        <>
          <section className="card grid grid-cols-2 gap-x-4 gap-y-2.5 p-4 text-sm">
            <div><div className="text-caption text-txt3">Status</div>
              <Pill tone={STATUS_TONE[s.status]}>{STATUS_LABEL[s.status]}</Pill></div>
            <div><div className="text-caption text-txt3">Last seen</div>
              <span title={fmtWhen(s.last_seen_at)}>{ago(s.last_seen_at)}</span></div>
            <div><div className="text-caption text-txt3">IP addresses</div>
              <span className="font-mono text-label">{s.ip_addresses.join(", ") || "—"}</span></div>
            <div><div className="text-caption text-txt3">Agent</div>
              {s.agent_version ? `${s.agent_name ?? "agent"} ${s.agent_version}` : "—"}</div>
            <div><div className="text-caption text-txt3">Source</div>
              {s.connector_mode === "BUNDLED" ? "AuditRail agent" : s.connector?.name ?? s.connector_name}</div>
            <div><div className="text-caption text-txt3">First seen</div>{fmtWhen(s.first_seen_at)}</div>
            <div className="col-span-2">
              <div className="text-caption text-txt3">Type</div>
              {can("servers", "edit") ? (
                <select className={cn(inputCls, "mt-0.5 w-auto")} aria-label="Server type" disabled={setKind.isPending}
                  value={s.host_kind_override ?? ""} data-testid="kind-select"
                  onChange={(e) => setKind.mutate((e.target.value || null) as HostKind | null)}>
                  <option value="">(auto: {KIND_LABEL[s.host_kind] ?? s.host_kind})</option>
                  {HOST_KINDS.map((k) => <option key={k} value={k}>{KIND_LABEL[k]}</option>)}
                </select>
              ) : (
                <span>{KIND_LABEL[s.effective_kind] ?? s.effective_kind}
                  {s.host_kind_override && <span className="text-txt3"> (set by hand)</span>}</span>)}
            </div>
          </section>

          {err && <div className="rounded-md bg-bad-bg px-3 py-2 text-label text-bad">{err}</div>}

          <Section title="Hardening checks"
            aside={`${s.check_counts.PASS ?? 0} pass · ${s.check_counts.FAIL ?? 0} fail`}>
            {s.checks.length === 0 ? (
              <div className="text-label text-txt3">No check results yet — they arrive with the agent's first daily snapshot.</div>
            ) : s.checks.map((g) => (
              <div key={g.category} className="mb-2 last:mb-0">
                <div className="mt-1 text-caption font-semibold uppercase tracking-wide text-txt3">{g.label}</div>
                <ul>{[...g.checks].sort((a, b) => Number(b.result === "FAIL") - Number(a.result === "FAIL"))
                  .map((c) => <CheckRow key={c.check_key} c={c} />)}</ul>
              </div>))}
          </Section>

          <Section title="Vulnerabilities"
            aside={s.vulnerabilities.source === "register" ? "From the vulnerability register" : "Reported by the agent"}>
            <div className="mb-2 flex flex-wrap gap-1.5">
              {SEVERITIES.filter((v) => v !== "INFO").map((sev) => (
                <span key={sev} className={cn("rounded-md border border-bd px-2 py-1 text-label",
                  s.vulnerabilities.counts[sev] ? "font-semibold" : "text-txt3")}>
                  {sev.toLowerCase()} <span className="tnum">{s.vulnerabilities.counts[sev] ?? 0}</span></span>))}
            </div>
            {s.vulnerabilities.cves.length > 0 && (
              <ul className="max-h-56 overflow-y-auto text-label">
                {s.vulnerabilities.cves.map((c) => (
                  <li key={c.cve} className="flex gap-2 border-b border-bd py-1 last:border-0">
                    <span className="w-36 shrink-0 font-mono">{c.cve}</span>
                    <span className="w-10 shrink-0 tnum text-txt2">{c.cvss_score ?? "—"}</span>
                    <span className="truncate text-txt3">{c.software.join(", ")}</span>
                  </li>))}
              </ul>)}
          </Section>

          {Object.entries(REPORT_LABEL).map(([key, label]) => {
            const r = s.reports[key];
            if (!r) return null;
            return (
              <Section key={key} title={label} aside={r.changed_at ? `Changed ${ago(r.changed_at)}` : undefined}>
                <ReportTable rows={r.rows} />
              </Section>);
          })}

          <Section title="Linked asset">
            {s.asset ? (
              <div className="flex items-center gap-2 text-sm">
                <Link to={`/assets/view/${s.asset.id}`} className="inline-flex items-center gap-1 font-medium text-accent hover:underline">
                  {s.asset.name} <ExternalLink size={12} /></Link>
                {s.asset.hostname && <span className="text-txt3">{s.asset.hostname}</span>}
                {can("servers", "edit") && (
                  <button onClick={() => link.mutate(null)} disabled={link.isPending}
                    className="ml-auto text-label text-txt3 hover:text-bad">Unlink</button>)}
              </div>
            ) : can("servers", "edit") && (assets.data || can("assets", "add")) ? (
              <div className="space-y-2">
                {can("assets", "add") && s.status !== "REMOVED" && (
                  candidate ? (
                    <div className="rounded-md bg-warn-bg px-3 py-2 text-label text-ink" data-testid="asset-candidate">
                      The register already has <span className="font-medium">{candidate.candidate_asset_name}</span> with
                      this hostname.
                      <div className="mt-1.5 flex gap-2">
                        <button className="btn py-1" disabled={link.isPending}
                          onClick={() => link.mutate(candidate.candidate_asset_id)}>Link existing</button>
                        <button className="btn py-1" onClick={() => setCandidate(null)}>Cancel</button>
                      </div>
                    </div>
                  ) : (
                    <button className="btn" disabled={createAsset.isPending} onClick={() => createAsset.mutate()}
                      data-testid="drawer-create-asset">
                      {createAsset.isPending ? "Creating…" : "Create & link asset"}</button>))}
                {assets.data && (
                  <select className={inputCls} defaultValue="" disabled={link.isPending} aria-label="Link to asset"
                    onChange={(e) => e.target.value && link.mutate(e.target.value)}>
                    <option value="">Link to an asset in the register…</option>
                    {assets.data.map((a) => <option key={a.id} value={a.id}>{a.name}{a.hostname ? ` — ${a.hostname}` : ""}</option>)}
                  </select>)}
                {can("assets", "add") && (
                  <p className="text-caption text-txt3">Creates a virtual asset named after the hostname, with its IP,
                    OS and hardware serial, typed Server or Workstation.</p>)}
              </div>
            ) : <div className="text-label text-txt3">Not linked to an asset.</div>}
          </Section>

          {can("servers", "delete") && s.status !== "REMOVED" && (
            <section className="rounded-xl border border-bad/30 bg-paper p-4">
              <h4 className="text-sm font-semibold">Remove server</h4>
              <p className="mt-1 text-label text-txt2">
                Stops tracking this server. Its history, check results and evidence stay. Uninstall the
                agent first — an agent that is still installed enrols again and the server reappears.
              </p>
              {confirmRemove ? (
                <div className="mt-2.5 flex gap-2">
                  <button onClick={() => remove.mutate()} disabled={remove.isPending}
                    className="btn border-bad bg-bad text-white hover:bg-bad/90">
                    {remove.isPending ? "Removing…" : "Remove for good"}</button>
                  <button onClick={() => setConfirmRemove(false)} className="btn">Cancel</button>
                </div>
              ) : (
                <button onClick={() => setConfirmRemove(true)} className="btn mt-2.5 text-bad">Remove server</button>
              )}
            </section>)}
        </>
      )}
    </Drawer>
  );
}

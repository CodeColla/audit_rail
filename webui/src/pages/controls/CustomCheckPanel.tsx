/** #92 — what a custom Fleet / osquery check adds to its control test's page: the query (read-only,
 *  with every version that ever ran on hosts), the bundled Fleet push state with "Push now", the
 *  result on each host, and delete (which keeps the test's history). */
import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { History, RefreshCw, Trash2 } from "lucide-react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, errText, get } from "../../lib/api";
import { useCan } from "../../lib/auth";
import { Card, cn, Modal, Pill, Table, Td } from "../../lib/ui";
import {
  CustomCheck, CustomVersion, FLEET_STATUS, PLATFORM_LABEL, SEVERITY_TONE, fmtWhen,
} from "../../lib/controlTests";

const HOST_TONE: Record<string, string> = { PASS: "ok", FAIL: "bad", UNKNOWN: "na", NOT_APPLICABLE: "na" };

function Versions({ id, onClose }: { id: string; onClose: () => void }) {
  const v = useQuery({ queryKey: ["control-tests", "custom-versions", id],
    queryFn: () => get<CustomVersion[]>(`/control-tests/custom/${id}/versions`) });
  return (
    <Modal open onClose={onClose} size="lg" title="Query history">
      <div className="flex flex-col gap-3 p-5">
        <p className="text-label text-txt3">Every version of the SQL that was pushed to hosts, oldest first. This history cannot be edited.</p>
        {(v.data ?? []).slice().reverse().map((x) => (
          <div key={x.id} className="rounded-md border border-bd p-3" data-testid="custom-version">
            <div className="mb-1 flex flex-wrap items-center gap-2 text-caption text-txt3">
              <span className="font-semibold text-ink">v{x.version}</span>
              <span>{fmtWhen(x.created_at)} UTC</span>
              <span>by {x.changed_by_name ?? "—"}</span>
              <span>{x.platforms.map((p) => PLATFORM_LABEL[p]).join(", ")}</span>
              {x.template_key && <span>template {x.template_key}</span>}
              <span className="font-mono">sha256 {x.query_sha256.slice(0, 12)}…</span>
            </div>
            <pre className="whitespace-pre-wrap break-all font-mono text-caption">{x.query}</pre>
          </div>))}
      </div>
    </Modal>);
}

export default function CustomCheckPanel({ check }: { check: CustomCheck }) {
  const can = useCan();
  const qc = useQueryClient();
  const nav = useNavigate();
  const [history, setHistory] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [msg, setMsg] = useState<{ tone: "ok" | "bad"; text: string } | null>(null);
  const detail = useQuery({ queryKey: ["control-tests", "custom", check.id],
    queryFn: () => get<CustomCheck>(`/control-tests/custom/${check.id}`) });
  const c = detail.data ?? check;
  const st = FLEET_STATUS[c.fleet_status];

  const push = useMutation({
    mutationFn: () => api.post<CustomCheck>(`/control-tests/custom/${check.id}/sync`).then((r) => r.data),
    onSuccess: (out) => {
      qc.invalidateQueries({ queryKey: ["control-tests"] });
      setMsg(out.fleet_status === "ERROR" ? { tone: "bad", text: out.fleet_sync_error ?? "Fleet refused the policy." }
        : { tone: "ok", text: "Pushed to the bundled Fleet. Hosts run it within about an hour; results arrive with the next sync after that." });
    },
    onError: (e) => setMsg({ tone: "bad", text: errText(e, "Could not push to Fleet.") }),
  });
  const del = useMutation({
    mutationFn: () => api.delete(`/control-tests/custom/${check.id}`),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ["control-tests"] }); setConfirmDelete(false); nav("/control-tests"); },
    onError: (e) => setMsg({ tone: "bad", text: errText(e, "Could not delete the check.") }),
  });

  const hosts = c.hosts ?? [];
  return (
    <Card className="mb-5">
      <div className="mb-3 flex flex-wrap items-center gap-2" data-testid="custom-check-panel">
        <div className="eyebrow">Custom check</div>
        <Pill tone={SEVERITY_TONE[c.severity]}>{c.severity.toLowerCase()}</Pill>
        <span className="text-caption text-txt3">{c.platforms.map((p) => PLATFORM_LABEL[p]).join(", ")}</span>
        {c.deleted_at && <Pill tone="na">Deleted {fmtWhen(c.deleted_at)}</Pill>}
        <span className="flex-1" />
        <button className="btn" onClick={() => setHistory(true)}><History size={14} /> History ({c.versions ?? "…"})</button>
        {can("control_tests", "edit") && !c.deleted_at && (
          <button className="btn" onClick={() => { setMsg(null); push.mutate(); }} disabled={push.isPending} data-testid="custom-push">
            <RefreshCw size={14} /> {push.isPending ? "Pushing…" : "Push now"}</button>)}
        {can("control_tests", "delete") && !c.deleted_at && (
          <button className="btn text-bad" onClick={() => setConfirmDelete(true)}><Trash2 size={14} /> Delete</button>)}
      </div>
      {msg && <div className={cn("mb-3 rounded-md px-3 py-2 text-label", msg.tone === "ok" ? "bg-ok-bg text-ok" : "bg-bad-bg text-bad")}>{msg.text}</div>}

      <div className="grid gap-4 lg:grid-cols-2">
        <div>
          <div className="mb-1 text-caption text-txt3">Query (read-only) · {c.pass_semantics}</div>
          <pre className="max-h-64 overflow-auto whitespace-pre-wrap break-all rounded-md bg-canvas p-3 font-mono text-caption" data-testid="custom-query-view">{c.query}</pre>
          <div className="mt-1 font-mono text-caption text-txt3">sha256 {c.query_sha256.slice(0, 16)}… · Fleet policy “{c.fleet_name}”</div>
        </div>
        <div>
          <div className="mb-1 text-caption text-txt3">Bundled Fleet</div>
          <div className="flex items-center gap-2"><Pill tone={st.tone}>{st.label}</Pill>
            {c.fleet_policy_id != null && <span className="text-caption text-txt3">policy #{c.fleet_policy_id}</span>}
            {c.fleet_synced_at && <span className="text-caption text-txt3">pushed {fmtWhen(c.fleet_synced_at)}</span>}</div>
          <p className="mt-1 text-caption text-txt3">{st.help}</p>
          {c.fleet_sync_error && <p className="mt-1 rounded-md bg-bad-bg px-2.5 py-1.5 text-caption text-bad">{c.fleet_sync_error}</p>}
          {c.resolution && (<><div className="mb-1 mt-3 text-caption text-txt3">How to fix</div>
            <p className="text-label text-txt2">{c.resolution}</p></>)}
        </div>
      </div>

      <div className="mb-2 mt-4 text-caption text-txt3">Result per host ({hosts.length})</div>
      {hosts.length === 0 ? <p className="text-label text-txt3">No host has reported this check yet.</p> : (
        <Table head={["Host", "System", "Result", "Checked (UTC)", "Failing since"]}>
          {hosts.map((h) => (
            <tr key={h.host_id} data-testid="custom-host-row">
              <Td className="font-medium">{h.hostname ?? h.host_id}</Td>
              <Td className="text-txt2">{h.os_version ?? h.platform ?? "—"}</Td>
              <Td><Pill tone={HOST_TONE[h.result] ?? "na"}>{h.result.toLowerCase().replace("_", " ")}</Pill></Td>
              <Td className="tnum text-txt2">{fmtWhen(h.checked_at)}</Td>
              <Td className="tnum text-txt2">{h.result === "FAIL" ? fmtWhen(h.first_failed_at) : "—"}</Td>
            </tr>))}
        </Table>)}

      {history && <Versions id={c.id} onClose={() => setHistory(false)} />}
      <Modal open={confirmDelete} onClose={() => setConfirmDelete(false)} title="Delete this custom check?">
        <div className="space-y-3 p-5 text-sm text-txt2">
          <p>The policy is removed from the bundled Fleet and its host results are cleared. The control test stays,
            disabled, with its run history, evidence and the query history.</p>
          <div className="flex justify-end gap-2">
            <button className="btn" onClick={() => setConfirmDelete(false)}>Cancel</button>
            <button className="btn btn-primary" onClick={() => del.mutate()} disabled={del.isPending}>
              {del.isPending ? "Deleting…" : "Delete check"}</button>
          </div>
        </div>
      </Modal>
    </Card>);
}

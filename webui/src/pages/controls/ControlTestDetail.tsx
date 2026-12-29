import { FormEvent, useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { ArrowLeft, Download, Play, ShieldOff, X } from "lucide-react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, blobErrText, downloadFile, errText, get } from "../../lib/api";
import { useCan } from "../../lib/auth";
import { Card, cn, Drawer, Empty, inputCls, Loading, Modal, PageHead, Pill, Table, Td } from "../../lib/ui";
import {
  ControlTestDetail as Detail, INTERVALS, RESULT_LABEL, RESULT_TONE, TestRun, fmtDate, fmtWhen,
  intervalLabel, refLink, resultKey,
} from "../../lib/controlTests";
import { ResultPill } from "./ControlTests";
import CustomCheckPanel from "./CustomCheckPanel";

type ControlOpt = { id: string; code: string; statement: string };
type Person = { id: string; full_name: string };

function today(offset = 0) {
  return new Date(Date.now() + offset * 86400_000).toISOString().slice(0, 10);
}

// ─────────────────────────────────────────────────────────── one run, with its failing items
function RunDrawer({ run, onClose }: { run: TestRun; onClose: () => void }) {
  const k = resultKey(run.result);
  const total = Number(run.details?.failing_total ?? run.failing_refs.length);
  const facts = Object.entries(run.details ?? {}).filter(([key, v]) =>
    !["failing_total", "parameters", "exception"].includes(key) && (typeof v === "number" || typeof v === "string"));
  return (
    <Drawer open onClose={onClose} sub={`${run.triggered_by === "MANUAL" ? "MANUAL RUN" : "SCHEDULED RUN"} · ${fmtWhen(run.started_at)} UTC`}
      title={<span className="flex items-center gap-2"><Pill tone={RESULT_TONE[k]}>{RESULT_LABEL[k]}</Pill>
        {run.is_drift && <Pill tone="bad">Drift</Pill>}</span>}>
      <p className="text-sm text-ink">{run.summary}</p>
      {run.previous_result && (
        <p className="mt-1 text-caption text-txt3">Previous result: {RESULT_LABEL[run.previous_result]}</p>)}
      {run.suppressed_by_exception_id && (
        <div className="mt-3 rounded-md bg-info-bg px-3 py-2 text-label text-info">
          An active exception covered this run: no alert, no finding, no drift.</div>)}
      {facts.length > 0 && (
        <Card className="mt-4">
          <div className="eyebrow mb-2">Measured</div>
          <dl className="grid grid-cols-2 gap-x-4 gap-y-1.5 text-label">
            {facts.map(([key, v]) => (
              <div key={key} className="contents">
                <dt className="text-txt3">{key.replace(/_/g, " ")}</dt>
                <dd className="tnum text-ink">{String(v)}</dd>
              </div>))}
          </dl>
        </Card>)}
      <Card className="mt-4">
        <div className="eyebrow mb-2">Failing items{total ? ` (${total})` : ""}</div>
        {run.failing_refs.length === 0 ? <p className="text-label text-txt3">None.</p> : (
          <ul className="flex flex-col">
            {run.failing_refs.map((r, i) => {
              const to = refLink(r);
              const extra = ["reason", "count", "last_seen_at", "sla_due_at"].map((x) => r[x]).filter(Boolean).join(" · ");
              const body = (
                <>
                  <span className="w-28 shrink-0 text-caption text-txt3">{r.kind.replace("_", " ")}</span>
                  <span className="flex-1 truncate">{r.label}</span>
                  {extra && <span className="text-caption text-txt3">{String(extra)}</span>}
                </>);
              return (
                <li key={`${r.id}-${i}`} className="border-t border-bd first:border-t-0">
                  {to ? <Link to={to} className="flex items-center gap-2 py-1.5 text-label hover:text-accent">{body}</Link>
                    : <div className="flex items-center gap-2 py-1.5 text-label">{body}</div>}
                </li>);
            })}
          </ul>)}
        {total > run.failing_refs.length && (
          <p className="mt-2 text-caption text-txt3">Showing the first {run.failing_refs.length} of {total}.</p>)}
      </Card>
      {run.details?.parameters && Object.keys(run.details.parameters).length > 0 && (
        <p className="mt-3 text-caption text-txt3">Thresholds used: {Object.entries(run.details.parameters)
          .map(([key, v]) => `${key.replace(/_/g, " ")} ${v}`).join(", ")}</p>)}
    </Drawer>);
}

// ─────────────────────────────────────────────────────────── exception modal
function ExceptionModal({ testId, onClose }: { testId: string; onClose: () => void }) {
  const qc = useQueryClient();
  const [reason, setReason] = useState("");
  const [expires, setExpires] = useState(today(30));
  const [err, setErr] = useState("");
  const save = useMutation({
    mutationFn: () => api.post(`/control-tests/${testId}/exceptions`, { reason, expires_at: expires }),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ["control-tests"] }); onClose(); },
    onError: (e) => setErr(errText(e, "Could not grant the exception.")),
  });
  const submit = (e: FormEvent) => { e.preventDefault(); setErr(""); save.mutate(); };
  return (
    <Modal open onClose={onClose} title="Grant an exception">
      <form onSubmit={submit} className="flex flex-col gap-3">
        <p className="text-label text-txt2">
          While the exception lasts the test keeps running and recording, but a failure raises no alert,
          no finding and no drift. At most 90 days; it ends on its own.</p>
        <label className="text-label text-txt2">Reason
          <textarea value={reason} onChange={(e) => setReason(e.target.value)} rows={3} required minLength={3}
            className={inputCls + " mt-1"} placeholder="e.g. Migrating to the new identity provider; 2FA enforced there from 15 Jan." />
        </label>
        <label className="text-label text-txt2">Expires on
          <input type="date" value={expires} min={today(1)} max={today(90)} required
            onChange={(e) => setExpires(e.target.value)} className={inputCls + " mt-1"} />
        </label>
        {err && <div className="rounded-md bg-bad-bg px-3 py-2 text-label text-bad">{err}</div>}
        <div className="flex justify-end gap-2">
          <button type="button" onClick={onClose} className="btn">Cancel</button>
          <button type="submit" disabled={save.isPending || reason.trim().length < 3} className="btn btn-primary">
            {save.isPending ? "Saving…" : "Grant exception"}</button>
        </div>
      </form>
    </Modal>);
}

// ─────────────────────────────────────────────────────────── settings
function Settings({ t, canEdit }: { t: Detail; canEdit: boolean }) {
  const qc = useQueryClient();
  const can = useCan();
  const people = useQuery({ queryKey: ["people"], queryFn: () => get<Person[]>("/people"), enabled: can("people", "view") });
  const [f, setF] = useState(() => ({
    interval_minutes: t.interval_minutes, owner_person_id: t.owner_person_id ?? "",
    auto_create_finding: t.auto_create_finding, finding_due_days: t.finding_due_days,
    count_error_as_drift: t.count_error_as_drift, parameters: { ...t.effective_parameters },
  }));
  const [err, setErr] = useState("");
  const [saved, setSaved] = useState(false);
  useEffect(() => { setSaved(false); }, [f]);
  const save = useMutation({
    mutationFn: () => {
      const defaults = Object.fromEntries((t.catalog?.parameters ?? []).map((p) => [p.name, p.default]));
      const overrides = Object.fromEntries(Object.entries(f.parameters).filter(([k, v]) => defaults[k] !== v));
      return api.patch(`/control-tests/${t.id}`, { ...f, owner_person_id: f.owner_person_id || null, parameters: overrides });
    },
    onSuccess: () => { setErr(""); setSaved(true); qc.invalidateQueries({ queryKey: ["control-tests"] }); },
    onError: (e) => setErr(errText(e, "Could not save the settings.")),
  });
  const intervals = INTERVALS.some((i) => i.value === f.interval_minutes) ? INTERVALS
    : [...INTERVALS, { value: f.interval_minutes, label: intervalLabel(f.interval_minutes) }];
  return (
    <Card>
      <div className="eyebrow mb-3">Settings</div>
      <div className="grid gap-3 sm:grid-cols-2">
        <label className="text-label text-txt2">Runs
          <select value={f.interval_minutes} disabled={!canEdit} className={inputCls + " mt-1"}
            onChange={(e) => setF({ ...f, interval_minutes: Number(e.target.value) })}>
            {intervals.map((i) => <option key={i.value} value={i.value}>{i.label}</option>)}
          </select>
        </label>
        <label className="text-label text-txt2">Test owner
          <select value={f.owner_person_id} disabled={!canEdit || !can("people", "view")} className={inputCls + " mt-1"}
            onChange={(e) => setF({ ...f, owner_person_id: e.target.value })}>
            <option value="">{t.owner_name && !people.data ? t.owner_name : "Nobody (alerts go to the control owners)"}</option>
            {(people.data ?? []).map((p) => <option key={p.id} value={p.id}>{p.full_name}</option>)}
          </select>
        </label>
        {(t.catalog?.parameters ?? []).map((p) => (
          <label key={p.name} className="text-label text-txt2">{p.label}{p.unit ? ` (${p.unit})` : ""}
            <input type="number" min={p.minimum} max={p.maximum} disabled={!canEdit} className={inputCls + " mt-1"}
              value={f.parameters[p.name] ?? p.default}
              onChange={(e) => setF({ ...f, parameters: { ...f.parameters, [p.name]: Number(e.target.value) } })} />
            <span className="mt-0.5 block text-caption text-txt3">Default {p.default}; {p.minimum}–{p.maximum}.</span>
          </label>))}
        <label className="text-label text-txt2">Finding due after (days)
          <input type="number" min={1} max={365} disabled={!canEdit || !f.auto_create_finding} className={inputCls + " mt-1"}
            value={f.finding_due_days} onChange={(e) => setF({ ...f, finding_due_days: Number(e.target.value) })} />
        </label>
      </div>
      <div className="mt-3 flex flex-col gap-2 text-label text-ink">
        <label className="flex items-start gap-2">
          <input type="checkbox" className="mt-0.5" checked={f.auto_create_finding} disabled={!canEdit}
            onChange={(e) => setF({ ...f, auto_create_finding: e.target.checked })} />
          <span>Open a finding when the test fails <span className="block text-caption text-txt3">One open finding per test; it is left open for you to close after the corrective action.</span></span>
        </label>
        <label className="flex items-start gap-2">
          <input type="checkbox" className="mt-0.5" checked={f.count_error_as_drift} disabled={!canEdit}
            onChange={(e) => setF({ ...f, count_error_as_drift: e.target.checked })} />
          <span>Treat “cannot verify” as drift <span className="block text-caption text-txt3">Alert when a passing test can no longer be evaluated (the source failed or went stale).</span></span>
        </label>
      </div>
      {err && <div className="mt-3 rounded-md bg-bad-bg px-3 py-2 text-label text-bad">{err}</div>}
      {canEdit && (
        <div className="mt-3 flex items-center justify-end gap-3">
          {saved && <span className="text-caption text-ok">Saved.</span>}
          <button onClick={() => save.mutate()} disabled={save.isPending} className="btn btn-primary">
            {save.isPending ? "Saving…" : "Save settings"}</button>
        </div>)}
    </Card>);
}

// ─────────────────────────────────────────────────────────── linked controls
function Controls({ t, canEdit }: { t: Detail; canEdit: boolean }) {
  const qc = useQueryClient();
  const can = useCan();
  const [adding, setAdding] = useState("");
  const [err, setErr] = useState("");
  const all = useQuery({ queryKey: ["library-controls"], queryFn: () => get<ControlOpt[]>("/library/controls"),
    enabled: canEdit && can("controls", "view") });
  const set = useMutation({
    mutationFn: (ids: string[]) => api.patch(`/control-tests/${t.id}`, { control_ids: ids }),
    onSuccess: () => { setErr(""); setAdding(""); qc.invalidateQueries({ queryKey: ["control-tests"] }); },
    onError: (e) => setErr(errText(e, "Could not change the controls.")),
  });
  const ids = t.controls.map((c) => c.id);
  const options = (all.data ?? []).filter((c) => !ids.includes(c.id));
  return (
    <Card>
      <div className="eyebrow mb-2">Proves these controls</div>
      {t.controls.length === 0 ? <p className="text-label text-txt3">Not linked to any control: it runs, but no control page or readiness clause reflects it.</p> : (
        <ul className="flex flex-col">
          {t.controls.map((c) => (
            <li key={c.id} className="flex items-center gap-2 border-t border-bd py-1.5 text-label first:border-t-0">
              <Link to={`/controls/view/${c.id}`} className="w-20 shrink-0 font-mono font-semibold text-accent hover:underline">{c.code}</Link>
              <span className="flex-1 truncate text-txt2" title={c.statement}>{c.statement}</span>
              {canEdit && (
                <button onClick={() => set.mutate(ids.filter((x) => x !== c.id))} aria-label={`Unlink ${c.code}`}
                  className="text-txt3 hover:text-bad"><X size={14} /></button>)}
            </li>))}
        </ul>)}
      {canEdit && can("controls", "view") && (
        <div className="mt-3 flex gap-2">
          <select value={adding} onChange={(e) => setAdding(e.target.value)} className={inputCls} aria-label="Add a control">
            <option value="">Link another control…</option>
            {options.map((c) => <option key={c.id} value={c.id}>{c.code} — {c.statement.slice(0, 70)}</option>)}
          </select>
          <button className="btn" disabled={!adding || set.isPending} onClick={() => set.mutate([...ids, adding])}>Link</button>
        </div>)}
      {t.catalog && t.catalog.default_control_codes.length > 0 && (
        <p className="mt-2 text-caption text-txt3">Suggested by AuditRail: {t.catalog.default_control_codes.join(", ")}.</p>)}
      {err && <div className="mt-2 rounded-md bg-bad-bg px-3 py-2 text-label text-bad">{err}</div>}
    </Card>);
}

// ─────────────────────────────────────────────────────────── page
export default function ControlTestDetail() {
  const { id = "" } = useParams();
  const can = useCan();
  const qc = useQueryClient();
  const canEdit = can("control_tests", "edit");
  const canApprove = can("control_tests", "approve");
  const [openRun, setOpenRun] = useState<TestRun | null>(null);
  const [granting, setGranting] = useState(false);
  const [msg, setMsg] = useState<{ tone: "ok" | "bad"; text: string } | null>(null);
  const t = useQuery({ queryKey: ["control-tests", "detail", id], queryFn: () => get<Detail>(`/control-tests/${id}`) });
  const runs = useQuery({ queryKey: ["control-tests", "runs", id], queryFn: () => get<TestRun[]>(`/control-tests/${id}/runs?limit=100`) });

  const runNow = useMutation({
    mutationFn: () => api.post<{ run: TestRun; alerted: boolean; finding_created: boolean }>(`/control-tests/${id}/run`).then((r) => r.data),
    onSuccess: (out) => {
      qc.invalidateQueries({ queryKey: ["control-tests"] });
      setMsg({ tone: out.run.result === "PASS" ? "ok" : "bad",
        text: `${RESULT_LABEL[out.run.result]}: ${out.run.summary}${out.run.is_drift ? " This is drift — the owners were alerted." : ""}${out.finding_created ? " A finding was opened." : ""}` });
    },
    onError: (e) => setMsg({ tone: "bad", text: errText(e, "Could not run the test.") }),
  });
  const revoke = useMutation({
    mutationFn: (eid: string) => api.delete(`/control-tests/${id}/exceptions/${eid}`),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["control-tests"] }),
    onError: (e) => setMsg({ tone: "bad", text: errText(e, "Could not revoke the exception.") }),
  });
  async function csv() {
    try { await downloadFile(`/control-tests/runs.csv?test_id=${id}`, "control-test-runs.csv"); }
    catch (e) { setMsg({ tone: "bad", text: await blobErrText(e, "Could not export the runs.") }); }
  }

  if (t.isLoading) return <Loading />;
  if (!t.data) return <Empty>This control test was not found.</Empty>;
  const d = t.data;

  return (
    <>
      <Link to="/control-tests" className="mb-3 inline-flex items-center gap-1.5 text-label text-txt3 hover:text-accent">
        <ArrowLeft size={14} /> Control tests</Link>
      <PageHead eyebrow={`${d.source_label} · ${d.test_key}`} title={d.name} lead={d.description}
        action={canEdit && (
          <button onClick={() => { setMsg(null); runNow.mutate(); }} disabled={runNow.isPending} className="btn btn-primary">
            <Play size={15} strokeWidth={2.2} /> {runNow.isPending ? "Running…" : "Run now"}</button>)} />

      {msg && <div className={cn("mb-4 rounded-md px-3 py-2 text-label", msg.tone === "ok" ? "bg-ok-bg text-ok" : "bg-bad-bg text-bad")}>{msg.text}</div>}
      {!d.in_catalog && !d.custom && <div className="mb-4 rounded-md bg-warn-bg px-3 py-2 text-label text-warn">This test is no longer in AuditRail's catalogue; it is kept for its history and no longer runs.</div>}
      {/* [1.6.0 #92] a custom Fleet / osquery check: query and history, Fleet push state, per-host results */}
      {d.custom && <CustomCheckPanel check={d.custom} />}

      <div className="mb-5 grid grid-cols-2 gap-3 md:grid-cols-4">
        <Card>
          <div className="text-caption text-txt3">Last result</div>
          <div className="mt-1"><ResultPill result={d.last_result} suppressed={d.latest_run?.suppressed} /></div>
          <div className="mt-1 text-caption text-txt3">{fmtWhen(d.last_run_at)}</div>
        </Card>
        <Card>
          <div className="text-caption text-txt3">Schedule</div>
          <div className="mt-1 text-sm font-medium">{d.enabled ? intervalLabel(d.interval_minutes) : "Disabled"}</div>
          <div className="mt-1 text-caption text-txt3">{d.enabled ? `Next ${fmtWhen(d.next_run_at)}` : "Not scheduled"}</div>
        </Card>
        <Card>
          <div className="text-caption text-txt3">Last drift</div>
          <div className={cn("mt-1 text-sm font-medium tnum", d.last_drift_at ? "text-bad" : "text-txt3")}>{fmtWhen(d.last_drift_at)}</div>
          <div className="mt-1 text-caption text-txt3">Last pass {fmtWhen(d.last_pass_at)}</div>
        </Card>
        <Card>
          <div className="text-caption text-txt3">Open finding</div>
          {d.open_finding ? (
            <Link to={`/findings/view/${d.open_finding.id}`} className="mt-1 block font-mono text-sm font-semibold text-accent hover:underline">
              {d.open_finding.reference}</Link>) : <div className="mt-1 text-sm text-txt3">None</div>}
          <div className="mt-1 text-caption text-txt3">{d.auto_create_finding ? "Opened on failure" : "Findings off"}</div>
        </Card>
      </div>

      {d.latest_run && d.last_result !== "PASS" && (
        <Card className="mb-5">
          <div className="eyebrow mb-1">Latest run</div>
          <p className="text-sm">{d.latest_run.summary}</p>
        </Card>)}

      <div className="grid gap-5 lg:grid-cols-2">
        <div className="flex flex-col gap-5">
          <Controls t={d} canEdit={canEdit} />
          <Card>
            <div className="mb-2 flex items-center justify-between">
              <div className="eyebrow">Exceptions</div>
              {canApprove && !d.exception && (
                <button onClick={() => setGranting(true)} className="btn"><ShieldOff size={14} /> Grant exception</button>)}
            </div>
            {d.exceptions.length === 0 ? <p className="text-label text-txt3">None. An Admin can grant one (up to 90 days) to silence alerts while a known gap is fixed.</p> : (
              <ul className="flex flex-col">
                {d.exceptions.map((e) => (
                  <li key={e.id} className="border-t border-bd py-2 text-label first:border-t-0">
                    <div className="flex items-center gap-2">
                      <Pill tone={e.active ? "info" : "na"}>{e.active ? "Active" : e.revoked_at ? "Revoked" : "Expired"}</Pill>
                      <span className="flex-1 truncate" title={e.reason}>{e.reason}</span>
                      {e.active && canApprove && (
                        <button onClick={() => revoke.mutate(e.id)} disabled={revoke.isPending} className="text-caption text-txt3 hover:text-bad">Revoke</button>)}
                    </div>
                    <div className="mt-0.5 text-caption text-txt3">
                      Until {fmtDate(e.expires_at)} · granted by {e.created_by_name ?? "—"} on {fmtDate(e.created_at)}
                      {e.revoked_at && ` · revoked by ${e.revoked_by_name ?? "—"} on ${fmtDate(e.revoked_at)}`}
                    </div>
                  </li>))}
              </ul>)}
          </Card>
          <Card>
            <div className="eyebrow mb-2">Findings</div>
            {d.findings.length === 0 ? <p className="text-label text-txt3">No finding has been raised by this test.</p> : (
              <ul className="flex flex-col">
                {d.findings.map((f) => (
                  <li key={f.id} className="border-t border-bd first:border-t-0">
                    <Link to={`/findings/view/${f.id}`} className="flex items-center gap-2 py-1.5 text-label hover:text-accent">
                      <span className="w-20 shrink-0 font-mono font-semibold">{f.reference}</span>
                      <span className="flex-1 truncate">{f.title}</span>
                      <span className="text-caption text-txt3">{f.resolved_at ? `test passing since ${fmtDate(f.resolved_at)}` : "test still failing"}</span>
                      <Pill tone={f.status === "closed" ? "ok" : f.status === "open" ? "bad" : "warn"}>{f.status.replace("_", " ")}</Pill>
                    </Link>
                  </li>))}
              </ul>)}
          </Card>
        </div>
        <Settings key={d.updated_at} t={d} canEdit={canEdit} />
      </div>

      <div className="mb-2 mt-6 flex items-center justify-between">
        <h2 className="text-sm font-semibold">Run history</h2>
        <button onClick={csv} className="btn"><Download size={14} /> CSV</button>
      </div>
      {runs.isLoading ? <Loading /> : (runs.data ?? []).length === 0 ? <Empty>This test has not run yet.</Empty> : (
        <Table head={["When (UTC)", "Result", "Summary", "Failing", "Trigger"]}>
          {(runs.data ?? []).map((r) => (
            <tr key={r.id} onClick={() => setOpenRun(r)} className="cursor-pointer hover:bg-canvas">
              <Td className="tnum whitespace-nowrap text-txt2">{fmtWhen(r.started_at)}</Td>
              <Td><span className="inline-flex items-center gap-1.5">
                <Pill tone={RESULT_TONE[r.result]}>{RESULT_LABEL[r.result]}</Pill>
                {r.is_drift && <Pill tone="bad">Drift</Pill>}
                {r.suppressed_by_exception_id && <span className="text-caption text-info">excepted</span>}
              </span></Td>
              <Td className="max-w-[32rem]"><span className="line-clamp-2 text-txt2">{r.summary}</span></Td>
              <Td className="tnum text-txt2">{Number(r.details?.failing_total ?? r.failing_refs.length) || "—"}</Td>
              <Td className="text-caption text-txt3">{r.triggered_by === "MANUAL" ? "Manual" : "Scheduled"}</Td>
            </tr>))}
        </Table>)}

      {openRun && <RunDrawer run={openRun} onClose={() => setOpenRun(null)} />}
      {granting && <ExceptionModal testId={d.id} onClose={() => setGranting(false)} />}
    </>
  );
}

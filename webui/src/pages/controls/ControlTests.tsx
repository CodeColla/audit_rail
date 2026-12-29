import { useEffect, useMemo, useRef, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { ChevronDown, Download, FlaskConical, Play, Plus } from "lucide-react";
import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, blobErrText, downloadFile, errText, get } from "../../lib/api";
import { useCan } from "../../lib/auth";
import { DataTable, Column } from "../../components/DataTable";
import { cn, inputCls, Loading, Modal, PageHead, Pill } from "../../lib/ui";
import {
  ControlTest, RESULT_LABEL, RESULT_TONE, SOURCES, TestResult, fmtWhen, intervalLabel, isCustomTest, resultKey,
} from "../../lib/controlTests";
import CustomCheckBuilder from "./CustomCheckBuilder";

const STRIP: { key: string; label: string; tone: string; filter: Record<string, string> }[] = [
  { key: "failing", label: "Failing", tone: "text-bad", filter: { result: "FAIL" } },
  { key: "drifted", label: "Drifted (7 days)", tone: "text-bad", filter: { drifted: "7" } },
  { key: "errors", label: "Errors", tone: "text-warn", filter: { result: "ERROR" } },
  { key: "passing", label: "Passing", tone: "text-ok", filter: { result: "PASS" } },
  { key: "skipped", label: "No source", tone: "text-txt2", filter: { result: "SKIP" } },
  { key: "excepted", label: "Exceptions", tone: "text-info", filter: { excepted: "1" } },
];

function sevenDaysAgo(): string {
  const d = new Date(Date.now() - 7 * 86400_000);
  return d.toISOString().slice(0, 10);
}

export function ResultPill({ result, suppressed }: { result: TestResult | null; suppressed?: boolean }) {
  const k = resultKey(result);
  return (
    <span className="inline-flex items-center gap-1.5">
      <Pill tone={RESULT_TONE[k]}>{RESULT_LABEL[k]}</Pill>
      {suppressed && <span className="text-caption text-info" title="An active exception silences alerts and findings">excepted</span>}
    </span>);
}

function ReportMenu() {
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
  async function go(path: string, name: string) {
    setBusy(name); setErr("");
    try { await downloadFile(path, name); setOpen(false); }
    catch (e) { setErr(await blobErrText(e, "Could not build the report.")); }
    finally { setBusy(""); }
  }
  return (
    <div ref={box} className="relative">
      <button onClick={() => setOpen((o) => !o)} className="btn" aria-haspopup="menu" aria-expanded={open}>
        <Download size={15} strokeWidth={2} /> Report <ChevronDown size={14} />
      </button>
      {open && (
        <div role="menu" className="absolute right-0 top-full z-30 mt-1.5 w-72 rounded-xl border border-bd bg-paper p-3 shadow-drawer">
          <p className="text-caption text-txt3">Every test, its last result and the drift of the last 30 days.</p>
          <div className="mt-3 flex flex-col gap-2">
            <button onClick={() => go("/control-tests/report.pdf", "control-tests.pdf")} disabled={!!busy} className="btn justify-center">
              {busy === "control-tests.pdf" ? "…" : "Summary report (PDF)"}</button>
            <button onClick={() => go("/control-tests/runs.csv", "control-test-runs.csv")} disabled={!!busy} className="btn justify-center">
              {busy === "control-test-runs.csv" ? "…" : "Run history (CSV)"}</button>
          </div>
          {err && <div className="mt-2 rounded-md bg-bad-bg px-2.5 py-1.5 text-caption text-bad">{err}</div>}
        </div>)}
    </div>);
}

/** After "Run all" the list refetches every POLL_MS for POLL_FOR_MS while the runs land. */
const POLL_MS = 5_000;
const POLL_FOR_MS = 120_000;

function RunAllButton({ enabledCount, onQueued }: { enabledCount: number; onQueued: () => void }) {
  const [confirm, setConfirm] = useState(false);
  const [err, setErr] = useState("");
  const [queued, setQueued] = useState<number | null>(null);
  const run = useMutation({
    mutationFn: () => api.post<{ queued: number }>("/control-tests/run-all").then((r) => r.data),
    onSuccess: (d) => { setQueued(d.queued); setConfirm(false); setErr(""); onQueued(); },
    onError: (e) => setErr(errText(e, "Could not start the tests.")),
  });
  return (
    <>
      <button className="btn" onClick={() => { setErr(""); setConfirm(true); }} disabled={!enabledCount || run.isPending}
        title={enabledCount ? undefined : "No enabled test to run"} data-testid="run-all">
        <Play size={15} strokeWidth={2} /> Run all
      </button>
      {queued !== null && !confirm && (
        <span className="self-center text-caption text-txt3" role="status" data-testid="run-all-queued">
          {queued} test{queued === 1 ? "" : "s"} queued</span>)}
      <Modal open={confirm} onClose={() => setConfirm(false)} title="Run all enabled tests now?">
        <div className="space-y-3 p-5 text-sm text-txt2">
          <p>Runs {enabledCount} test{enabledCount === 1 ? "" : "s"} now, one after another; findings and alerts behave as
            on schedule.</p>
          <p className="text-label text-txt3">Each test uses the data its integration last synced; running it does not
            make the tool collect anything new. Results appear in the list over the next minute or two.</p>
          {err && <div className="rounded-md bg-bad-bg px-3 py-2 text-label text-bad">{err}</div>}
          <div className="flex justify-end gap-2 pt-1">
            <button className="btn" onClick={() => setConfirm(false)}>Cancel</button>
            <button className="btn btn-primary" onClick={() => run.mutate()} disabled={run.isPending} data-testid="run-all-confirm">
              {run.isPending ? "Starting…" : `Run ${enabledCount} test${enabledCount === 1 ? "" : "s"}`}</button>
          </div>
        </div>
      </Modal>
    </>);
}

export default function ControlTests() {
  const can = useCan();
  const qc = useQueryClient();
  const nav = useNavigate();
  const [params, setParams] = useSearchParams();
  const result = params.get("result") ?? "";
  const source = params.get("source_type") ?? "";
  const enabled = params.get("enabled") ?? "";
  const drifted = params.get("drifted") ?? "";
  const excepted = params.get("excepted") ?? "";
  const [q, setQ] = useState("");
  const [err, setErr] = useState("");
  const [pollUntil, setPollUntil] = useState(0);
  const [building, setBuilding] = useState(false);
  useEffect(() => {
    if (!pollUntil) return;
    const t = window.setTimeout(() => setPollUntil(0), Math.max(0, pollUntil - Date.now()));
    return () => window.clearTimeout(t);
  }, [pollUntil]);
  const refetchInterval = pollUntil ? POLL_MS : false;

  const setFilter = (next: Record<string, string>) => {
    const p = new URLSearchParams(params);
    for (const [k, v] of Object.entries(next)) { if (v) p.set(k, v); else p.delete(k); }
    setParams(p, { replace: true });
  };

  const qs = useMemo(() => {
    const p = new URLSearchParams();
    if (result) p.set("result", result);
    if (source) p.set("source_type", source);
    if (enabled) p.set("enabled", enabled);
    if (drifted) p.set("drifted_since", sevenDaysAgo());
    return p.toString();
  }, [result, source, enabled, drifted]);

  // The unfiltered list feeds the summary strip; a filtered one feeds the table.
  const all = useQuery({ queryKey: ["control-tests", "list", ""], queryFn: () => get<ControlTest[]>("/control-tests"),
    refetchInterval });
  const list = useQuery({ queryKey: ["control-tests", "list", qs],
    queryFn: () => get<ControlTest[]>(`/control-tests${qs ? `?${qs}` : ""}`), placeholderData: keepPreviousData,
    enabled: !!qs, refetchInterval });
  const base = (qs ? list.data : all.data) ?? [];
  const rows = base.filter((t) => (!excepted || t.exception) &&
    (!q || `${t.name} ${t.test_key} ${t.source_label} ${t.controls.map((c) => c.code).join(" ")}`.toLowerCase().includes(q.toLowerCase())));

  const counts = useMemo(() => {
    const on = (all.data ?? []).filter((t) => t.enabled);
    const since = sevenDaysAgo();
    return {
      failing: on.filter((t) => t.last_result === "FAIL").length,
      drifted: (all.data ?? []).filter((t) => t.last_drift_at && t.last_drift_at.slice(0, 10) >= since).length,
      errors: on.filter((t) => t.last_result === "ERROR").length,
      passing: on.filter((t) => t.last_result === "PASS").length,
      skipped: on.filter((t) => t.last_result === "SKIP").length,
      excepted: (all.data ?? []).filter((t) => t.exception).length,
    } as Record<string, number>;
  }, [all.data]);

  const toggle = useMutation({
    mutationFn: (t: ControlTest) => api.patch(`/control-tests/${t.id}`, { enabled: !t.enabled }),
    onSuccess: () => { setErr(""); qc.invalidateQueries({ queryKey: ["control-tests"] }); },
    onError: (e) => setErr(errText(e, "Could not change the test.")),
  });

  const columns: Column<ControlTest>[] = [
    { key: "name", label: "Test", sortValue: (t) => t.name.toLowerCase(),
      render: (t) => (
        <div className="min-w-0">
          <div className="font-medium">{t.name}</div>
          <div className="truncate text-caption text-txt3" title={t.test_key}>
            {isCustomTest(t) ? `Custom check · ${t.source_label}` : t.source_label}</div>
        </div>) },
    { key: "controls", label: "Controls", sortValue: (t) => t.controls[0]?.code ?? "~",
      render: (t) => t.controls.length ? (
        <div className="flex flex-wrap gap-1" onClick={(e) => e.stopPropagation()}>
          {t.controls.slice(0, 3).map((c) => (
            <Link key={c.id} to={`/controls/view/${c.id}`} className="font-mono text-caption font-semibold text-accent hover:underline">{c.code}</Link>))}
          {t.controls.length > 3 && <span className="text-caption text-txt3">+{t.controls.length - 3}</span>}
        </div>) : <span className="text-txt3">—</span> },
    { key: "result", label: "Last result", sortValue: (t) => ["FAIL", "ERROR", "PASS", "SKIP"].indexOf(t.last_result ?? "") + 1 || 9,
      render: (t) => (
        <div className="min-w-0" title={t.latest_run?.summary ?? ""}>
          <ResultPill result={t.last_result} suppressed={t.latest_run?.suppressed} />
          {t.latest_run && t.last_result !== "PASS" && (
            <div className="mt-0.5 max-w-[18rem] truncate text-caption text-txt3">{t.latest_run.summary}</div>)}
        </div>) },
    { key: "last_run", label: "Last run", sortValue: (t) => t.last_run_at ?? "",
      render: (t) => <span className="tnum whitespace-nowrap text-txt2">{fmtWhen(t.last_run_at)}</span> },
    { key: "drift", label: "Last drift", sortValue: (t) => t.last_drift_at ?? "",
      render: (t) => t.last_drift_at
        ? <span className="tnum whitespace-nowrap text-bad">{fmtWhen(t.last_drift_at)}</span>
        : <span className="text-txt3">—</span> },
    { key: "finding", label: "Finding", sortValue: (t) => t.open_finding?.reference ?? "",
      render: (t) => t.open_finding ? (
        <Link to={`/findings/view/${t.open_finding.id}`} onClick={(e) => e.stopPropagation()}
          className="font-mono text-caption font-semibold text-accent hover:underline">{t.open_finding.reference}</Link>)
        : <span className="text-txt3">—</span> },
    { key: "enabled", label: "Enabled", sortValue: (t) => (t.enabled ? 1 : 0),
      render: (t) => (
        <label className="inline-flex items-center gap-2" onClick={(e) => e.stopPropagation()}
          title={t.enabled ? `${intervalLabel(t.interval_minutes)}` : "Disabled: not scheduled"}>
          <input type="checkbox" checked={t.enabled} disabled={!can("control_tests", "edit") || toggle.isPending}
            onChange={() => toggle.mutate(t)} aria-label={`${t.enabled ? "Disable" : "Enable"} ${t.name}`}
            className="h-4 w-4 accent-accent" />
        </label>) },
  ];

  const filtered = !!(result || source || enabled || drifted || excepted || q);
  const sel = "w-auto min-w-[9rem]";

  return (
    <>
      <PageHead eyebrow="Compliance" title="Control tests"
        lead="Automated checks that prove your controls still work, run against the data your integrations collect. When a passing test starts failing, that is drift: the owner is alerted in AuditRail and a finding is opened."
        /* [1.6.0 #97 run all] */
        /* [1.6.0 #92 new custom check] */
        action={
          <div className="flex gap-2">
            {/* [1.6.0 #92] Admin: authoring a query that runs on every host is control_tests.add */}
            {can("control_tests", "add") && (
              <button className="btn" onClick={() => setBuilding(true)} data-testid="new-custom-check">
                <Plus size={15} strokeWidth={2} /> New custom check</button>)}
            {can("control_tests", "edit") && (
              <RunAllButton enabledCount={(all.data ?? []).filter((t) => t.enabled).length}
                onQueued={() => { setPollUntil(Date.now() + POLL_FOR_MS); qc.invalidateQueries({ queryKey: ["control-tests"] }); }} />)}
            <ReportMenu />
          </div>} />
      {building && <CustomCheckBuilder onClose={() => setBuilding(false)} />}

      <div className="mb-5 grid grid-cols-3 gap-3 md:grid-cols-6" data-testid="control-test-summary">
        {STRIP.map((s) => {
          const active = Object.entries(s.filter).every(([k, v]) => params.get(k) === v);
          const n = counts[s.key] ?? 0;
          return (
            <button key={s.key} aria-pressed={active}
              onClick={() => setFilter(active ? Object.fromEntries(Object.keys(s.filter).map((k) => [k, ""]))
                : { result: "", drifted: "", excepted: "", ...s.filter })}
              className={cn("card p-3 text-left transition-colors hover:border-accent", active && "border-accent ring-2 ring-accent/20")}>
              <div className="text-caption text-txt3">{s.label}</div>
              <div className={cn("mt-0.5 text-title font-semibold tnum", n > 0 ? s.tone : "text-txt3")}>
                {all.data ? n : "–"}</div>
            </button>);
        })}
      </div>

      <div className="mb-3 flex flex-wrap items-center gap-2">
        <select value={result} onChange={(e) => setFilter({ result: e.target.value })} aria-label="Result"
          className={cn(inputCls, sel, result && "border-accent")}>
          <option value="">Result: any</option>
          {(["FAIL", "ERROR", "PASS", "SKIP", "NONE"] as const).map((r) => <option key={r} value={r}>{RESULT_LABEL[r]}</option>)}
        </select>
        <select value={source} onChange={(e) => setFilter({ source_type: e.target.value })} aria-label="Source"
          className={cn(inputCls, sel, source && "border-accent")}>
          <option value="">Source: any</option>
          {SOURCES.map((s) => <option key={s.value} value={s.value}>{s.label}</option>)}
        </select>
        <select value={enabled} onChange={(e) => setFilter({ enabled: e.target.value })} aria-label="Enabled"
          className={cn(inputCls, sel, enabled && "border-accent")}>
          <option value="">Enabled: any</option>
          <option value="true">Enabled</option>
          <option value="false">Disabled</option>
        </select>
        {filtered && (
          <button onClick={() => setParams(new URLSearchParams(), { replace: true })}
            className="text-label text-txt3 hover:text-accent">Clear filters</button>)}
      </div>
      {err && <div className="mb-3 rounded-md bg-bad-bg px-3 py-2 text-label text-bad">{err}</div>}

      {all.isLoading ? <Loading /> : (all.data ?? []).length === 0 ? (
        <div className="rounded-xl border border-dashed border-bd bg-paper p-10 text-center text-sm text-txt2">
          <FlaskConical className="mx-auto mb-2 text-txt3" size={22} />
          No control tests yet.
        </div>
      ) : (
        <DataTable rows={rows} getId={(t) => t.id} columns={columns}
          onSearch={setQ} searchPlaceholder="Search test, source, control…"
          onRowClick={(t) => nav(`/control-tests/${t.id}`)}
          emptyMessage="No tests." noMatchMessage="No test matches these filters." />
      )}
      {(all.data ?? []).length > 0 && (all.data ?? []).every((t) => t.last_result === "SKIP" || t.last_result === null) && (
        <p className="mt-4 text-label text-txt3">
          Tests run once their source is connected. {can("connectors", "view")
            ? <Link to="/admin/integrations" className="text-accent hover:underline">Connect GitHub, Fleet, Wazuh, Zabbix or a scanner under Integrations.</Link>
            : "Ask an administrator to connect your tools under Integrations."}
        </p>)}
    </>
  );
}

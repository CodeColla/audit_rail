/** #92 — build a custom Fleet / osquery check: a four-step stepper.
 *
 *  1. a ready-made template, or "Write SQL";
 *  2. its parameters, or the SQL, validated live by POST /control-tests/custom/validate (the
 *     same guardrails the save runs; nothing is stored or pushed);
 *  3. operating systems, severity, linked controls, owner, AuditRail's evaluation interval and
 *     the auto-finding;
 *  4. review and save. Saving creates the control test, then pushes the policy to the bundled
 *     Fleet at once; if that push fails, the 15-minute sync takes it.
 */
import { useEffect, useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import { Check, Code2, X } from "lucide-react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, errText, get } from "../../lib/api";
import { useCan } from "../../lib/auth";
import { ControlOption, ControlPicker } from "../../components/ControlPicker";
import { useDebounced } from "../../lib/useDebounced";
import { cn, inputCls, Modal, Pill } from "../../lib/ui";
import {
  CheckTemplate, CustomCheck, CustomSeverity, INTERVALS, PLATFORM_LABEL, Platform, SEVERITY_TONE,
  TemplatesOut, ValidateOut,
} from "../../lib/controlTests";

type Person = { id: string; full_name: string };
const STEPS = ["Start from", "Query", "Scope & follow-up", "Review"];
const SQL_EXAMPLE = "SELECT 1 FROM security_profile_info WHERE lockout_bad_count BETWEEN 1 AND 3;";

function defaults(tpl: CheckTemplate | null): Record<string, string> {
  return Object.fromEntries((tpl?.params ?? []).map((p) => [p.name, p.default == null ? "" : String(p.default)]));
}

export default function CustomCheckBuilder({ onClose }: { onClose: () => void }) {
  const qc = useQueryClient();
  const nav = useNavigate();
  const can = useCan();
  const meta = useQuery({ queryKey: ["control-tests", "custom-templates"],
    queryFn: () => get<TemplatesOut>("/control-tests/custom/templates") });
  const people = useQuery({ queryKey: ["people"], queryFn: () => get<Person[]>("/people"), enabled: can("people", "view") });

  const [step, setStep] = useState(0);
  const [tplKey, setTplKey] = useState<string | null>(null);   // null = Write SQL
  const [params, setParams] = useState<Record<string, string>>({});
  const [sql, setSql] = useState("");
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [resolution, setResolution] = useState("");
  const [platforms, setPlatforms] = useState<Platform[]>([]);
  const [severity, setSeverity] = useState<CustomSeverity>("MEDIUM");
  const [controls, setControls] = useState<ControlOption[]>([]);
  const [picking, setPicking] = useState(false);
  const [owner, setOwner] = useState("");
  const [interval, setIntervalMin] = useState(1440);
  const [autoFinding, setAutoFinding] = useState(true);
  const [err, setErr] = useState("");
  const [touched, setTouched] = useState<Set<string>>(new Set());

  const tpl = useMemo(() => meta.data?.templates.find((x) => x.key === tplKey) ?? null, [meta.data, tplKey]);

  // live validation of what step 2 holds
  const probe = useDebounced(JSON.stringify(tplKey ? { template_key: tplKey, template_params: params } : { query: sql }), 350);
  const check = useQuery({
    queryKey: ["control-tests", "custom-validate", probe],
    queryFn: () => api.post<ValidateOut>("/control-tests/custom/validate", JSON.parse(probe)).then((r) => r.data),
    enabled: step >= 1 && (tplKey ? true : sql.trim().length > 0),
  });
  const ok = !!check.data?.ok && probe === JSON.stringify(tplKey ? { template_key: tplKey, template_params: params } : { query: sql });

  // A template fills in the text and the OS list until the person changes them by hand.
  useEffect(() => {
    const d = check.data;
    if (!d?.ok || !tplKey) return;
    if (!touched.has("name") && d.name) setName(d.name);
    if (!touched.has("description") && d.description) setDescription(d.description);
    if (!touched.has("resolution") && d.resolution) setResolution(d.resolution);
    if (!touched.has("severity") && d.severity) setSeverity(d.severity);
    if (d.platforms) setPlatforms(d.platforms);
  }, [check.data, tplKey, touched]);

  const mark = (k: string) => setTouched((s) => new Set(s).add(k));
  const pick = (key: string | null) => {
    setTplKey(key); setTouched(new Set());
    const t = meta.data?.templates.find((x) => x.key === key) ?? null;
    setParams(defaults(t));
    if (!key) { setPlatforms([]); setSeverity("MEDIUM"); setName(""); setDescription(""); setResolution(""); }
    setStep(1);
  };

  const save = useMutation({
    mutationFn: async () => {
      const body = {
        name, description: description || null, resolution: resolution || null, platforms, severity,
        ...(tplKey ? { template_key: tplKey, template_params: params } : { query: sql }),
        control_ids: controls.map((c) => c.id), owner_person_id: owner || null,
        interval_minutes: interval, auto_create_finding: autoFinding, enabled: true,
      };
      const made = (await api.post<CustomCheck>("/control-tests/custom", body)).data;
      let pushed: string | null = null;
      try { await api.post(`/control-tests/custom/${made.id}/sync`); }
      catch (e) { pushed = errText(e, "The push to Fleet failed; the next sync will try again."); }
      return { made, pushed };
    },
    onSuccess: ({ made }) => {
      qc.invalidateQueries({ queryKey: ["control-tests"] });
      nav(`/control-tests/${made.control_test_id}`);
      onClose();
    },
    onError: (e) => setErr(errText(e, "Could not save the check.")),
  });

  const canNext = [true, ok, !!name.trim() && platforms.length > 0, true][step];
  const intervals = INTERVALS;

  return (
    <Modal open onClose={onClose} size="xl" title="New custom check">
      <div className="flex flex-col gap-4 p-5" data-testid="custom-check-builder">
        <ol className="flex flex-wrap gap-2 text-caption">
          {STEPS.map((s, i) => (
            <li key={s} className={cn("flex items-center gap-1.5 rounded-full border px-2.5 py-1",
              i === step ? "border-accent text-accent" : i < step ? "border-bd text-ink" : "border-bd text-txt3")}>
              {i < step ? <Check size={12} /> : <span className="tnum">{i + 1}</span>} {s}
            </li>))}
        </ol>

        <p className="rounded-md bg-info-bg px-3 py-2 text-label text-info">
          {meta.data?.pass_semantics ?? "The check passes on a host when the query returns at least one row."}{" "}
          The query runs read-only on every enrolled host of the chosen systems, through the bundled Fleet.
        </p>

        {step === 0 && (
          <div className="grid gap-2 sm:grid-cols-2">
            {(meta.data?.templates ?? []).map((t) => (
              <button key={t.key} onClick={() => pick(t.key)} data-testid={`tpl-${t.key}`}
                className="card p-3 text-left transition-colors hover:border-accent">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-sm font-medium">{t.name}</span>
                  <Pill tone={SEVERITY_TONE[t.severity]}>{t.severity.toLowerCase()}</Pill>
                </div>
                <p className="mt-1 text-caption text-txt3">{t.description}</p>
              </button>))}
            <button onClick={() => pick(null)} data-testid="tpl-sql"
              className="card flex items-start gap-2 p-3 text-left transition-colors hover:border-accent">
              <Code2 size={16} className="mt-0.5 text-txt3" />
              <span><span className="block text-sm font-medium">Write SQL</span>
                <span className="text-caption text-txt3">Your own osquery query (core tables only).</span></span>
            </button>
          </div>)}

        {step === 1 && (
          <div className="flex flex-col gap-3">
            {tpl ? (
              <>
                <div className="text-sm font-medium">{tpl.name}</div>
                <div className="grid gap-3 sm:grid-cols-2">
                  {tpl.params.map((p) => (
                    <label key={p.name} className="text-label text-txt2">{p.label}
                      {p.kind === "choice" ? (
                        <select className={inputCls + " mt-1"} value={params[p.name] ?? ""}
                          onChange={(e) => setParams({ ...params, [p.name]: e.target.value })}>
                          {p.choices.map((c) => <option key={c.value} value={c.value}>{c.label}</option>)}
                        </select>
                      ) : (
                        <input className={inputCls + " mt-1"} type={p.kind === "int" ? "number" : "text"}
                          min={p.minimum ?? undefined} max={p.maximum ?? undefined} value={params[p.name] ?? ""}
                          aria-label={p.label}
                          onChange={(e) => setParams({ ...params, [p.name]: e.target.value })} />)}
                      {p.help && <span className="mt-0.5 block text-caption text-txt3">{p.help}</span>}
                    </label>))}
                </div>
              </>
            ) : (
              <label className="text-label text-txt2">osquery SQL
                <textarea value={sql} onChange={(e) => setSql(e.target.value)} rows={8} spellCheck={false}
                  placeholder={SQL_EXAMPLE} data-testid="custom-sql"
                  className={inputCls + " mt-1 font-mono text-caption"} />
                <span className="mt-0.5 block text-caption text-txt3">
                  One SELECT (or WITH … SELECT), up to {Math.round((meta.data?.max_query_bytes ?? 8192) / 1024)} KB.
                  Writes, PRAGMA, extension tables, curl, carves, yara with sigurl and whole-disk file globs are refused.
                </span>
              </label>)}
            <div aria-live="polite">
              {check.isFetching && <p className="text-caption text-txt3">Checking…</p>}
              {check.data && !check.data.ok && (
                <ul className="rounded-md bg-bad-bg px-3 py-2 text-label text-bad" data-testid="custom-problems">
                  {check.data.problems.map((p) => <li key={p}>{p}</li>)}
                </ul>)}
              {ok && check.data?.query && (
                <div className="rounded-md border border-bd bg-canvas p-3">
                  <div className="mb-1 flex items-center gap-2 text-caption text-ok"><Check size={13} /> Allowed</div>
                  <pre className="whitespace-pre-wrap break-all font-mono text-caption text-ink" data-testid="custom-query">{check.data.query}</pre>
                </div>)}
            </div>
          </div>)}

        {step === 2 && (
          <div className="grid gap-3 sm:grid-cols-2">
            <label className="text-label text-txt2 sm:col-span-2">Name
              <input className={inputCls + " mt-1"} value={name} maxLength={200} aria-label="Name"
                onChange={(e) => { setName(e.target.value); mark("name"); }} />
            </label>
            <label className="text-label text-txt2 sm:col-span-2">Description
              <textarea className={inputCls + " mt-1"} rows={2} value={description}
                onChange={(e) => { setDescription(e.target.value); mark("description"); }} />
            </label>
            <label className="text-label text-txt2 sm:col-span-2">How to fix (shown on failing hosts)
              <textarea className={inputCls + " mt-1"} rows={2} value={resolution}
                onChange={(e) => { setResolution(e.target.value); mark("resolution"); }} />
            </label>
            <fieldset className="text-label text-txt2">
              <legend>Operating systems</legend>
              <div className="mt-1 flex flex-wrap gap-3">
                {(meta.data?.platforms ?? []).map((p) => (
                  <label key={p.value} className="inline-flex items-center gap-1.5 text-ink">
                    <input type="checkbox" checked={platforms.includes(p.value)} disabled={!!tplKey}
                      onChange={(e) => setPlatforms(e.target.checked ? [...platforms, p.value] : platforms.filter((x) => x !== p.value))} />
                    {p.label}
                  </label>))}
              </div>
              {tplKey && <span className="mt-0.5 block text-caption text-txt3">Set by the template.</span>}
            </fieldset>
            <label className="text-label text-txt2">Severity
              <select className={inputCls + " mt-1"} value={severity}
                onChange={(e) => { setSeverity(e.target.value as CustomSeverity); mark("severity"); }}>
                {(meta.data?.severities ?? ["CRITICAL", "HIGH", "MEDIUM", "LOW"]).map((s) => <option key={s} value={s}>{s.toLowerCase()}</option>)}
              </select>
            </label>
            <div className="text-label text-txt2 sm:col-span-2">Proves these controls
              <div className="mt-1 flex flex-wrap items-center gap-1.5">
                {controls.map((c) => (
                  <span key={c.id} data-testid="custom-linked-control"
                    className="inline-flex items-center gap-1 rounded-md border border-bd px-2 py-0.5 font-mono text-caption">
                    {c.code}
                    <button aria-label={`Remove ${c.code}`} onClick={() => setControls(controls.filter((x) => x.id !== c.id))}
                      className="text-txt3 hover:text-bad"><X size={12} /></button>
                  </span>))}
                {can("controls", "view") && !picking && (
                  <button className="btn" onClick={() => setPicking(true)} data-testid="custom-add-control">Link a control</button>)}
              </div>
              {picking && (
                <div className="mt-2" data-testid="custom-control-picker">
                  <ControlPicker onClose={() => setPicking(false)}
                    onPick={(c) => { if (!controls.some((x) => x.id === c.id)) setControls([...controls, c]); setPicking(false); }} />
                </div>)}
            </div>
            <label className="text-label text-txt2">Test owner
              <select className={inputCls + " mt-1"} value={owner} disabled={!can("people", "view")}
                onChange={(e) => setOwner(e.target.value)}>
                <option value="">Nobody (alerts go to the control owners)</option>
                {(people.data ?? []).map((p) => <option key={p.id} value={p.id}>{p.full_name}</option>)}
              </select>
            </label>
            <label className="text-label text-txt2">AuditRail evaluates it
              <select className={inputCls + " mt-1"} value={interval} onChange={(e) => setIntervalMin(Number(e.target.value))}>
                {intervals.map((i) => <option key={i.value} value={i.value}>{i.label}</option>)}
              </select>
              <span className="mt-0.5 block text-caption text-txt3">Fleet itself runs every policy about hourly; this is only how often AuditRail judges the latest results.</span>
            </label>
            <label className="flex items-start gap-2 text-label text-ink sm:col-span-2">
              <input type="checkbox" className="mt-0.5" checked={autoFinding} onChange={(e) => setAutoFinding(e.target.checked)} />
              <span>Open a finding when a host fails <span className="block text-caption text-txt3">One open finding per test; a pass writes evidence to the linked controls.</span></span>
            </label>
          </div>)}

        {step === 3 && (
          <dl className="grid grid-cols-[10rem_1fr] gap-x-4 gap-y-2 text-label">
            <dt className="text-txt3">Name</dt><dd className="text-ink">{name}</dd>
            <dt className="text-txt3">Runs on</dt><dd>{platforms.map((p) => PLATFORM_LABEL[p]).join(", ")}</dd>
            <dt className="text-txt3">Severity</dt><dd><Pill tone={SEVERITY_TONE[severity]}>{severity.toLowerCase()}</Pill></dd>
            <dt className="text-txt3">Controls</dt><dd>{controls.map((c) => c.code).join(", ") || "None"}</dd>
            <dt className="text-txt3">Evaluated</dt><dd>{INTERVALS.find((i) => i.value === interval)?.label}</dd>
            <dt className="text-txt3">On failure</dt><dd>{autoFinding ? "Opens a finding" : "No finding"}</dd>
            <dt className="text-txt3">Query</dt>
            <dd><pre className="whitespace-pre-wrap break-all rounded-md bg-canvas p-2 font-mono text-caption">{check.data?.query}</pre>
              <span className="text-caption text-txt3">sha256 {check.data?.sha256?.slice(0, 16)}…</span></dd>
          </dl>)}

        {err && <div className="rounded-md bg-bad-bg px-3 py-2 text-label text-bad">{err}</div>}

        <div className="flex justify-between gap-2 border-t border-bd pt-3">
          <button className="btn" onClick={() => (step === 0 ? onClose() : setStep(step - 1))}>{step === 0 ? "Cancel" : "Back"}</button>
          {step > 0 && step < 3 && (
            <button className="btn btn-primary" disabled={!canNext} onClick={() => setStep(step + 1)} data-testid="custom-next">Next</button>)}
          {step === 3 && (
            <button className="btn btn-primary" disabled={save.isPending || !ok} onClick={() => { setErr(""); save.mutate(); }}
              data-testid="custom-save">{save.isPending ? "Saving…" : "Save and push to Fleet"}</button>)}
        </div>
      </div>
    </Modal>);
}

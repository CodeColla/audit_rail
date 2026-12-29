import { Plus, Trash2 } from "lucide-react";
import { cn, inputCls } from "../../lib/ui";
import {
  type AnswerValue, type Answers, type Premise, type Question, type Section, PREMISE_KIND_LABEL, emptyPremise,
} from "../../lib/scope";

/**
 * #86: the scope questionnaire (one catalogue section at a time) and the premises editor, shared by
 * the Scope & SoA profile page and the post-signup onboarding step. Questions are checkbox-fast on
 * purpose: one click per answer, and a question can be left unanswered (the engine then proposes
 * nothing that depends on it, rather than guessing).
 */

const chip = (on: boolean) => cn(
  "rounded-md border px-3 py-1.5 text-label font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-60",
  on ? "border-accent bg-[rgba(249,115,22,0.09)] text-ink" : "border-bd bg-paper text-txt2 hover:bg-canvas");

function Field({ q, value, onChange, disabled }:
  { q: Question; value: AnswerValue | undefined; onChange: (v: AnswerValue | undefined) => void; disabled?: boolean }) {
  const id = `scope-q-${q.key}`;
  if (q.kind === "single" || q.kind === "multi") {
    const chosen = q.kind === "multi" ? (Array.isArray(value) ? value : []) : value;
    const toggle = (v: string) => {
      if (q.kind === "single") onChange(chosen === v ? undefined : v);
      else {
        const list = chosen as string[];
        const next = list.includes(v) ? list.filter((x) => x !== v) : [...list, v];
        onChange(next.length ? next : undefined);
      }
    };
    return (
      <fieldset className="flex flex-col gap-1.5" data-question={q.key}>
        <legend className="mb-1.5 text-sm font-medium">{q.label}</legend>
        {q.help && <p className="-mt-1 mb-1 text-caption text-txt3">{q.help}</p>}
        <div className="flex flex-wrap gap-1.5" role={q.kind === "single" ? "radiogroup" : "group"} aria-label={q.label}>
          {q.options.map((o) => {
            const on = q.kind === "multi" ? (chosen as string[]).includes(o.value) : chosen === o.value;
            return (
              <button key={o.value} type="button" disabled={disabled} onClick={() => toggle(o.value)}
                role={q.kind === "single" ? "radio" : "checkbox"} aria-checked={on} className={chip(on)}>
                {o.label}
              </button>
            );
          })}
          {q.kind === "multi" && NONE_IS_ANSWER.has(q.key) && (() => {
            const none = Array.isArray(value) && value.length === 0;
            return (
              <button type="button" disabled={disabled} role="checkbox" aria-checked={none} className={chip(none)}
                onClick={() => onChange(none ? undefined : [])}>None of these</button>
            );
          })()}
        </div>
      </fieldset>
    );
  }
  if (q.kind === "bool") {
    return (
      <fieldset className="flex flex-col gap-1.5" data-question={q.key}>
        <legend className="mb-1.5 text-sm font-medium">{q.label}</legend>
        <div className="flex gap-1.5" role="radiogroup" aria-label={q.label}>
          {([[true, "Yes"], [false, "No"]] as const).map(([v, label]) => (
            <button key={label} type="button" role="radio" aria-checked={value === v} disabled={disabled}
              onClick={() => onChange(value === v ? undefined : v)} className={chip(value === v)}>{label}</button>
          ))}
        </div>
      </fieldset>
    );
  }
  if (q.kind === "int") {
    return (
      <label htmlFor={id} className="text-sm font-medium">{q.label}
        <input id={id} type="number" min={0} disabled={disabled} value={typeof value === "number" ? value : ""}
          onChange={(e) => onChange(e.target.value === "" ? undefined : Math.max(0, Math.floor(+e.target.value)))}
          className={inputCls + " mt-1 max-w-[12rem]"} />
      </label>
    );
  }
  return (
    <label htmlFor={id} className="text-sm font-medium">{q.label}
      <input id={id} disabled={disabled} value={typeof value === "string" ? value : ""} maxLength={500}
        onChange={(e) => onChange(e.target.value || undefined)} className={inputCls + " mt-1"} />
    </label>
  );
}

/** Multi-selects where an empty list is an answer ("none of these"), not a missing one. */
const NONE_IS_ANSWER = new Set(["regulations", "client_domains"]);

/** Answers for one section. `onChange` gets the whole new answer map. */
export function SectionFields({ section, answers, onChange, disabled }:
  { section: Section; answers: Answers; onChange: (a: Answers) => void; disabled?: boolean }) {
  const set = (key: string, v: AnswerValue | undefined) => {
    const next = { ...answers };
    if (v === undefined || (Array.isArray(v) && v.length === 0 && !NONE_IS_ANSWER.has(key))) delete next[key];
    else next[key] = v;
    onChange(next);
  };
  // Free-text "Other" boxes only make sense once Other is picked.
  const visible = section.questions.filter((q) =>
    !(q.key === "sector_other" && answers.sector !== "OTHER")
    && !(q.key === "regulations_other" && !(answers.regulations as string[] | undefined)?.includes("OTHER"))
    && !(q.key === "cloud_providers" && answers.hosting_model !== "CLOUD" && answers.hosting_model !== "HYBRID"
         && !((answers.cloud_providers as string[] | undefined)?.length)));
  return (
    <div className="flex flex-col gap-5">
      {visible.map((q) => <Field key={q.key} q={q} value={answers[q.key]} onChange={(v) => set(q.key, v)} disabled={disabled} />)}
    </div>
  );
}

/** Every site, in or out of the ISMS. An excluded site must say why: it is printed in the SoA. */
export function PremisesEditor({ premises, kinds, onChange, disabled }:
  { premises: Premise[]; kinds: string[]; onChange: (p: Premise[]) => void; disabled?: boolean }) {
  const set = (i: number, patch: Partial<Premise>) => onChange(premises.map((p, j) => (j === i ? { ...p, ...patch } : p)));
  return (
    <div className="flex flex-col gap-2.5">
      {premises.length === 0 && (
        <p className="rounded-md border border-dashed border-bd bg-paper p-4 text-sm text-txt3">
          No premises yet. Add every site, then mark which ones are inside the ISMS scope. Until at least one
          is listed, physical-security clauses are left for you to decide.
        </p>
      )}
      {premises.map((p, i) => (
        <div key={p.id ?? `new-${i}`} data-testid="premise-row"
          className={cn("rounded-lg border bg-paper p-3", p.in_isms_scope ? "border-bd" : "border-dashed border-bd")}>
          <div className="grid grid-cols-1 gap-2 md:grid-cols-[2fr_1fr_1fr_5rem_6rem_auto] md:items-end">
            <label className="text-caption font-medium text-txt2">Site name
              <input aria-label={`Premise ${i + 1} name`} value={p.name} disabled={disabled}
                onChange={(e) => set(i, { name: e.target.value })} className={inputCls + " mt-0.5"} placeholder="Head office" /></label>
            <label className="text-caption font-medium text-txt2">Type
              <select aria-label={`Premise ${i + 1} type`} value={p.kind} disabled={disabled}
                onChange={(e) => set(i, { kind: e.target.value })} className={inputCls + " mt-0.5"}>
                {kinds.map((k) => <option key={k} value={k}>{PREMISE_KIND_LABEL[k] ?? k}</option>)}
              </select></label>
            <label className="text-caption font-medium text-txt2">City
              <input aria-label={`Premise ${i + 1} city`} value={p.city ?? ""} disabled={disabled}
                onChange={(e) => set(i, { city: e.target.value || null })} className={inputCls + " mt-0.5"} /></label>
            <label className="text-caption font-medium text-txt2">Country
              <input aria-label={`Premise ${i + 1} country`} value={p.country ?? ""} maxLength={2} disabled={disabled}
                onChange={(e) => set(i, { country: e.target.value.toUpperCase() || null })}
                className={inputCls + " mt-0.5 uppercase"} placeholder="IN" /></label>
            <label className="text-caption font-medium text-txt2">Headcount
              <input aria-label={`Premise ${i + 1} headcount`} type="number" min={0} value={p.headcount ?? ""} disabled={disabled}
                onChange={(e) => set(i, { headcount: e.target.value === "" ? null : Math.max(0, Math.floor(+e.target.value)) })}
                className={inputCls + " mt-0.5"} /></label>
            {!disabled && (
              <button type="button" onClick={() => onChange(premises.filter((_, j) => j !== i))}
                aria-label={`Remove premise ${i + 1}`} className="btn h-9 justify-center px-2 text-txt2"><Trash2 size={15} /></button>
            )}
          </div>
          <div className="mt-2 flex flex-wrap items-center gap-4 text-sm">
            <label className="flex items-center gap-2">
              <input type="checkbox" checked={p.in_isms_scope} disabled={disabled}
                onChange={(e) => set(i, { in_isms_scope: e.target.checked })} aria-label={`Premise ${i + 1} in ISMS scope`} />
              Inside the ISMS scope
            </label>
            <label className="flex items-center gap-2">
              <input type="checkbox" checked={p.it_operations} disabled={disabled}
                onChange={(e) => set(i, { it_operations: e.target.checked })} aria-label={`Premise ${i + 1} IT operations`} />
              IT operations run here
            </label>
            {!p.in_isms_scope && (
              <input aria-label={`Premise ${i + 1} exclusion reason`} value={p.exclusion_reason ?? ""} disabled={disabled}
                onChange={(e) => set(i, { exclusion_reason: e.target.value || null })}
                placeholder="Why is this site outside the scope? (required)"
                className={cn(inputCls, "min-w-[18rem] flex-1 py-1.5", !p.exclusion_reason?.trim() && "border-bad")} />
            )}
          </div>
        </div>
      ))}
      {!disabled && (
        <button type="button" onClick={() => onChange([...premises, emptyPremise()])} className="btn self-start">
          <Plus size={15} strokeWidth={2.4} /> Add a site
        </button>
      )}
    </div>
  );
}

/** Why a save would be refused, before the round trip. */
export function premisesProblem(premises: Premise[]): string | null {
  const unnamed = premises.findIndex((p) => !p.name.trim());
  if (unnamed >= 0) return `Site ${unnamed + 1} needs a name.`;
  const noReason = premises.find((p) => !p.in_isms_scope && !p.exclusion_reason?.trim());
  if (noReason) return `Say why ${noReason.name} is outside the ISMS scope.`;
  const badCountry = premises.find((p) => p.country && !/^[A-Z]{2}$/.test(p.country));
  if (badCountry) return `${badCountry.name}: country must be a two-letter code, e.g. IN.`;
  return null;
}

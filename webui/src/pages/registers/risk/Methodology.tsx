import { useEffect, useMemo, useState } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { api, errText } from "../../../lib/api";
import { Card, cn, inputCls, Loading, Modal } from "../../../lib/ui";
import { Band, BAND_ORDER, Methodology as M, ScaleLevel, titleCase, useMethodology, when } from "./shared";

const HEX = /^#[0-9a-fA-F]{6}$/;

/** The same rules the API enforces (risk_methodology.validate_bands), checked live so the
 *  admin sees a gap or an overlap before saving rather than as a 400 afterwards. */
function bandProblems(bands: Band[]): string[] {
  const out: string[] = [];
  let expected = 1;
  for (const name of BAND_ORDER) {
    const b = bands.find((x) => x.band === name);
    if (!b) { out.push(`${titleCase(name)} is missing`); continue; }
    if (!Number.isInteger(b.min_score) || !Number.isInteger(b.max_score)) {
      out.push(`${titleCase(name)}: enter whole numbers`); continue;
    }
    if (b.min_score > b.max_score) out.push(`${titleCase(name)}: min is above max`);
    if (!HEX.test(b.colour)) out.push(`${titleCase(name)}: colour must look like #16a34a`);
    if (b.min_score > expected) out.push(`Scores ${expected}–${b.min_score - 1} are in no band`);
    if (b.min_score < expected) out.push(`${titleCase(name)} overlaps the band below (should start at ${expected})`);
    expected = b.max_score + 1;
  }
  if (!out.length && expected !== 26) out.push(expected < 26 ? `Scores ${expected}–25 are in no band` : "Bands go above 25");
  return out;
}

function ScaleCard({ title, levels, onChange }: { title: string; levels: ScaleLevel[]; onChange: (l: ScaleLevel[]) => void }) {
  const set = (level: number, k: "label" | "definition", v: string) =>
    onChange(levels.map((l) => (l.level === level ? { ...l, [k]: v } : l)));
  return (
    <Card>
      <div className="eyebrow mb-3">{title}</div>
      <div className="flex flex-col gap-2">
        {[...levels].sort((a, b) => b.level - a.level).map((l) => (
          <div key={l.level} className="grid grid-cols-[28px_160px_minmax(0,1fr)] items-start gap-2">
            <span className="pt-2 text-center font-semibold tnum">{l.level}</span>
            <input aria-label={`${title} ${l.level} label`} value={l.label} maxLength={60}
              onChange={(e) => set(l.level, "label", e.target.value)}
              className={cn(inputCls, !l.label.trim() && "border-bad")} />
            <input aria-label={`${title} ${l.level} definition`} value={l.definition ?? ""}
              onChange={(e) => set(l.level, "definition", e.target.value)}
              placeholder="What this level means" className={inputCls} />
          </div>))}
      </div>
    </Card>
  );
}

/** #66 — the organisation's risk methodology (risks.approve only). Fixed 5x5; labels,
 *  definitions, band ranges and colours, and the appetite are editable. */
export function Methodology() {
  const qc = useQueryClient();
  const q = useMethodology();
  const [draft, setDraft] = useState<M | null>(null);
  const [confirming, setConfirming] = useState(false);
  const [err, setErr] = useState("");
  const [saved, setSaved] = useState(false);
  useEffect(() => { if (q.data && !draft) setDraft(structuredClone(q.data)); }, [q.data, draft]);

  const problems = useMemo(() => {
    if (!draft) return [];
    const p = bandProblems(draft.bands);
    for (const [name, axis] of [["Likelihood", draft.likelihood], ["Impact", draft.impact]] as const)
      axis.forEach((l) => { if (!l.label.trim()) p.push(`${name} level ${l.level} needs a label`); });
    if (!Number.isInteger(draft.appetite_max_score) || draft.appetite_max_score < 1 || draft.appetite_max_score > 25)
      p.push("Risk appetite must be a score from 1 to 25");
    return p;
  }, [draft]);

  const save = useMutation({
    mutationFn: () => api.put("/risk-assessment/methodology", {
      likelihood: draft!.likelihood.map(({ level, label, definition }) => ({ level, label, definition })),
      impact: draft!.impact.map(({ level, label, definition }) => ({ level, label, definition })),
      bands: draft!.bands.map(({ band, min_score, max_score, colour }) => ({ band, min_score, max_score, colour })),
      appetite_max_score: draft!.appetite_max_score,
    }),
    onSuccess: (r) => {
      setConfirming(false); setErr(""); setSaved(true);
      setDraft(structuredClone(r.data as M));
      // Every band and colour on every risk screen follows the methodology.
      for (const k of ["risk-methodology", "risks", "risk", "risk-heatmap", "risk-analytics"])
        qc.invalidateQueries({ queryKey: [k] });
    },
    onError: (e: any) => { setConfirming(false); setErr(errText(e, "Could not save the methodology.")); },
  });

  if (!draft) return <Loading />;
  const setBand = (name: string, k: keyof Band, v: string) => {
    setSaved(false);
    setDraft({ ...draft, bands: draft.bands.map((b) => (b.band === name
      ? { ...b, [k]: k === "colour" ? v : v === "" ? NaN : Number(v) } : b)) });
  };
  const dirty = JSON.stringify(draft) !== JSON.stringify(q.data);

  return (
    <div className="flex flex-col gap-4">
      <p className="text-label text-txt2">
        A fixed 5 × 5 matrix: a risk's score is likelihood × impact (1–25). The bands below decide what each score is called
        and how it is coloured everywhere — the register, the heatmap, the dashboard and the report.
        {q.data?.is_default ? " This organisation still uses the AuditRail defaults."
          : ` Last changed ${when(q.data?.updated_at)} UTC.`}
      </p>
      <div className="grid gap-4 xl:grid-cols-2">
        <ScaleCard title="Likelihood scale" levels={draft.likelihood}
          onChange={(l) => { setSaved(false); setDraft({ ...draft, likelihood: l }); }} />
        <ScaleCard title="Impact scale" levels={draft.impact}
          onChange={(l) => { setSaved(false); setDraft({ ...draft, impact: l }); }} />
      </div>
      <div className="grid gap-4 xl:grid-cols-2">
        <Card>
          <div className="eyebrow mb-3">Risk bands</div>
          <div className="grid grid-cols-[100px_80px_80px_minmax(0,1fr)] items-center gap-2 text-caption font-semibold text-txt2">
            <span>Band</span><span>Min score</span><span>Max score</span><span>Colour</span>
          </div>
          {BAND_ORDER.map((name) => {
            const b = draft.bands.find((x) => x.band === name)!;
            return (
              <div key={name} className="mt-2 grid grid-cols-[100px_80px_80px_minmax(0,1fr)] items-center gap-2">
                <span className="font-semibold">{titleCase(name)}</span>
                <input type="number" min={1} max={25} aria-label={`${name} min score`}
                  value={Number.isNaN(b.min_score) ? "" : b.min_score}
                  onChange={(e) => setBand(name, "min_score", e.target.value)} className={inputCls} />
                <input type="number" min={1} max={25} aria-label={`${name} max score`}
                  value={Number.isNaN(b.max_score) ? "" : b.max_score}
                  onChange={(e) => setBand(name, "max_score", e.target.value)} className={inputCls} />
                <span className="flex items-center gap-2">
                  <input type="color" aria-label={`${name} colour`} value={HEX.test(b.colour) ? b.colour : "#000000"}
                    onChange={(e) => setBand(name, "colour", e.target.value)}
                    className="h-9 w-12 cursor-pointer rounded-md border border-bd bg-paper p-1" />
                  <input aria-label={`${name} colour hex`} value={b.colour}
                    onChange={(e) => setBand(name, "colour", e.target.value)}
                    className={cn(inputCls, "w-28 font-mono", !HEX.test(b.colour) && "border-bad")} />
                </span>
              </div>);
          })}
          {/* the 1–25 strip makes a gap or an overlap visible at a glance */}
          <div className="mt-4 grid grid-cols-[repeat(25,minmax(0,1fr))] gap-[2px]" aria-hidden>
            {Array.from({ length: 25 }, (_, i) => i + 1).map((s) => {
              const hits = draft.bands.filter((b) => b.min_score <= s && s <= b.max_score);
              return (
                <div key={s} title={`${s}: ${hits.map((h) => titleCase(h.band)).join(", ") || "no band"}`}
                  className={cn("flex h-7 items-end justify-center rounded-[3px] text-micro tnum text-ink",
                    hits.length !== 1 && "outline outline-2 outline-bad")}
                  style={{ background: hits.length === 1 && HEX.test(hits[0].colour) ? `${hits[0].colour}66` : "transparent" }}>
                  {s}</div>);
            })}
          </div>
        </Card>
        <Card>
          <div className="eyebrow mb-3">Risk appetite</div>
          <label className="text-sm font-medium">Highest acceptable score
            <input type="number" min={1} max={25} value={Number.isNaN(draft.appetite_max_score) ? "" : draft.appetite_max_score}
              onChange={(e) => { setSaved(false); setDraft({ ...draft, appetite_max_score: e.target.value === "" ? NaN : Number(e.target.value) }); }}
              className={cn(inputCls, "mt-1 w-28")} /></label>
          <p className="mt-2 text-label text-txt2">
            An open risk whose current score (residual once treated, else inherent) is above this is flagged
            “above appetite” on the dashboard until it is treated down or formally accepted.
          </p>
        </Card>
      </div>

      {problems.length > 0 && (
        <div role="alert" className="rounded-md bg-bad-bg px-3 py-2 text-label text-bad">
          <ul className="list-disc pl-4">{problems.map((p) => <li key={p}>{p}</li>)}</ul>
        </div>)}
      {err && <div role="alert" className="rounded-md bg-bad-bg px-3 py-2 text-label text-bad">{err}</div>}
      <div className="flex items-center gap-3">
        <button disabled={!dirty || problems.length > 0 || save.isPending} onClick={() => setConfirming(true)}
          className="btn btn-primary disabled:opacity-50">Save methodology</button>
        {dirty && <button onClick={() => { setDraft(structuredClone(q.data!)); setErr(""); }} className="btn">Discard changes</button>}
        {saved && !dirty && <span className="text-label text-ok">Saved.</span>}
      </div>

      {confirming && (
        <Modal open onClose={() => setConfirming(false)} title="Save the risk methodology?">
          <p className="text-sm text-txt2">
            Bands re-colour every risk. Every risk's band, the heatmap, the dashboard and future reports will follow the
            new configuration straight away. Existing review snapshots keep the band they recorded.
          </p>
          <div className="mt-4 flex justify-end gap-2">
            <button onClick={() => setConfirming(false)} className="btn">Cancel</button>
            <button onClick={() => save.mutate()} disabled={save.isPending} className="btn btn-primary disabled:opacity-50">
              {save.isPending ? "Saving…" : "Save"}</button>
          </div>
        </Modal>)}
    </div>
  );
}

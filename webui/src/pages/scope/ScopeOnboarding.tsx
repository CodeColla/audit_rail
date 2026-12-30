import { useEffect, useState } from "react";
import { Navigate, useNavigate } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Check } from "lucide-react";
import { api, errText, get } from "../../lib/api";
import { useCan } from "../../lib/auth";
import { Card, Loading, cn } from "../../lib/ui";
import { type Answers, type Catalog, type Premise, type PresetSummary, type Profile, type ScopeFramework, profileBody } from "../../lib/scope";
import { PremisesEditor, SectionFields, premisesProblem } from "./ScopeForm";

/**
 * #86 decision 6: the optional step straight after signup. Six short sections, then a proposed SoA
 * to review. "Skip for now" records the skip (the Dashboard card stops asking) and goes to the
 * Dashboard; everything here can be done later from Governance & Risk → Scope & SoA profile.
 * Renders inside the Shell so the rest of the app stays one click away.
 */

export default function ScopeOnboarding() {
  const can = useCan();
  const nav = useNavigate();
  const qc = useQueryClient();
  const catalog = useQuery({ queryKey: ["scope", "catalog"], queryFn: () => get<Catalog>("/scope/catalog"), staleTime: Infinity });
  const profile = useQuery({ queryKey: ["scope", "profile"], queryFn: () => get<Profile>("/scope/profile") });
  const presets = useQuery({ queryKey: ["scope", "presets"], queryFn: () => get<PresetSummary[]>("/scope/presets") });
  const fws = useQuery({ queryKey: ["scope", "frameworks"], queryFn: () => get<ScopeFramework[]>("/scope/frameworks") });
  const [step, setStep] = useState(0);
  const [answers, setAnswers] = useState<Answers>({});
  const [premises, setPremises] = useState<Premise[]>([]);
  const [statement, setStatement] = useState<string | null>(null);
  const [exclusions, setExclusions] = useState<string | null>(null);
  const [loaded, setLoaded] = useState(false);
  const [err, setErr] = useState("");

  const fill = (p: Profile) => {
    setAnswers(p.answers); setPremises(p.premises); setStatement(p.scope_statement); setExclusions(p.exclusions_note);
  };
  useEffect(() => { if (profile.data && !loaded) { fill(profile.data); setLoaded(true); } }, [profile.data, loaded]);

  const skip = useMutation({
    mutationFn: () => api.post("/scope/profile/skip"),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ["scope"] }); nav("/"); },
    onError: () => nav("/"),
  });
  const preset = useMutation({
    mutationFn: (id: string) => api.post(`/scope/presets/${encodeURIComponent(id)}/apply`, {}).then((r) => r.data as Profile),
    onSuccess: (p) => { qc.setQueryData(["scope", "profile"], p); fill(p); setErr(""); },
    onError: (e: any) => setErr(errText(e, "Could not apply the preset.")),
  });
  const finish = useMutation({
    mutationFn: async () => {
      const saved = (await api.put("/scope/profile", profileBody(
        { answers, premises, scope_statement: statement, exclusions_note: exclusions }, "Set up after signup"))).data as Profile;
      if (!saved.revision_no) return null;              // nothing answered: nothing to propose from
      if (saved.status !== "CONFIRMED") await api.post("/scope/profile/confirm");
      const list = fws.data ?? [];
      const fw = list.find((f) => f.code === "ISO27001-2022") ?? list[0];
      if (!fw) return null;
      return (await api.post(`/scope/proposals?framework_id=${fw.id}`)).data as { id: string };
    },
    onSuccess: (p) => { qc.invalidateQueries({ queryKey: ["scope"] }); nav(p ? `/scope/proposals/${p.id}` : "/scope"); },
    onError: (e: any) => setErr(errText(e, "Could not save the scope.")),
  });

  if (!can("soa", "edit")) return <Navigate to="/" replace />;
  if (!catalog.data || !profile.data || !loaded) return <Loading />;
  const sections = catalog.data.sections;
  const last = sections.length;          // the step after the last section is the review
  const problem = premisesProblem(premises);
  const busy = finish.isPending || skip.isPending || preset.isPending;
  const answered = (key: string) => key === "premises" ? premises.length > 0
    : sections.find((s) => s.key === key)!.questions.some((q) => answers[q.key] !== undefined);

  return (
    <div className="mx-auto max-w-4xl">
      <div className="mb-5 flex flex-wrap items-end gap-3">
        <div className="min-w-0 flex-1">
          <div className="eyebrow">Optional · about five minutes</div>
          <h1 className="mt-1 text-2xl font-semibold tracking-tight">Set up your ISMS scope</h1>
          <p className="mt-1 text-label text-txt2">A few answers about the business, its sites and systems. AuditRail then proposes which
            ISO 27001 Annex A clauses and controls apply, each with a justification, for you to review. Skip any question you are unsure of.</p>
        </div>
        <button className="btn" disabled={busy} onClick={() => skip.mutate()}>Skip for now</button>
      </div>

      <ol className="mb-5 flex flex-wrap gap-1.5" aria-label="Steps">
        {[...sections.map((s) => s.label), "Review"].map((label, i) => {
          const done = i < last && answered(sections[i].key);
          return (
            <li key={label}>
              <button onClick={() => setStep(i)} aria-current={step === i ? "step" : undefined}
                className={cn("flex items-center gap-1.5 rounded-full border px-3 py-1 text-label",
                  step === i ? "border-accent bg-[rgba(249,115,22,0.09)] text-ink" : "border-bd text-txt2 hover:bg-canvas")}>
                <span className={cn("grid h-4 w-4 place-items-center rounded-full text-micro", done ? "bg-ok text-white" : "bg-canvas text-txt3")}>
                  {done ? <Check size={10} strokeWidth={3} /> : i + 1}</span>
                {label}
              </button>
            </li>
          );
        })}
      </ol>

      {step === 0 && (presets.data ?? []).some((p) => p.source === "BUILTIN") && (
        <Card className="mb-4">
          <div className="text-sm font-semibold">Start from a preset</div>
          <p className="mb-2 text-caption text-txt3">Fills every section with a typical answer set. You can change anything after.</p>
          <div className="flex flex-wrap gap-2">
            {(presets.data ?? []).filter((p) => p.source === "BUILTIN").map((p) => (
              <button key={p.id} className={cn("btn", profile.data?.preset_key === p.id && "border-accent")} disabled={busy}
                onClick={() => preset.mutate(p.id)}>{p.name}</button>
            ))}
          </div>
        </Card>
      )}

      <Card>
        {step < last ? (
          <>
            <h2 className="text-body font-semibold">{sections[step].label}</h2>
            <p className="mb-4 text-label text-txt3">{sections[step].help}</p>
            {sections[step].key === "premises" ? (
              <PremisesEditor premises={premises} kinds={catalog.data.premise_kinds} onChange={setPremises} />
            ) : (
              <SectionFields section={sections[step]} answers={answers} onChange={setAnswers} />
            )}
          </>
        ) : (
          <>
            <h2 className="text-body font-semibold">Review and finish</h2>
            <p className="mb-3 text-label text-txt3">This saves the profile, confirms it and opens a proposed Statement of Applicability. Nothing in the
              SoA or your controls changes until you accept items there.</p>
            <ul className="mb-4 text-label">
              {sections.map((s, i) => (
                <li key={s.key} className="flex items-center gap-2 py-0.5">
                  <span className={answered(s.key) ? "text-ok" : "text-txt3"}>{answered(s.key) ? "✓" : "–"}</span>
                  <button className="hover:underline" onClick={() => setStep(i)}>{s.label}</button>
                  {!answered(s.key) && <span className="text-caption text-txt3">not answered: related clauses are left for you</span>}
                </li>
              ))}
            </ul>
            <label className="text-sm font-medium">Scope statement (optional, printed in the exported SoA)
              <textarea value={statement ?? ""} onChange={(e) => setStatement(e.target.value || null)}
                className="mt-1 min-h-[72px] w-full rounded-md border border-bd px-3 py-2 text-body outline-none focus:border-accent"
                placeholder="The ISMS covers the provision of … from the … office." /></label>
          </>
        )}
        {err && <div role="alert" className="mt-4 rounded-md bg-bad-bg px-3 py-2 text-label text-bad">{err}</div>}
        <div className="mt-5 flex items-center gap-2 border-t border-bd pt-4">
          {step > 0 && <button className="btn" disabled={busy} onClick={() => setStep(step - 1)}>Back</button>}
          {problem && <span className="text-label text-bad">{problem}</span>}
          {step < last ? (
            <button className="btn btn-primary ml-auto" disabled={busy} onClick={() => setStep(step + 1)}>Next</button>
          ) : (
            <button className="btn btn-primary ml-auto" disabled={busy || !!problem} onClick={() => finish.mutate()}>
              {finish.isPending ? "Saving…" : "Finish → see the proposed SoA"}</button>
          )}
        </div>
      </Card>
    </div>
  );
}

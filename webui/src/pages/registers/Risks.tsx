import { useEffect, useRef, useState } from "react";
import { Plus } from "lucide-react";
import { useSearchParams } from "react-router-dom";
import { blobErrText, downloadFile } from "../../lib/api";
import { useCan } from "../../lib/auth";
import { cn, PageHead } from "../../lib/ui";
import { NewRiskModal, RisksTab } from "./Registers";
import { Heatmap } from "./risk/Heatmap";
import { Methodology } from "./risk/Methodology";
import { RiskDashboard } from "./risk/RiskDashboard";

const TABS = [
  { id: "register", label: "Register" },
  { id: "heatmap", label: "Heatmap" },
  { id: "dashboard", label: "Dashboard" },
  { id: "methodology", label: "Methodology", needs: "approve" },
] as const;
type TabId = (typeof TABS)[number]["id"];

function ReportMenu() {
  const [open, setOpen] = useState(false);
  const [err, setErr] = useState("");
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const close = (e: MouseEvent) => { if (!ref.current?.contains(e.target as Node)) setOpen(false); };
    document.addEventListener("mousedown", close);
    return () => document.removeEventListener("mousedown", close);
  }, [open]);
  const get = async (fmt: "pdf" | "csv") => {
    setOpen(false); setErr("");
    try { await downloadFile(`/risk-assessment/report.${fmt}`, `risk-assessment.${fmt}`); }
    catch (e) { setErr(await blobErrText(e, "Could not build the report.")); }
  };
  return (
    <div ref={ref} className="relative">
      <button onClick={() => setOpen((v) => !v)} aria-haspopup="menu" aria-expanded={open} className="btn">Report ▾</button>
      {open && (
        <div role="menu" className="absolute right-0 z-20 mt-1 w-48 overflow-hidden rounded-md border border-bd bg-paper shadow-card">
          <button role="menuitem" onClick={() => get("pdf")} className="block w-full px-3 py-2 text-left text-label hover:bg-canvas">PDF report</button>
          <button role="menuitem" onClick={() => get("csv")} className="block w-full px-3 py-2 text-left text-label hover:bg-canvas">CSV register</button>
        </div>)}
      {err && <div role="alert" className="absolute right-0 mt-1 w-64 rounded-md bg-bad-bg px-3 py-2 text-caption text-bad">{err}</div>}
    </div>
  );
}

/**
 * P4-S3: Risks is its own module (it used to be a tab under Registers). #66 adds the
 * assessment tabs, selected by `?tab=` so each is linkable; `/risks/view/:id` still opens the
 * drawer over the Register tab. Methodology is shown only to holders of risks.approve.
 */
export default function Risks() {
  const can = useCan();
  const [params, setParams] = useSearchParams();
  const [adding, setAdding] = useState(false);
  const visible = TABS.filter((t) => !("needs" in t) || can("risks", t.needs));
  const asked = params.get("tab") as TabId | null;
  const tab: TabId = visible.some((t) => t.id === asked) ? asked! : "register";
  const pick = (id: TabId) => setParams(id === "register" ? {} : { tab: id }, { replace: true });
  return (
    <>
      <PageHead eyebrow="Program" title="Risks"
        lead="Every risk you have identified — scored before and after treatment, owned by a person, and linked to the controls that address it."
        action={
          <div className="flex items-center gap-2">
            <ReportMenu />
            {can("risks", "add") && (
              <button onClick={() => setAdding(true)} className="btn btn-primary"><Plus size={15} strokeWidth={2.4} /> New risk</button>)}
          </div>} />
      <div role="tablist" className="mb-5 flex gap-1 border-b border-bd">
        {visible.map((t) => (
          <button key={t.id} role="tab" aria-selected={tab === t.id} onClick={() => pick(t.id)}
            className={cn("-mb-px border-b-2 px-3.5 py-2.5 text-sm font-medium",
              tab === t.id ? "border-accent text-ink" : "border-transparent text-txt2")}>
            {t.label}</button>))}
      </div>
      {tab === "register" && <RisksTab />}
      {tab === "heatmap" && <Heatmap />}
      {tab === "dashboard" && <RiskDashboard />}
      {tab === "methodology" && <Methodology />}
      {adding && <NewRiskModal onClose={() => setAdding(false)} />}
    </>
  );
}

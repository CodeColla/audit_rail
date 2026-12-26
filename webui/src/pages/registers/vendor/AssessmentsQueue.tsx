import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { downloadFile, get } from "../../../lib/api";
import { useCan } from "../../../lib/auth";
import { Card, cn, inputCls, Loading, Pill } from "../../../lib/ui";
import { Column, DataTable } from "../../../components/DataTable";
import {
  fmtDate, LINK_LABEL, OUTCOME_LABEL, OUTCOME_TONE, Profile, QRow, REASSESS_LABEL, REASSESS_TONE, STATUS_LABEL,
  STATUS_TONE, tierLabel, VA,
} from "../../../lib/vendor";
import { StartQuestionnaireModal } from "./StartQuestionnaireModal";

type Summary = {
  tiers: { tier: number; vendors: number; overdue: number; due_soon: number; never_assessed: number; open_questionnaires: number }[];
  questionnaires: Record<string, number>;
  outcomes_90d: Record<string, number>;
  tier_months: Record<string, number>;
};

/** #35: the Assessments tab — questionnaires in flight, and vendors due for reassessment. */
export default function AssessmentsQueue() {
  const nav = useNavigate();
  const can = useCan();
  const [status, setStatus] = useState("open");
  const [tier, setTier] = useState("");
  const [view, setView] = useState<"questionnaires" | "vendors">("questionnaires");
  const [starting, setStarting] = useState<string | null>(null);
  const summary = useQuery({ queryKey: ["vendor-summary"], queryFn: () => get<Summary>(`${VA}/summary`) });
  const params = new URLSearchParams(Object.entries({ status, tier }).filter(([, v]) => v));
  const list = useQuery({ queryKey: ["vendor-questionnaires", { status, tier }],
    queryFn: () => get<QRow[]>(`${VA}/questionnaires?${params}`), enabled: view === "questionnaires" });
  const profiles = useQuery({ queryKey: ["vendor-profiles", tier],
    queryFn: () => get<Profile[]>(`${VA}/profiles${tier ? `?tier=${tier}` : ""}`), enabled: view === "vendors" });

  const qcols: Column<QRow>[] = [
    { key: "vendor", label: "Vendor", sortValue: (r) => r.third_party_name, render: (r) => <b className="font-medium">{r.third_party_name}</b> },
    { key: "tier", label: "Tier", sortValue: (r) => r.tier, render: (r) => tierLabel(r.tier) },
    { key: "template", label: "Questionnaire", sortValue: (r) => r.template_name, render: (r) => <span className="text-txt2">{r.template_name}</span> },
    { key: "progress", label: "Answered", sortValue: (r) => (r.total ? r.answered / r.total : 0),
      render: (r) => <span className="font-mono text-caption">{r.answered}/{r.total}</span> },
    { key: "status", label: "Status", sortValue: (r) => r.status, render: (r) => (
      <span className="flex items-center gap-1.5"><Pill tone={STATUS_TONE[r.status]}>{STATUS_LABEL[r.status]}</Pill>
        {r.status === "SENT" && r.link_state !== "live" && <span className="text-caption text-bad">{LINK_LABEL[r.link_state]}</span>}</span>) },
    { key: "when", label: "Link expires / submitted", sortValue: (r) => r.submitted_at ?? r.expires_at,
      render: (r) => <span className="text-caption text-txt2">{r.submitted_at ? `submitted ${fmtDate(r.submitted_at)}` : fmtDate(r.expires_at)}</span> },
    { key: "outcome", label: "Outcome", sortValue: (r) => r.outcome,
      render: (r) => r.outcome ? <Pill tone={OUTCOME_TONE[r.outcome]}>{OUTCOME_LABEL[r.outcome]}</Pill> : <span className="text-txt3">—</span> },
  ];
  const pcols: Column<Profile>[] = [
    { key: "vendor", label: "Vendor", sortValue: (r) => r.name, render: (r) => <b className="font-medium">{r.name}</b> },
    { key: "tier", label: "Tier", sortValue: (r) => r.tier, render: (r) => <span>{tierLabel(r.tier)}{r.tier_override ? " *" : ""}</span> },
    { key: "cadence", label: "Cadence", sortValue: (r) => r.reassess_months, render: (r) => `${r.reassess_months} mo` },
    { key: "last", label: "Last outcome", sortValue: (r) => r.latest_assessment?.outcome ?? null,
      render: (r) => r.latest_assessment?.outcome ? <Pill tone={OUTCOME_TONE[r.latest_assessment.outcome]}>{OUTCOME_LABEL[r.latest_assessment.outcome]}</Pill> : <span className="text-txt3">—</span> },
    { key: "expires", label: "Expires", sortValue: (r) => r.latest_assessment?.expires_at ?? null, render: (r) => fmtDate(r.latest_assessment?.expires_at) },
    { key: "due", label: "Reassessment", sortValue: (r) => r.reassessment,
      render: (r) => <Pill tone={REASSESS_TONE[r.reassessment] ?? "na"}>{REASSESS_LABEL[r.reassessment] ?? r.reassessment}</Pill> },
    { key: "act", label: "", render: (r) => r.open_questionnaire
      ? <span className="text-caption text-txt2">{STATUS_LABEL[r.open_questionnaire.status]}</span>
      : can("third_parties", "edit")
        ? <button type="button" className="btn" onClick={(e) => { e.stopPropagation(); setStarting(r.third_party_id); }}>Start</button>
        : null },
  ];

  const s = summary.data;
  return (
    <>
      {s && (
        <div className="mb-4 grid grid-cols-2 gap-3 md:grid-cols-4">
          {s.tiers.map((t) => (
            <Card key={t.tier}>
              <div className="eyebrow">{tierLabel(t.tier)} · every {s.tier_months[String(t.tier)]} mo</div>
              <div className="mt-1 text-title font-semibold">{t.vendors}</div>
              <div className="text-caption text-txt2">{t.overdue} overdue · {t.due_soon} due soon · {t.never_assessed} never assessed</div>
            </Card>))}
          <Card>
            <div className="eyebrow">Questionnaires</div>
            <div className="mt-1 text-title font-semibold">{(s.questionnaires.SENT ?? 0) + (s.questionnaires.SUBMITTED ?? 0)}</div>
            <div className="text-caption text-txt2">{s.questionnaires.SENT ?? 0} with vendors · {s.questionnaires.SUBMITTED ?? 0} to review</div>
          </Card>
        </div>)}
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <div className="flex gap-1 rounded-md border border-bd bg-paper p-0.5">
          {(["questionnaires", "vendors"] as const).map((v) => (
            <button key={v} type="button" onClick={() => setView(v)}
              className={cn("rounded px-3 py-1.5 text-label font-medium", view === v ? "bg-canvas text-ink" : "text-txt2")}>
              {v === "questionnaires" ? "Questionnaires" : "Vendors by tier"}</button>))}
        </div>
        {view === "questionnaires" && (
          <select aria-label="Status" value={status} onChange={(e) => setStatus(e.target.value)} className={cn(inputCls, "w-auto")}>
            <option value="open">Open (draft, sent, submitted)</option>
            <option value="">All</option>
            {Object.entries(STATUS_LABEL).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
          </select>)}
        <select aria-label="Tier" value={tier} onChange={(e) => setTier(e.target.value)} className={cn(inputCls, "w-auto")}>
          <option value="">Tier: any</option>
          {[1, 2, 3].map((n) => <option key={n} value={n}>{tierLabel(n)}</option>)}
        </select>
        <div className="flex-1" />
        <button type="button" className="btn" onClick={() => downloadFile(`${VA}/questionnaires.csv`)}>Export CSV</button>
      </div>
      {view === "questionnaires" && (list.isLoading ? <Loading /> : (
        <DataTable rows={list.data ?? []} getId={(r) => r.id} columns={qcols}
          onRowClick={(r) => nav(`/third-parties/questionnaires/${r.id}`)}
          emptyMessage="No questionnaires here. Start one from a vendor, or from Vendors by tier." />))}
      {view === "vendors" && (profiles.isLoading ? <Loading /> : (
        <DataTable rows={profiles.data ?? []} getId={(r) => r.third_party_id} columns={pcols}
          onRowClick={(r) => nav(r.open_questionnaire ? `/third-parties/questionnaires/${r.open_questionnaire.id}` : `/third-parties/view/${r.third_party_id}`)}
          emptyMessage="No active vendors yet." />))}
      {starting && <StartQuestionnaireModal tpId={starting} onClose={() => setStarting(null)} />}
    </>
  );
}

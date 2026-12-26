import { useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { Plus } from "lucide-react";
import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, errText, get } from "../../../lib/api";
import { useCan } from "../../../lib/auth";
import { DataTable, Column } from "../../../components/DataTable";
import { inputCls, Loading, Modal, Pill } from "../../../lib/ui";
import {
  Activity, DPIA_STATUSES, DPIA_STATUS_LABEL, DPIA_STATUS_TONE, Dpia, REGIME_LABEL, REGIMES, SCREENING_LABEL, fmtDate,
} from "../../../lib/privacy";
import { OwnerSelect } from "../Registers";
import { ErrorNote, Field, RegimePill } from "./shared";

function NewDpiaModal({ onClose }: { onClose: () => void }) {
  const qc = useQueryClient();
  const nav = useNavigate();
  const acts = useQuery({ queryKey: ["privacy", "activities", ""], queryFn: () => get<Activity[]>("/privacy/processing-activities") });
  const [f, setF] = useState({ title: "", kind: "DPIA", processing_activity_id: "", project_description: "", regime: "",
    owner_person_id: "", reviewer_person_id: "" });
  const [err, setErr] = useState("");
  const set = (p: Partial<typeof f>) => setF((x) => ({ ...x, ...p }));
  const m = useMutation({
    mutationFn: () => {
      const n = (v: string) => (v.trim() === "" ? null : v.trim());
      return api.post<{ id: string }>("/privacy/dpias", {
        title: f.title.trim(), kind: f.kind, processing_activity_id: n(f.processing_activity_id),
        project_description: n(f.project_description), regime: n(f.regime),
        owner_person_id: n(f.owner_person_id), reviewer_person_id: n(f.reviewer_person_id),
      }).then((r) => r.data);
    },
    onSuccess: (r) => { qc.invalidateQueries({ queryKey: ["privacy"] }); onClose(); nav(`/data/dpias/${r.id}`); },
    onError: (e) => setErr(errText(e)),
  });
  return (
    <Modal open onClose={onClose} title="New impact assessment" size="lg">
      <form onSubmit={(e) => { e.preventDefault(); m.mutate(); }} className="grid grid-cols-2 gap-3">
        <Field label="Title" wide><input value={f.title} onChange={(e) => set({ title: e.target.value })} className={inputCls + " mt-1"} required /></Field>
        <Field label="Kind">
          <select value={f.kind} onChange={(e) => set({ kind: e.target.value })} className={inputCls + " mt-1"}>
            <option value="DPIA">DPIA — data protection impact assessment</option>
            <option value="TIA">TIA — transfer impact assessment</option>
          </select>
        </Field>
        <Field label="Processing activity">
          <select value={f.processing_activity_id} onChange={(e) => set({ processing_activity_id: e.target.value })} className={inputCls + " mt-1"}>
            <option value="">— a new project, not yet in the RoPA —</option>
            {(acts.data ?? []).map((a) => <option key={a.id} value={a.id}>{a.reference} {a.name}</option>)}
          </select>
        </Field>
        {!f.processing_activity_id && (
          <Field label="Project description" wide><textarea rows={3} value={f.project_description}
            onChange={(e) => set({ project_description: e.target.value })} className={inputCls + " mt-1"} /></Field>
        )}
        <Field label="Regime">
          <select value={f.regime} onChange={(e) => set({ regime: e.target.value })} className={inputCls + " mt-1"}>
            <option value="">{f.processing_activity_id ? "Same as the activity" : "— choose —"}</option>
            {REGIMES.map((r) => <option key={r} value={r}>{REGIME_LABEL[r]}</option>)}
          </select>
        </Field>
        <Field label="Owner"><OwnerSelect value={f.owner_person_id} onChange={(v) => set({ owner_person_id: v })} label="Owner" /></Field>
        <Field label="Reviewer (DPO)"><OwnerSelect value={f.reviewer_person_id} onChange={(v) => set({ reviewer_person_id: v })} label="Reviewer" /></Field>
        <div className="col-span-2"><ErrorNote msg={err} /></div>
        <div className="col-span-2 flex justify-end gap-2">
          <button type="button" onClick={onClose} className="btn">Cancel</button>
          <button type="submit" disabled={m.isPending} className="btn btn-primary">{m.isPending ? "Creating…" : "Create draft"}</button>
        </div>
      </form>
    </Modal>
  );
}

export default function Dpias() {
  const can = useCan();
  const nav = useNavigate();
  const [params, setParams] = useSearchParams();
  const [q, setQ] = useState("");
  const [adding, setAdding] = useState(false);
  const status = params.get("status") ?? "";
  const regime = params.get("regime") ?? "";
  const qs = new URLSearchParams({ ...(q ? { q } : {}), ...(status ? { status } : {}), ...(regime ? { regime } : {}) }).toString();
  const { data, isLoading } = useQuery({ queryKey: ["privacy", "dpias", qs], placeholderData: keepPreviousData,
    queryFn: () => get<Dpia[]>(`/privacy/dpias?${qs}`) });
  const setFilter = (k: string, v: string) => {
    const next = new URLSearchParams(params);
    if (v) next.set(k, v); else next.delete(k);
    setParams(next, { replace: true });
  };
  const columns: Column<Dpia>[] = [
    { key: "ref", label: "Ref", sortValue: (d) => d.reference,
      render: (d) => <span className="font-mono text-caption">{d.reference}{d.version > 1 ? ` v${d.version}` : ""}</span> },
    { key: "title", label: "Title", sortValue: (d) => d.title.toLowerCase(), render: (d) => <span className="font-medium">{d.title}</span> },
    { key: "pa", label: "Activity", sortValue: (d) => d.activity_reference,
      render: (d) => <span className="text-txt2">{d.activity_reference ? `${d.activity_reference} ${d.activity_name}` : "—"}</span> },
    { key: "regime", label: "Regime", sortValue: (d) => d.regime, render: (d) => <RegimePill regime={d.regime} /> },
    { key: "screen", label: "Screening", sortValue: (d) => d.screening_result,
      render: (d) => <span className="text-txt2">{SCREENING_LABEL[d.screening_result]}</span> },
    { key: "residual", label: "Residual risk", sortValue: (d) => d.residual_risk,
      render: (d) => d.residual_risk ? <Pill tone={d.residual_risk.toLowerCase()}>{d.residual_risk.toLowerCase()}</Pill> : <span className="text-txt3">—</span> },
    { key: "status", label: "Status", sortValue: (d) => d.status,
      render: (d) => <Pill tone={DPIA_STATUS_TONE[d.status]}>{DPIA_STATUS_LABEL[d.status]}</Pill> },
    { key: "review", label: "Next review", sortValue: (d) => d.next_review_at,
      render: (d) => <span className="tnum text-txt2">{fmtDate(d.next_review_at)}</span> },
  ];
  return (
    <>
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <select value={status} onChange={(e) => setFilter("status", e.target.value)} aria-label="Filter by status"
          className="rounded-md border border-bd bg-paper px-2.5 py-1.5 text-sm">
          <option value="">Any status</option>{DPIA_STATUSES.map((s) => <option key={s} value={s}>{DPIA_STATUS_LABEL[s]}</option>)}
        </select>
        <select value={regime} onChange={(e) => setFilter("regime", e.target.value)} aria-label="Filter by regime"
          className="rounded-md border border-bd bg-paper px-2.5 py-1.5 text-sm">
          <option value="">All regimes</option>{REGIMES.map((r) => <option key={r} value={r}>{REGIME_LABEL[r]}</option>)}
        </select>
        <div className="ml-auto">
          {can("privacy", "add") && <button className="btn btn-primary" onClick={() => setAdding(true)}>
            <Plus size={15} strokeWidth={2.4} /> New DPIA</button>}
        </div>
      </div>
      {isLoading ? <Loading /> : (data ?? []).length === 0 && !q && !status && !regime ? (
        <div className="rounded-xl border border-dashed border-bd bg-paper p-10 text-center text-sm text-txt2">
          No impact assessments yet. Start one for any new project or processing that may be high-risk; the screening
          questions tell you whether a full DPIA is needed.
        </div>
      ) : (
        <DataTable rows={data ?? []} getId={(d) => d.id} columns={columns} onSearch={setQ}
          searchPlaceholder="Search DPIAs…" onRowClick={(d) => nav(`/data/dpias/${d.id}`)}
          noMatchMessage="No DPIAs match." />
      )}
      {adding && <NewDpiaModal onClose={() => setAdding(false)} />}
    </>
  );
}

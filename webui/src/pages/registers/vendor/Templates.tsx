import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, errText, get } from "../../../lib/api";
import { useCan } from "../../../lib/auth";
import { inputCls, Loading, Modal, Pill } from "../../../lib/ui";
import { Column, DataTable } from "../../../components/DataTable";
import { fmtDate, TemplateRow, VA } from "../../../lib/vendor";

const ORIGIN_LABEL: Record<TemplateRow["origin"], string> = {
  MANUAL: "Written here", IMPORT: "Imported", AUDIT_TEMPLATE: "From an audit template", STARTER: "Starter",
};
const STATUS_TONE: Record<TemplateRow["status"], string> = { DRAFT: "draft", ACTIVE: "ok", ARCHIVED: "na" };

type AuditTemplate = { id: string; bank_name: string; title: string; version_label: string; question_count?: number };

/** #35: the vendor questionnaire templates — separate from the audit templates banks send us. */
export default function Templates() {
  const nav = useNavigate();
  const can = useCan();
  const qc = useQueryClient();
  const edit = can("third_parties", "edit");
  const list = useQuery({ queryKey: ["vendor-templates"], queryFn: () => get<TemplateRow[]>(`${VA}/templates`) });
  const [modal, setModal] = useState<"new" | "import" | "audit" | null>(null);
  const [err, setErr] = useState("");
  const starter = useMutation({
    mutationFn: () => api.post(`${VA}/templates/starter`).then((r) => r.data),
    onSuccess: (d) => { qc.invalidateQueries({ queryKey: ["vendor-templates"] }); nav(`/third-parties/templates/${d.id}`); },
    onError: (e) => setErr(errText(e)),
  });
  const cols: Column<TemplateRow>[] = [
    { key: "name", label: "Template", sortValue: (r) => r.name, render: (r) => <b className="font-medium">{r.name}</b> },
    { key: "version", label: "Version", sortValue: (r) => r.version_label, render: (r) => <span className="font-mono text-caption">{r.version_label}</span> },
    { key: "origin", label: "Origin", sortValue: (r) => r.origin, render: (r) => <span className="text-txt2">{ORIGIN_LABEL[r.origin]}</span> },
    { key: "items", label: "Questions", sortValue: (r) => r.item_count,
      render: (r) => <span>{r.item_count}{r.critical_count ? <span className="text-caption text-txt3"> · {r.critical_count} critical</span> : null}</span> },
    { key: "used", label: "Sent", sortValue: (r) => r.used_count, render: (r) => r.used_count },
    { key: "status", label: "Status", sortValue: (r) => r.status, render: (r) => <Pill tone={STATUS_TONE[r.status]}>{r.status.toLowerCase()}</Pill> },
    { key: "updated", label: "Updated", sortValue: (r) => r.updated_at, render: (r) => <span className="text-caption text-txt2">{fmtDate(r.updated_at)}</span> },
  ];
  const hasStarter = (list.data ?? []).some((t) => t.origin === "STARTER");
  return (
    <>
      {edit && (
        <div className="mb-3 flex flex-wrap gap-2">
          <button type="button" className="btn-primary" onClick={() => setModal("new")}>New template</button>
          <button type="button" className="btn" onClick={() => setModal("import")}>Import XLSX / CSV</button>
          {can("audits", "view") && <button type="button" className="btn" onClick={() => setModal("audit")}>Copy an audit template</button>}
          {!hasStarter && list.isSuccess && <button type="button" className="btn" disabled={starter.isPending}
            onClick={() => starter.mutate()}>{starter.isPending ? "Adding…" : "Add the starter questionnaire"}</button>}
        </div>)}
      {err && <p role="alert" className="mb-2 text-label text-bad">{err}</p>}
      {list.isLoading ? <Loading /> : (
        <DataTable rows={list.data ?? []} getId={(r) => r.id} columns={cols}
          onRowClick={(r) => nav(`/third-parties/templates/${r.id}`)}
          emptyMessage="No questionnaire templates yet — start from the built-in starter set, import a spreadsheet, or write one." />)}
      {modal === "new" && <NewTemplateModal onClose={() => setModal(null)} />}
      {modal === "import" && <ImportModal onClose={() => setModal(null)} />}
      {modal === "audit" && <FromAuditModal onClose={() => setModal(null)} />}
    </>
  );
}

function NewTemplateModal({ onClose }: { onClose: () => void }) {
  const nav = useNavigate();
  const qc = useQueryClient();
  const [name, setName] = useState("");
  const [intro, setIntro] = useState("");
  const [err, setErr] = useState("");
  const create = useMutation({
    mutationFn: () => api.post(`${VA}/templates`, { name: name.trim(), intro_text: intro.trim() || null }).then((r) => r.data),
    onSuccess: (d) => { qc.invalidateQueries({ queryKey: ["vendor-templates"] }); nav(`/third-parties/templates/${d.id}`); },
    onError: (e) => setErr(errText(e)),
  });
  return (
    <Modal open onClose={onClose} title="New questionnaire template">
      <form className="flex flex-col gap-3" onSubmit={(e) => { e.preventDefault(); create.mutate(); }}>
        <label className="flex flex-col gap-1 text-sm font-medium">Name
          <input autoFocus value={name} onChange={(e) => setName(e.target.value)} className={inputCls} maxLength={200} required /></label>
        <label className="flex flex-col gap-1 text-sm font-medium">Introduction shown to the vendor
          <textarea rows={3} value={intro} onChange={(e) => setIntro(e.target.value)} className={inputCls} maxLength={4000} /></label>
        {err && <p role="alert" className="text-label text-bad">{err}</p>}
        <div className="flex justify-end gap-2">
          <button type="button" className="btn" onClick={onClose}>Cancel</button>
          <button type="submit" className="btn-primary" disabled={!name.trim() || create.isPending}>Create</button>
        </div>
      </form>
    </Modal>
  );
}

function ImportModal({ onClose }: { onClose: () => void }) {
  const nav = useNavigate();
  const qc = useQueryClient();
  const [file, setFile] = useState<File | null>(null);
  const [name, setName] = useState("");
  const [err, setErr] = useState("");
  const upload = useMutation({
    mutationFn: () => {
      const fd = new FormData();
      fd.append("file", file as File);
      if (name.trim()) fd.append("name", name.trim());
      return api.post(`${VA}/templates/import`, fd).then((r) => r.data);
    },
    onSuccess: (d) => { qc.invalidateQueries({ queryKey: ["vendor-templates"] }); nav(`/third-parties/templates/${d.id}`); },
    onError: (e) => setErr(errText(e)),
  });
  return (
    <Modal open onClose={onClose} title="Import a questionnaire">
      <form className="flex flex-col gap-3" onSubmit={(e) => { e.preventDefault(); upload.mutate(); }}>
        <p className="text-label text-txt2">An XLSX or CSV with a question column (and optionally number and section columns).
          The header row is detected automatically. The template is imported as a draft for you to check.</p>
        <input type="file" accept=".xlsx,.csv" aria-label="Questionnaire file" onChange={(e) => setFile(e.target.files?.[0] ?? null)} />
        <label className="flex flex-col gap-1 text-sm font-medium">Name (optional)
          <input value={name} onChange={(e) => setName(e.target.value)} className={inputCls} maxLength={200} placeholder="the file name" /></label>
        {err && <p role="alert" className="text-label text-bad">{err}</p>}
        <div className="flex justify-end gap-2">
          <button type="button" className="btn" onClick={onClose}>Cancel</button>
          <button type="submit" className="btn-primary" disabled={!file || upload.isPending}>{upload.isPending ? "Importing…" : "Import"}</button>
        </div>
      </form>
    </Modal>
  );
}

function FromAuditModal({ onClose }: { onClose: () => void }) {
  const nav = useNavigate();
  const qc = useQueryClient();
  const audits = useQuery({ queryKey: ["templates"], queryFn: () => get<AuditTemplate[]>("/templates") });
  const [pick, setPick] = useState("");
  const [err, setErr] = useState("");
  const copy = useMutation({
    mutationFn: () => api.post(`${VA}/templates/from-audit/${pick}`).then((r) => r.data),
    onSuccess: (d) => { qc.invalidateQueries({ queryKey: ["vendor-templates"] }); nav(`/third-parties/templates/${d.id}`); },
    onError: (e) => setErr(errText(e)),
  });
  return (
    <Modal open onClose={onClose} title="Copy an audit template">
      <div className="flex flex-col gap-3">
        <p className="text-label text-txt2">Reuse a bank's questionnaire as a vendor questionnaire. The questions are copied; later
          changes to either side do not affect the other.</p>
        {audits.isLoading ? <Loading /> : (audits.data ?? []).length === 0 ? (
          <p className="text-sm text-txt3">No audit templates in this organisation yet.</p>) : (
          <select aria-label="Audit template" value={pick} onChange={(e) => setPick(e.target.value)} className={inputCls}>
            <option value="">Choose…</option>
            {(audits.data ?? []).map((t) => <option key={t.id} value={t.id}>{t.bank_name} — {t.title} ({t.version_label})</option>)}
          </select>)}
        {err && <p role="alert" className="text-label text-bad">{err}</p>}
        <div className="flex justify-end gap-2">
          <button type="button" className="btn" onClick={onClose}>Cancel</button>
          <button type="button" className="btn-primary" disabled={!pick || copy.isPending} onClick={() => copy.mutate()}>Copy</button>
        </div>
      </div>
    </Modal>
  );
}

import { useState } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router-dom";
import { Plus } from "lucide-react";
import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, errText, get } from "../../../lib/api";
import { useCan } from "../../../lib/auth";
import { DataTable, Column } from "../../../components/DataTable";
import { Drawer, inputCls, Loading, Modal, Pill } from "../../../lib/ui";
import {
  Activity, ActivityDetail, DPIA_STATUS_LABEL, DPIA_STATUS_TONE, OUR_ROLES, PA_STATUSES, REGIME_LABEL, REGIMES,
  Regime, TP_ROLE_LABEL, TP_ROLES, fmtDate, roleLabel,
} from "../../../lib/privacy";
import { LookupSelect, OwnerSelect } from "../Registers";
import { ChipPicker, DueCell, ErrorNote, Facts, Field, RegimePill, ReportMenu } from "./shared";

type Named = { id: string; name: string };
type Form = {
  name: string; purpose: string; description: string; regime: Regime; our_role: string; legal_basis: string;
  data_subject_categories: string[]; personal_data_categories: string[];
  special_category_data: boolean; children_data: boolean; sources: string; recipients_note: string;
  cross_border_transfer: boolean; transfer_countries: string; transfer_mechanism: string;
  retention_period: string; security_measures: string; owner_person_id: string; status: string;
  dpia_required: string; next_review_at: string;
};

function toForm(a?: Partial<Activity>): Form {
  const s = (v: unknown) => (v == null ? "" : String(v));
  return {
    name: s(a?.name), purpose: s(a?.purpose), description: s(a?.description), regime: a?.regime ?? "GDPR",
    our_role: a?.our_role ?? "CONTROLLER", legal_basis: s(a?.legal_basis),
    data_subject_categories: a?.data_subject_categories ?? [], personal_data_categories: a?.personal_data_categories ?? [],
    special_category_data: !!a?.special_category_data, children_data: !!a?.children_data,
    sources: s(a?.sources), recipients_note: s(a?.recipients_note),
    cross_border_transfer: !!a?.cross_border_transfer, transfer_countries: (a?.transfer_countries ?? []).join(", "),
    transfer_mechanism: s(a?.transfer_mechanism), retention_period: s(a?.retention_period),
    security_measures: s(a?.security_measures), owner_person_id: s(a?.owner_person_id), status: a?.status ?? "DRAFT",
    dpia_required: a?.dpia_required ?? "UNKNOWN", next_review_at: fmtDate(a?.next_review_at).replace("—", ""),
  };
}

function fromForm(f: Form) {
  const n = (v: string) => (v.trim() === "" ? null : v.trim());
  return {
    ...f, name: f.name.trim(), purpose: f.purpose.trim(), description: n(f.description), legal_basis: n(f.legal_basis),
    sources: n(f.sources), recipients_note: n(f.recipients_note), transfer_mechanism: n(f.transfer_mechanism),
    transfer_countries: f.transfer_countries.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean),
    retention_period: n(f.retention_period), security_measures: n(f.security_measures),
    owner_person_id: n(f.owner_person_id), next_review_at: n(f.next_review_at),
  };
}

function ActivityFields({ f, set }: { f: Form; set: (patch: Partial<Form>) => void }) {
  const box = (k: "special_category_data" | "children_data" | "cross_border_transfer", label: string) => (
    <label className="flex items-center gap-2 text-sm">
      <input type="checkbox" checked={f[k]} onChange={(e) => set({ [k]: e.target.checked } as Partial<Form>)} /> {label}
    </label>
  );
  return (
    <div className="grid grid-cols-2 gap-3">
      <Field label="Name" wide><input value={f.name} onChange={(e) => set({ name: e.target.value })} className={inputCls + " mt-1"} required /></Field>
      <Field label="Purpose" wide><textarea rows={2} value={f.purpose} onChange={(e) => set({ purpose: e.target.value })} className={inputCls + " mt-1"} required /></Field>
      <Field label="Regime">
        <select value={f.regime} onChange={(e) => set({ regime: e.target.value as Regime })} className={inputCls + " mt-1"}>
          {REGIMES.map((r) => <option key={r} value={r}>{REGIME_LABEL[r]}</option>)}
        </select>
      </Field>
      <Field label="Our role">
        <select value={f.our_role} onChange={(e) => set({ our_role: e.target.value })} className={inputCls + " mt-1"}>
          {OUR_ROLES.map((r) => <option key={r} value={r}>{roleLabel(r, f.regime)}</option>)}
        </select>
      </Field>
      <Field label="Legal basis" wide><LookupSelect kind="privacy_legal_basis" value={f.legal_basis} onChange={(v) => set({ legal_basis: v })} /></Field>
      <Field label="Data subjects"><ChipPicker kind="data_subject_category" label="Add data subject category"
        value={f.data_subject_categories} onChange={(v) => set({ data_subject_categories: v })} /></Field>
      <Field label="Personal data"><ChipPicker kind="personal_data_category" label="Add personal data category"
        value={f.personal_data_categories} onChange={(v) => set({ personal_data_categories: v })} /></Field>
      <div className="col-span-2 flex flex-wrap gap-4">
        {box("special_category_data", "Special-category / sensitive data")}{box("children_data", "Children's data")}
        {box("cross_border_transfer", "Cross-border transfer")}
      </div>
      {f.cross_border_transfer && (
        <>
          <Field label="Countries (ISO codes)"><input value={f.transfer_countries} placeholder="US, SG"
            onChange={(e) => set({ transfer_countries: e.target.value })} className={inputCls + " mt-1"} /></Field>
          <Field label="Transfer mechanism"><LookupSelect kind="transfer_mechanism" value={f.transfer_mechanism}
            onChange={(v) => set({ transfer_mechanism: v })} /></Field>
        </>
      )}
      <Field label="Sources"><input value={f.sources} onChange={(e) => set({ sources: e.target.value })} className={inputCls + " mt-1"} /></Field>
      <Field label="Retention"><input value={f.retention_period} onChange={(e) => set({ retention_period: e.target.value })} className={inputCls + " mt-1"} /></Field>
      <Field label="Recipients" wide><input value={f.recipients_note} onChange={(e) => set({ recipients_note: e.target.value })} className={inputCls + " mt-1"} /></Field>
      <Field label="Security measures" wide><textarea rows={2} value={f.security_measures}
        onChange={(e) => set({ security_measures: e.target.value })} className={inputCls + " mt-1"} /></Field>
      <Field label="Owner"><OwnerSelect value={f.owner_person_id} onChange={(v) => set({ owner_person_id: v })} label="Owner" /></Field>
      <Field label="Status">
        <select value={f.status} onChange={(e) => set({ status: e.target.value })} className={inputCls + " mt-1"}>
          {PA_STATUSES.map((s) => <option key={s} value={s}>{s[0] + s.slice(1).toLowerCase()}</option>)}
        </select>
      </Field>
      <Field label="DPIA required?">
        <select value={f.dpia_required} onChange={(e) => set({ dpia_required: e.target.value })} className={inputCls + " mt-1"}>
          <option value="UNKNOWN">Not assessed</option><option value="YES">Yes</option><option value="NO">No</option>
        </select>
      </Field>
      <Field label="Next review"><input type="date" value={f.next_review_at} onChange={(e) => set({ next_review_at: e.target.value })}
        className={inputCls + " mt-1"} /></Field>
    </div>
  );
}

function NewActivityModal({ onClose }: { onClose: () => void }) {
  const qc = useQueryClient();
  const nav = useNavigate();
  const [f, setF] = useState<Form>(toForm());
  const [err, setErr] = useState("");
  const m = useMutation({
    mutationFn: () => api.post<{ id: string }>("/privacy/processing-activities", fromForm(f)).then((r) => r.data),
    onSuccess: (r) => { qc.invalidateQueries({ queryKey: ["privacy"] }); onClose(); nav(`/data/processing/view/${r.id}`); },
    onError: (e) => setErr(errText(e)),
  });
  return (
    <Modal open onClose={onClose} title="New processing activity" size="lg">
      <form onSubmit={(e) => { e.preventDefault(); m.mutate(); }} className="flex flex-col gap-4">
        <ActivityFields f={f} set={(p) => setF((x) => ({ ...x, ...p }))} />
        <ErrorNote msg={err} />
        <div className="flex justify-end gap-2">
          <button type="button" onClick={onClose} className="btn">Cancel</button>
          <button type="submit" disabled={m.isPending} className="btn btn-primary">{m.isPending ? "Saving…" : "Create"}</button>
        </div>
      </form>
    </Modal>
  );
}

function LinksEditor({ a }: { a: ActivityDetail }) {
  const qc = useQueryClient();
  const items = useQuery({ queryKey: ["data-items", ""], queryFn: () => get<Named[]>("/data-items") });
  const vendors = useQuery({ queryKey: ["third-parties"], queryFn: () => get<Named[]>("/third-parties") });
  const [err, setErr] = useState("");
  const done = () => { qc.invalidateQueries({ queryKey: ["privacy"] }); };
  const setItems = useMutation({
    mutationFn: (ids: string[]) => api.put(`/privacy/processing-activities/${a.id}/data-items`, { data_item_ids: ids }),
    onSuccess: done, onError: (e) => setErr(errText(e)),
  });
  const setVendors = useMutation({
    mutationFn: (links: { third_party_id: string; role: string }[]) =>
      api.put(`/privacy/processing-activities/${a.id}/third-parties`, { links }),
    onSuccess: done, onError: (e) => setErr(errText(e)),
  });
  const itemIds = a.data_items.map((d) => d.id);
  const links = a.third_parties.map((t) => ({ third_party_id: t.id, role: t.role }));
  const freeItems = (items.data ?? []).filter((d) => !itemIds.includes(d.id));
  const freeVendors = (vendors.data ?? []).filter((v) => !links.some((l) => l.third_party_id === v.id));
  return (
    <div className="flex flex-col gap-3">
      <div>
        <div className="eyebrow mb-1">Data items</div>
        {a.data_items.map((d) => (
          <div key={d.id} className="flex items-center gap-2 border-t border-bd py-1.5 text-sm first:border-t-0">
            <span className="flex-1">{d.name}</span><Pill tone="na">{d.classification.toLowerCase()}</Pill>
            <button className="text-caption text-bad" onClick={() => setItems.mutate(itemIds.filter((x) => x !== d.id))}>Remove</button>
          </div>
        ))}
        <select value="" aria-label="Link a data item" className={inputCls + " mt-1"}
          onChange={(e) => e.target.value && setItems.mutate([...itemIds, e.target.value])}>
          <option value="">Link a data item…</option>
          {freeItems.map((d) => <option key={d.id} value={d.id}>{d.name}</option>)}
        </select>
      </div>
      <div>
        <div className="eyebrow mb-1">Vendors &amp; recipients</div>
        {a.third_parties.map((t) => (
          <div key={t.id} className="flex items-center gap-2 border-t border-bd py-1.5 text-sm first:border-t-0">
            <span className="flex-1">{t.name}</span>
            <select value={t.role} aria-label={`Role of ${t.name}`} className="rounded-md border border-bd px-2 py-1 text-caption"
              onChange={(e) => setVendors.mutate(links.map((l) => l.third_party_id === t.id ? { ...l, role: e.target.value } : l))}>
              {TP_ROLES.map((r) => <option key={r} value={r}>{TP_ROLE_LABEL[r]}</option>)}
            </select>
            <button className="text-caption text-bad" onClick={() => setVendors.mutate(links.filter((l) => l.third_party_id !== t.id))}>Remove</button>
          </div>
        ))}
        <select value="" aria-label="Link a vendor" className={inputCls + " mt-1"}
          onChange={(e) => e.target.value && setVendors.mutate([...links, { third_party_id: e.target.value, role: "PROCESSOR" }])}>
          <option value="">Link a vendor…</option>
          {freeVendors.map((v) => <option key={v.id} value={v.id}>{v.name}</option>)}
        </select>
      </div>
      <ErrorNote msg={err} />
    </div>
  );
}

function ActivityDrawer({ id, onClose }: { id: string; onClose: () => void }) {
  const can = useCan();
  const qc = useQueryClient();
  const { data: a, isLoading, error } = useQuery({ queryKey: ["privacy", "activity", id],
    queryFn: () => get<ActivityDetail>(`/privacy/processing-activities/${id}`) });
  const [editing, setEditing] = useState<Form | null>(null);
  const [err, setErr] = useState("");
  const save = useMutation({
    mutationFn: (f: Form) => api.patch(`/privacy/processing-activities/${id}`, fromForm(f)),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ["privacy"] }); setEditing(null); setErr(""); },
    onError: (e) => setErr(errText(e)),
  });
  const del = useMutation({
    mutationFn: () => api.delete(`/privacy/processing-activities/${id}`),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ["privacy"] }); onClose(); },
    onError: (e) => setErr(errText(e)),
  });
  return (
    <Drawer open onClose={onClose} title={a?.name ?? "Processing activity"} sub={a?.reference}>
      {isLoading ? <Loading /> : error || !a ? <ErrorNote msg={errText(error, "Not found.")} /> : editing ? (
        <form onSubmit={(e) => { e.preventDefault(); save.mutate(editing); }} className="flex flex-col gap-4">
          <ActivityFields f={editing} set={(p) => setEditing((x) => ({ ...x!, ...p }))} />
          <ErrorNote msg={err} />
          <div className="flex justify-end gap-2">
            <button type="button" onClick={() => setEditing(null)} className="btn">Cancel</button>
            <button type="submit" disabled={save.isPending} className="btn btn-primary">Save</button>
          </div>
        </form>
      ) : (
        <>
          <div className="flex flex-wrap items-center gap-2">
            <RegimePill regime={a.regime} /><Pill tone={a.status.toLowerCase()}>{a.status.toLowerCase()}</Pill>
            <div className="ml-auto flex gap-2">
              {can("privacy", "edit") && <button className="btn" onClick={() => setEditing(toForm(a))}>Edit</button>}
              {can("privacy", "delete") && <button className="btn text-bad" onClick={() => {
                if (confirm(`Delete ${a.reference}? DPIAs and requests that point at it are kept.`)) del.mutate();
              }}>Delete</button>}
            </div>
          </div>
          <ErrorNote msg={err} />
          <Facts rows={[
            ["Purpose", a.purpose], ["Our role", roleLabel(a.our_role, a.regime)], ["Legal basis", a.legal_basis],
            ["Data subjects", a.data_subject_categories.join(", ") || "—"],
            ["Personal data", a.personal_data_categories.join(", ") || "—"],
            ["Sensitive / children", `${a.special_category_data ? "sensitive" : "no sensitive"} · ${a.children_data ? "children" : "no children"}`],
            ["Cross-border", a.cross_border_transfer ? `${a.transfer_countries.join(", ")} · ${a.transfer_mechanism ?? "no mechanism"}` : "No"],
            ["Sources", a.sources], ["Recipients", a.recipients_note], ["Retention", a.retention_period],
            ["Security measures", a.security_measures], ["Owner", a.owner_name],
            ["DPIA required", a.dpia_required === "UNKNOWN" ? "Not assessed" : a.dpia_required.toLowerCase()],
            ["Next review", fmtDate(a.next_review_at)],
          ]} />
          {can("privacy", "edit") ? <LinksEditor a={a} /> : (
            <Facts rows={[["Data items", a.data_items.map((d) => d.name).join(", ") || "—"],
              ["Vendors", a.third_parties.map((t) => `${t.name} (${TP_ROLE_LABEL[t.role]})`).join(", ") || "—"]]} />
          )}
          <div>
            <div className="eyebrow mb-1">DPIAs</div>
            {a.dpias.length === 0 && <div className="text-label text-txt3">None yet.</div>}
            {a.dpias.map((d) => (
              <Link key={d.id} to={`/data/dpias/${d.id}`} className="flex items-center gap-2 border-t border-bd py-1.5 text-sm first:border-t-0 hover:text-accent">
                <span className="font-mono text-caption">{d.reference} v{d.version}</span><span className="flex-1 truncate">{d.title}</span>
                <Pill tone={DPIA_STATUS_TONE[d.status as keyof typeof DPIA_STATUS_TONE]}>{DPIA_STATUS_LABEL[d.status as keyof typeof DPIA_STATUS_LABEL]}</Pill>
              </Link>
            ))}
          </div>
          <div>
            <div className="eyebrow mb-1">Open rights requests</div>
            {a.rights_requests.length === 0 && <div className="text-label text-txt3">None.</div>}
            {a.rights_requests.map((r) => (
              <Link key={r.id} to={`/data/requests/view/${r.id}`} className="flex items-center gap-2 border-t border-bd py-1.5 text-sm first:border-t-0 hover:text-accent">
                <span className="font-mono text-caption">{r.reference}</span><span className="flex-1 truncate">{r.request_type}</span>
                <DueCell r={{ ...r, closed_on_time: null }} />
              </Link>
            ))}
          </div>
        </>
      )}
    </Drawer>
  );
}

export default function ProcessingActivities() {
  const can = useCan();
  const nav = useNavigate();
  const { id } = useParams();
  const [params, setParams] = useSearchParams();
  const [q, setQ] = useState("");
  const [adding, setAdding] = useState(false);
  const regime = params.get("regime") ?? "";
  const status = params.get("status") ?? "";
  const dataItem = params.get("data_item_id") ?? "";
  const qs = new URLSearchParams({ ...(q ? { q } : {}), ...(regime ? { regime } : {}), ...(status ? { status } : {}),
    ...(dataItem ? { data_item_id: dataItem } : {}) }).toString();
  const { data, isLoading } = useQuery({ queryKey: ["privacy", "activities", qs], placeholderData: keepPreviousData,
    queryFn: () => get<Activity[]>(`/privacy/processing-activities?${qs}`) });
  const setFilter = (k: string, v: string) => {
    const next = new URLSearchParams(params);
    if (v) next.set(k, v); else next.delete(k);
    setParams(next, { replace: true });
  };
  const columns: Column<Activity>[] = [
    { key: "ref", label: "Ref", sortValue: (a) => a.reference, render: (a) => <span className="font-mono text-caption">{a.reference}</span> },
    { key: "name", label: "Activity", sortValue: (a) => a.name.toLowerCase(), render: (a) => <span className="font-medium">{a.name}</span> },
    { key: "regime", label: "Regime", sortValue: (a) => a.regime, render: (a) => <RegimePill regime={a.regime} /> },
    { key: "role", label: "Our role", sortValue: (a) => a.our_role, render: (a) => <span className="text-txt2">{roleLabel(a.our_role, a.regime)}</span> },
    { key: "basis", label: "Legal basis", sortValue: (a) => a.legal_basis, render: (a) => <span className="text-txt2">{a.legal_basis ?? "—"}</span> },
    { key: "items", label: "Data items", sortValue: (a) => a.data_item_count, render: (a) => <span className="tnum">{a.data_item_count}</span> },
    { key: "vendors", label: "Vendors", sortValue: (a) => a.third_party_count, render: (a) => <span className="tnum">{a.third_party_count}</span> },
    { key: "xb", label: "Transfer", sortValue: (a) => (a.cross_border_transfer ? 1 : 0),
      render: (a) => a.cross_border_transfer ? <Pill tone="warn">{a.transfer_countries.join(", ") || "yes"}</Pill> : <span className="text-txt3">—</span> },
    { key: "status", label: "Status", sortValue: (a) => a.status, render: (a) => <Pill tone={a.status.toLowerCase()}>{a.status.toLowerCase()}</Pill> },
  ];
  return (
    <>
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <select value={regime} onChange={(e) => setFilter("regime", e.target.value)} aria-label="Filter by regime"
          className="rounded-md border border-bd bg-paper px-2.5 py-1.5 text-sm">
          <option value="">All regimes</option>{REGIMES.map((r) => <option key={r} value={r}>{REGIME_LABEL[r]}</option>)}
        </select>
        <select value={status} onChange={(e) => setFilter("status", e.target.value)} aria-label="Filter by status"
          className="rounded-md border border-bd bg-paper px-2.5 py-1.5 text-sm">
          <option value="">Any status</option>{PA_STATUSES.map((s) => <option key={s} value={s}>{s[0] + s.slice(1).toLowerCase()}</option>)}
        </select>
        {dataItem && <button className="btn" onClick={() => setFilter("data_item_id", "")}>Clear data item filter ✕</button>}
        <div className="ml-auto flex gap-2">
          <ReportMenu base="/privacy/processing-activities/report" label="RoPA export" filename="ropa" />
          {can("privacy", "add") && <button className="btn btn-primary" onClick={() => setAdding(true)}>
            <Plus size={15} strokeWidth={2.4} /> New activity</button>}
        </div>
      </div>
      {isLoading ? <Loading /> : (data ?? []).length === 0 && !q && !regime && !status && !dataItem ? (
        <div className="rounded-xl border border-dashed border-bd bg-paper p-10 text-center text-sm text-txt2">
          No processing activities yet. Your Record of Processing Activities lists why you use personal data, on what legal
          basis, and who else sees it.
        </div>
      ) : (
        <DataTable rows={data ?? []} getId={(a) => a.id} columns={columns} onSearch={setQ}
          searchPlaceholder="Search activities…" onRowClick={(a) => nav(`/data/processing/view/${a.id}?${params}`)}
          noMatchMessage="No processing activities match." />
      )}
      {adding && <NewActivityModal onClose={() => setAdding(false)} />}
      {id && <ActivityDrawer id={id} onClose={() => nav(`/data/processing?${params}`)} />}
    </>
  );
}

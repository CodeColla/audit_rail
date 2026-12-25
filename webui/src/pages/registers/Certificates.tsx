import { FormEvent, ReactNode, useEffect, useMemo, useRef, useState } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router-dom";
import { ChevronDown, Download, Plus, RefreshCw, Unlink } from "lucide-react";
import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, blobErrText, downloadFile, errText, get } from "../../lib/api";
import { useCan } from "../../lib/auth";
import { AttachmentLink } from "../../components/AttachmentLink";
import { DataTable, Column } from "../../components/DataTable";
import { Card, cn, Drawer, inputCls, Loading, Modal, PageHead, Pill } from "../../lib/ui";
import {
  BADGE_LABEL, BADGE_TONE, BADGES, CertBadge, CertKind, Certificate, CertificateDetail,
  CertSummary, ChainLink, KIND_LABEL, KINDS, daysLeftText, fmtDate,
} from "../../lib/certificates";
import { OwnerSelect } from "./Registers";

type Named = { id: string; name: string };
type DataItemRow = Named & { classification: string };

const TABS: { kind: CertKind | ""; label: string }[] = [
  { kind: "", label: "All" },
  { kind: "TLS_CERTIFICATE", label: "TLS certificates" },
  { kind: "SOFTWARE_LICENSE", label: "Software licences" },
  { kind: "SUBSCRIPTION", label: "Subscriptions" },
];

const STRIP: { badge: CertBadge; label: string }[] = [
  { badge: "expired", label: "Expired" },
  { badge: "expiring_30", label: "≤30 days" },
  { badge: "expiring_60", label: "≤60 days" },
  { badge: "expiring_90", label: "≤90 days" },
  { badge: "valid", label: "Valid" },
  { badge: "renewed", label: "Renewed" },
];

const STRIP_TEXT: Record<string, string> = { bad: "text-bad", warn: "text-warn", ok: "text-ok", na: "text-txt2" };

function useVendors(enabled: boolean) {
  return useQuery({ queryKey: ["third-parties"], queryFn: () => get<Named[]>("/third-parties"), enabled });
}
function useAssets(enabled: boolean) {
  return useQuery({ queryKey: ["assets", ""], queryFn: () => get<Named[]>("/assets"), enabled });
}
function useDataItems(enabled: boolean) {
  return useQuery({ queryKey: ["data-items", ""], queryFn: () => get<DataItemRow[]>("/data-items"), enabled });
}

function BadgePill({ badge }: { badge: CertBadge }) {
  return <Pill tone={BADGE_TONE[badge]}>{BADGE_LABEL[badge]}</Pill>;
}

// ─────────────────────────────────────────────────────────── expiry report menu
function ExpiryReportMenu({ kind }: { kind: CertKind | "" }) {
  const [open, setOpen] = useState(false);
  const [win, setWin] = useState("30");
  const [busy, setBusy] = useState("");
  const [err, setErr] = useState("");
  const box = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent) => { if (box.current && !box.current.contains(e.target as Node)) setOpen(false); };
    document.addEventListener("mousedown", onDown);
    return () => document.removeEventListener("mousedown", onDown);
  }, [open]);

  async function go(fmt: "csv" | "pdf") {
    setBusy(fmt); setErr("");
    const qs = new URLSearchParams({ window: win, ...(kind ? { kind } : {}) });
    try {
      await downloadFile(`/certificates/report.${fmt}?${qs}`, `certificate-expiry.${fmt}`);
      setOpen(false);
    } catch (e) {
      setErr(await blobErrText(e, "Could not build the report."));
    } finally {
      setBusy("");
    }
  }

  return (
    <div ref={box} className="relative">
      <button onClick={() => setOpen((o) => !o)} className="btn" aria-haspopup="menu" aria-expanded={open}>
        <Download size={15} strokeWidth={2} /> Expiry report <ChevronDown size={14} />
      </button>
      {open && (
        <div role="menu" className="absolute right-0 top-full z-30 mt-1.5 w-64 rounded-xl border border-bd bg-paper p-3 shadow-drawer">
          <label className="text-label text-txt2">Window
            <select value={win} onChange={(e) => setWin(e.target.value)} className={inputCls + " mt-1"}
              aria-label="Report window">
              <option value="30">Expired or expiring within 30 days</option>
              <option value="60">Expired or expiring within 60 days</option>
              <option value="90">Expired or expiring within 90 days</option>
              <option value="all">Every record</option>
            </select>
          </label>
          {kind && <p className="mt-1.5 text-caption text-txt3">Only {KIND_LABEL[kind].toLowerCase()}s (the current tab).</p>}
          <div className="mt-3 flex gap-2">
            <button onClick={() => go("csv")} disabled={!!busy} className="btn flex-1 justify-center">
              {busy === "csv" ? "…" : "CSV"}</button>
            <button onClick={() => go("pdf")} disabled={!!busy} className="btn flex-1 justify-center">
              {busy === "pdf" ? "…" : "PDF"}</button>
          </div>
          {err && <div className="mt-2 rounded-md bg-bad-bg px-2.5 py-1.5 text-caption text-bad">{err}</div>}
        </div>
      )}
    </div>
  );
}

// ─────────────────────────────────────────────────────────── create / edit
type FormState = Record<string, string> & { auto_renew: string };

function toForm(c?: Partial<Certificate>): FormState {
  const s = (v: unknown) => (v == null ? "" : String(v));
  return {
    name: s(c?.name), kind: c?.kind ?? "TLS_CERTIFICATE", issuer_vendor: s(c?.issuer_vendor),
    vendor_third_party_id: s(c?.vendor_third_party_id), version: s(c?.version),
    reference: s(c?.reference), common_name: s(c?.common_name),
    subject_alt_names: (c?.subject_alt_names ?? []).join("\n"), seats: s(c?.seats),
    start_date: fmtDate(c?.start_date).replace("—", ""), expiry_date: fmtDate(c?.expiry_date).replace("—", ""),
    renewal_owner_person_id: s(c?.renewal_owner_person_id), lifecycle_status: c?.lifecycle_status ?? "ACTIVE",
    auto_renew: c?.auto_renew ? "1" : "", cost_amount: s(c?.cost_amount), cost_currency: s(c?.cost_currency),
    notes: s(c?.notes),
  };
}

function fromForm(f: FormState) {
  const n = (v: string) => (v.trim() === "" ? null : v.trim());
  return {
    name: f.name.trim(), kind: f.kind, issuer_vendor: n(f.issuer_vendor),
    vendor_third_party_id: n(f.vendor_third_party_id), version: n(f.version), reference: n(f.reference),
    common_name: n(f.common_name),
    subject_alt_names: f.subject_alt_names.split(/[\n,]/).map((x) => x.trim()).filter(Boolean),
    seats: f.seats.trim() === "" ? null : Number(f.seats),
    start_date: n(f.start_date), expiry_date: n(f.expiry_date),
    renewal_owner_person_id: n(f.renewal_owner_person_id),
    auto_renew: !!f.auto_renew, cost_amount: n(f.cost_amount), cost_currency: n(f.cost_currency),
    notes: n(f.notes),
  };
}

function CertFields({ f, set, showStatus }: {
  f: FormState; set: (k: string) => (v: string) => void; showStatus?: boolean;
}) {
  const can = useCan();
  const vendors = useVendors(can("third_parties", "view"));
  const isTls = f.kind === "TLS_CERTIFICATE";
  const input = (k: string, label: string, props: Record<string, unknown> = {}) => (
    <label className="text-sm font-medium">{label}
      <input value={f[k]} onChange={(e) => set(k)(e.target.value)} className={inputCls + " mt-1"} {...props} />
    </label>
  );
  return (
    <>
      {input("name", "Name *", { required: true, placeholder: isTls ? "portal.example.com TLS" : "Microsoft 365 E3" })}
      <div className="grid grid-cols-2 gap-3">
        <label className="text-sm font-medium">Type *
          <select value={f.kind} onChange={(e) => set("kind")(e.target.value)} className={inputCls + " mt-1"}>
            {KINDS.map((k) => <option key={k} value={k}>{KIND_LABEL[k]}</option>)}</select></label>
        {input("issuer_vendor", isTls ? "Issuer (CA)" : "Vendor", { placeholder: isTls ? "Sectigo" : "Microsoft" })}
      </div>
      <div className="grid grid-cols-2 gap-3">
        {input("version", "Version / plan", { placeholder: isTls ? "TLS 1.3 · RSA 2048" : "E3" })}
        {input("reference", isTls ? "Serial number" : "Licence ID / contract no.",
          { placeholder: "Never paste a licence key or private key" })}
      </div>
      {isTls ? (
        <div className="grid grid-cols-2 gap-3">
          {input("common_name", "Common name", { placeholder: "portal.example.com" })}
          <label className="text-sm font-medium">Subject alternative names
            <textarea value={f.subject_alt_names} onChange={(e) => set("subject_alt_names")(e.target.value)}
              rows={2} className={inputCls + " mt-1"} placeholder="one per line or comma-separated" /></label>
        </div>
      ) : (
        <div className="grid grid-cols-2 gap-3">
          {input("seats", "Seats", { type: "number", min: 0 })}
          <div />
        </div>
      )}
      <div className="grid grid-cols-2 gap-3">
        {input("start_date", "Start date", { type: "date" })}
        {input("expiry_date", "Expiry date", { type: "date" })}
      </div>
      <p className="-mt-1.5 text-caption text-txt3">Leave the expiry empty for a perpetual licence.</p>
      <div className="grid grid-cols-2 gap-3">
        <label className="text-sm font-medium">Renewal owner
          <OwnerSelect value={f.renewal_owner_person_id} onChange={set("renewal_owner_person_id")} label="Renewal owner" /></label>
        <label className="text-sm font-medium">Vendor record
          <select value={f.vendor_third_party_id} onChange={(e) => set("vendor_third_party_id")(e.target.value)}
            className={inputCls + " mt-1"} aria-label="Vendor record">
            <option value="">— none —</option>
            {(vendors.data ?? []).map((v) => <option key={v.id} value={v.id}>{v.name}</option>)}
          </select></label>
      </div>
      <div className="grid grid-cols-3 gap-3">
        {input("cost_amount", "Cost", { type: "number", min: 0, step: "0.01" })}
        {input("cost_currency", "Currency", { placeholder: "INR", maxLength: 3 })}
        <label className="mt-6 flex items-center gap-2 text-sm font-medium">
          <input type="checkbox" checked={!!f.auto_renew} onChange={(e) => set("auto_renew")(e.target.checked ? "1" : "")} />
          Auto-renews</label>
      </div>
      {showStatus && (
        <label className="text-sm font-medium">Status
          <select value={f.lifecycle_status} onChange={(e) => set("lifecycle_status")(e.target.value)} className={inputCls + " mt-1"}>
            <option value="ACTIVE">Active</option>
            <option value="RETIRED">Retired — no longer in use, stop alerting</option>
          </select></label>
      )}
      <label className="text-sm font-medium">Notes
        <textarea value={f.notes} onChange={(e) => set("notes")(e.target.value)} rows={2} className={inputCls + " mt-1"} /></label>
    </>
  );
}

function PickMany({ label, rows, picked, onChange }: {
  label: string; rows: Named[]; picked: string[]; onChange: (ids: string[]) => void;
}) {
  if (!rows.length) return null;
  return (
    <fieldset className="text-sm">
      <legend className="font-medium">{label}</legend>
      <div className="mt-1 max-h-28 overflow-y-auto rounded-md border border-bd bg-canvas px-2.5 py-1.5">
        {rows.map((r) => (
          <label key={r.id} className="flex items-center gap-2 py-0.5 text-label">
            <input type="checkbox" checked={picked.includes(r.id)}
              onChange={(e) => onChange(e.target.checked ? [...picked, r.id] : picked.filter((x) => x !== r.id))} />
            {r.name}
          </label>))}
      </div>
    </fieldset>
  );
}

function CertFormModal({ cert, onClose, onSaved }: {
  cert?: CertificateDetail; onClose: () => void; onSaved?: (id: string) => void;
}) {
  const qc = useQueryClient();
  const can = useCan();
  const [f, setF] = useState<FormState>(() => toForm(cert));
  const [assetIds, setAssetIds] = useState<string[]>([]);
  const [dataIds, setDataIds] = useState<string[]>([]);
  const [err, setErr] = useState("");
  const assets = useAssets(!cert && can("assets", "view"));
  const dataItems = useDataItems(!cert && can("data", "view"));
  const set = (k: string) => (v: string) => setF((cur) => ({ ...cur, [k]: v }));
  const save = useMutation({
    mutationFn: async () => {
      const body = fromForm(f);
      if (cert) {
        const patch: Record<string, unknown> = { ...body };
        if (cert.lifecycle_status !== "RENEWED") patch.lifecycle_status = f.lifecycle_status;
        await api.patch(`/certificates/${cert.id}`, patch);
        return cert.id;
      }
      const r = await api.post<{ id: string }>("/certificates", { ...body, asset_ids: assetIds, data_item_ids: dataIds });
      return r.data.id;
    },
    onSuccess: (id) => { qc.invalidateQueries({ queryKey: ["certificates"] }); onSaved?.(id); onClose(); },
    onError: (e: any) => setErr(errText(e, "Could not save.")),
  });
  const submit = (e: FormEvent) => { e.preventDefault(); if (f.name.trim()) save.mutate(); };
  return (
    <Modal open onClose={onClose} title={cert ? `Edit ${cert.name}` : "Add certificate, licence or subscription"} size="lg">
      <form onSubmit={submit} className="flex flex-col gap-3">
        <CertFields f={f} set={set} showStatus={!!cert && cert.lifecycle_status !== "RENEWED"} />
        {!cert && (
          <div className="grid grid-cols-2 gap-3">
            <PickMany label="Supports these assets" rows={assets.data ?? []} picked={assetIds} onChange={setAssetIds} />
            <PickMany label="Protects this data" rows={dataItems.data ?? []} picked={dataIds} onChange={setDataIds} />
          </div>)}
        {err && <div className="rounded-md bg-bad-bg px-3 py-2 text-label text-bad">{err}</div>}
        <button disabled={!f.name.trim() || save.isPending} className="btn btn-primary justify-center disabled:opacity-50">
          {save.isPending ? "Saving…" : cert ? "Save changes" : "Add record"}</button>
      </form>
    </Modal>
  );
}

// ─────────────────────────────────────────────────────────── renew
function plusYear(iso: string | null): string {
  if (!iso) return "";
  const d = new Date(`${iso.slice(0, 10)}T00:00:00Z`);
  d.setUTCFullYear(d.getUTCFullYear() + 1);
  return d.toISOString().slice(0, 10);
}

function RenewModal({ cert, onClose, onRenewed }: {
  cert: CertificateDetail; onClose: () => void; onRenewed: (id: string) => void;
}) {
  const qc = useQueryClient();
  const [f, setF] = useState<FormState>(() => ({
    ...toForm(cert),
    start_date: cert.expiry_date ? cert.expiry_date.slice(0, 10) : new Date().toISOString().slice(0, 10),
    expiry_date: plusYear(cert.expiry_date),
  }));
  const [err, setErr] = useState("");
  const set = (k: string) => (v: string) => setF((cur) => ({ ...cur, [k]: v }));
  const renew = useMutation({
    mutationFn: () => {
      const body: Record<string, unknown> = fromForm(f);
      delete body.kind;            // a renewal keeps the type; RenewIn refuses the field
      return api.post<{ id: string }>(`/certificates/${cert.id}/renew`, body).then((r) => r.data.id);
    },
    onSuccess: (id) => { qc.invalidateQueries({ queryKey: ["certificates"] }); qc.invalidateQueries({ queryKey: ["certificate"] }); onRenewed(id); },
    onError: (e: any) => setErr(errText(e, "Could not renew.")),
  });
  return (
    <Modal open onClose={onClose} title={`Renew ${cert.name}`} size="lg">
      <form onSubmit={(e) => { e.preventDefault(); renew.mutate(); }} className="flex flex-col gap-3">
        <p className="text-label text-txt2">
          Creates the successor record, pre-filled from this one, with the same linked assets and data.
          This record is kept as history and marked <b>Renewed</b>. Its attachment and alerts stay with it.
        </p>
        <CertFields f={f} set={set} />
        {err && <div className="rounded-md bg-bad-bg px-3 py-2 text-label text-bad">{err}</div>}
        <button disabled={!f.name.trim() || renew.isPending} className="btn btn-primary justify-center disabled:opacity-50">
          {renew.isPending ? "Renewing…" : "Create renewal"}</button>
      </form>
    </Modal>
  );
}

// ─────────────────────────────────────────────────────────── drawer
function Row({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex items-start gap-2 border-t border-bd py-1.5 text-label first:border-t-0">
      <span className="w-36 shrink-0 text-txt3">{label}</span><span className="min-w-0 flex-1 break-words">{children}</span>
    </div>
  );
}

function ChainRow({ dir, c }: { dir: string; c: ChainLink }) {
  return (
    <Link to={`/certificates/view/${c.id}`}
      className="flex items-center gap-2 border-t border-bd py-1.5 text-label first:border-t-0 hover:text-accent">
      <span className="w-28 shrink-0 text-txt3">{dir}</span>
      <span className="min-w-0 flex-1 truncate font-medium">{c.name}{c.version ? ` · ${c.version}` : ""}</span>
      <span className="shrink-0 text-caption text-txt3">{fmtDate(c.expiry_date)}</span>
      <BadgePill badge={c.badge} />
    </Link>
  );
}

function LinksCard({ c }: { c: CertificateDetail }) {
  const can = useCan();
  const qc = useQueryClient();
  const editable = can("certificates", "edit");
  const assets = useAssets(editable && can("assets", "view"));
  const dataItems = useDataItems(editable && can("data", "view"));
  const [assetPick, setAssetPick] = useState("");
  const [dataPick, setDataPick] = useState("");
  const [err, setErr] = useState("");
  const refresh = () => { setErr(""); qc.invalidateQueries({ queryKey: ["certificate", c.id] }); qc.invalidateQueries({ queryKey: ["certificates"] }); };
  const act = useMutation({
    mutationFn: ({ method, path }: { method: "post" | "delete"; path: string }) => api[method](path),
    onSuccess: () => { setAssetPick(""); setDataPick(""); refresh(); },
    onError: (e: any) => setErr(errText(e, "Could not update the link.")),
  });
  const linkedA = new Set(c.assets.map((a) => a.id));
  const linkedD = new Set(c.data_items.map((d) => d.id));
  const freeA = (assets.data ?? []).filter((a) => !linkedA.has(a.id));
  const freeD = (dataItems.data ?? []).filter((d) => !linkedD.has(d.id));
  const unlink = (path: string) => editable && (
    <button onClick={() => act.mutate({ method: "delete", path })} aria-label="Unlink"
      className="shrink-0 text-txt3 hover:text-bad"><Unlink size={14} /></button>);

  return (
    <Card>
      <div className="eyebrow mb-2">Linked assets & data · {c.assets.length + c.data_items.length}</div>
      {c.assets.length + c.data_items.length === 0 && (
        <p className="text-label text-txt3">Not linked yet. Link the applications, systems or data this record supports.</p>)}
      <div className="flex flex-col">
        {c.assets.map((a) => (
          <div key={a.id} className="flex items-center gap-2 border-t border-bd py-1.5 text-label first:border-t-0">
            <span className="w-16 shrink-0 text-caption text-txt3">Asset</span>
            <Link to={`/assets/view/${a.id}`} className="min-w-0 flex-1 truncate font-medium hover:text-accent hover:underline">
              {a.name}</Link>
            {a.hostname && <span className="shrink-0 font-mono text-caption text-txt3">{a.hostname}</span>}
            {unlink(`/certificates/${c.id}/assets/${a.id}`)}
          </div>))}
        {c.data_items.map((d) => (
          <div key={d.id} className="flex items-center gap-2 border-t border-bd py-1.5 text-label first:border-t-0">
            <span className="w-16 shrink-0 text-caption text-txt3">Data</span>
            <Link to="/data" className="min-w-0 flex-1 truncate font-medium hover:text-accent hover:underline">
              {d.name}</Link>
            <Pill tone={{ PUBLIC: "na", INTERNAL: "info", CONFIDENTIAL: "warn", SECRET: "bad" }[d.classification] ?? "na"}>
              {d.classification.charAt(0) + d.classification.slice(1).toLowerCase()}</Pill>
            {unlink(`/certificates/${c.id}/data-items/${d.id}`)}
          </div>))}
      </div>
      {editable && (can("assets", "view") || can("data", "view")) && (
        <div className="mt-3 grid grid-cols-2 gap-2">
          {can("assets", "view") && (
            <div className="flex gap-1.5">
              <select value={assetPick} onChange={(e) => setAssetPick(e.target.value)} className={inputCls} aria-label="Asset to link">
                <option value="">Link asset…</option>
                {freeA.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}</select>
              <button disabled={!assetPick || act.isPending} className="btn disabled:opacity-50"
                onClick={() => act.mutate({ method: "post", path: `/certificates/${c.id}/assets/${assetPick}` })}>Link</button>
            </div>)}
          {can("data", "view") && (
            <div className="flex gap-1.5">
              <select value={dataPick} onChange={(e) => setDataPick(e.target.value)} className={inputCls} aria-label="Data item to link">
                <option value="">Link data item…</option>
                {freeD.map((d) => <option key={d.id} value={d.id}>{d.name}</option>)}</select>
              <button disabled={!dataPick || act.isPending} className="btn disabled:opacity-50"
                onClick={() => act.mutate({ method: "post", path: `/certificates/${c.id}/data-items/${dataPick}` })}>Link</button>
            </div>)}
        </div>)}
      {err && <div className="mt-2 rounded-md bg-bad-bg px-2.5 py-1.5 text-caption text-bad">{err}</div>}
    </Card>
  );
}

function AttachmentCard({ c }: { c: CertificateDetail }) {
  const can = useCan();
  const qc = useQueryClient();
  const [err, setErr] = useState("");
  const editable = can("certificates", "edit");
  const base = `/certificates/${c.id}/file`;
  const refresh = () => { setErr(""); qc.invalidateQueries({ queryKey: ["certificate", c.id] }); };
  const up = useMutation({
    mutationFn: (file: File) => { const fd = new FormData(); fd.append("file", file); return api.post(base, fd); },
    onSuccess: refresh, onError: (e: any) => setErr(errText(e, "Upload failed.")),
  });
  const rm = useMutation({ mutationFn: () => api.delete(base), onSuccess: refresh,
    onError: (e: any) => setErr(errText(e, "Could not remove.")) });
  const picker = (text: ReactNode, cls: string) => (
    <label className={cls}>
      {up.isPending ? "Uploading…" : text}
      <input type="file" className="hidden" data-testid="certificate-file-input"
        onChange={(e) => { const f = e.target.files?.[0]; e.target.value = ""; if (f) up.mutate(f); }} />
    </label>);
  return (
    <Card>
      <div className="mb-2 flex items-center justify-between">
        <div className="eyebrow">Attachment</div>
        {c.file && editable && (
          <div className="flex gap-3">
            {picker("Replace", "cursor-pointer text-label text-txt3 hover:text-accent")}
            <button onClick={() => rm.mutate()} className="text-label text-txt3 hover:text-bad">Remove</button>
          </div>)}
      </div>
      {c.file ? (
        <div className="flex items-center gap-3">
          <div className="min-w-0 flex-1">
            <AttachmentLink id={c.file.id} title={c.file.original_name} mimeType={c.file.mime_type} fileUrl={base} />
          </div>
          <button onClick={() => downloadFile(base, c.file!.original_name)} className="text-label text-txt3 hover:text-accent"
            aria-label="Download attachment"><Download size={15} /></button>
        </div>
      ) : editable ? picker(<><Plus size={15} strokeWidth={2.4} /> Attach the certificate, licence or contract</>,
        "flex cursor-pointer items-center justify-center gap-1 rounded-md border border-dashed border-bd py-5 text-label text-txt2 hover:border-accent hover:text-accent")
        : <p className="text-label text-txt3">No attachment.</p>}
      <p className="mt-2 text-caption text-txt3">Public certificates and contracts only — never a private key or licence key.</p>
      {err && <div className="mt-2 rounded-md bg-bad-bg px-2.5 py-1.5 text-caption text-bad">{err}</div>}
    </Card>
  );
}

const THRESHOLD_LABEL: Record<number, string> = { 90: "90-day alert", 60: "60-day alert", 30: "30-day alert", 0: "Expiry-day alert" };

function CertDrawer({ id, onClose, onOpen }: { id: string; onClose: () => void; onOpen: (id: string) => void }) {
  const can = useCan();
  const qc = useQueryClient();
  const [editing, setEditing] = useState(false);
  const [renewing, setRenewing] = useState(false);
  const [err, setErr] = useState("");
  const { data: c, isError } = useQuery({ queryKey: ["certificate", id], queryFn: () => get<CertificateDetail>(`/certificates/${id}`) });
  const del = useMutation({
    mutationFn: () => api.delete(`/certificates/${id}`),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ["certificates"] }); qc.invalidateQueries({ queryKey: ["certificate"] }); onClose(); },
    onError: (e: any) => setErr(errText(e, "Could not delete.")),
  });
  if (isError) return <Drawer open onClose={onClose} title="Not found"><p className="text-sm text-txt2">This record does not exist, or it belongs to another organisation.</p></Drawer>;
  if (!c) return <Drawer open onClose={onClose} title="Loading…"><div /></Drawer>;
  const isTls = c.kind === "TLS_CERTIFICATE";
  return (
    <Drawer open onClose={onClose} sub={KIND_LABEL[c.kind].toUpperCase()} title={c.name}>
      <div className="flex flex-wrap items-center gap-2">
        <BadgePill badge={c.badge} />
        {c.expiry_date && <span className="text-label text-txt2">Expires {fmtDate(c.expiry_date)} · {daysLeftText(c.days_left)}</span>}
        {c.auto_renew && <span className="rounded border border-bd bg-canvas px-2 py-0.5 text-caption text-txt2">Auto-renews</span>}
      </div>
      <Card>
        <div className="mb-2 flex items-center justify-between">
          <div className="eyebrow">Details</div>
          <div className="flex gap-3">
            {can("certificates", "edit") && <button onClick={() => setEditing(true)} className="text-label text-accent hover:underline">Edit</button>}
            {can("certificates", "delete") && (
              <button onClick={() => { if (confirm(`Delete "${c.name}"? This cannot be undone.`)) del.mutate(); }}
                className="text-label text-txt3 hover:text-bad">Delete</button>)}
          </div>
        </div>
        <div className="flex flex-col">
          <Row label={isTls ? "Issuer (CA)" : "Vendor"}>{c.issuer_vendor ?? "—"}</Row>
          {c.vendor_name && <Row label="Vendor record">
            <Link to={`/third-parties/view/${c.vendor_third_party_id}`} className="font-medium hover:text-accent hover:underline">{c.vendor_name}</Link></Row>}
          <Row label="Version / plan">{c.version ?? "—"}</Row>
          <Row label={isTls ? "Serial number" : "Licence ID / contract"}><span className="font-mono">{c.reference ?? "—"}</span></Row>
          {isTls && <Row label="Common name"><span className="font-mono">{c.common_name ?? "—"}</span></Row>}
          {isTls && c.subject_alt_names.length > 0 && <Row label="SANs"><span className="font-mono">{c.subject_alt_names.join(", ")}</span></Row>}
          {c.seats != null && <Row label="Seats">{c.seats}</Row>}
          <Row label="Start">{fmtDate(c.start_date)}</Row>
          <Row label="Expiry">{c.expiry_date ? fmtDate(c.expiry_date) : "Perpetual"}</Row>
          <Row label="Renewal owner">{c.renewal_owner_name ?? <span className="text-txt3">Unassigned — alerts go to the Super Admin</span>}</Row>
          {c.cost_amount != null && <Row label="Cost">{c.cost_amount} {c.cost_currency ?? ""}</Row>}
          {c.notes && <Row label="Notes"><span className="whitespace-pre-wrap">{c.notes}</span></Row>}
        </div>
        {err && <div className="mt-2 rounded-md bg-bad-bg px-2.5 py-1.5 text-caption text-bad">{err}</div>}
      </Card>
      <LinksCard c={c} />
      <AttachmentCard c={c} />
      <Card>
        <div className="mb-2 flex items-center justify-between">
          <div className="eyebrow">Renewal</div>
          {can("certificates", "edit") && c.lifecycle_status === "ACTIVE" && (
            <button onClick={() => setRenewing(true)} className="btn"><RefreshCw size={14} /> Renew</button>)}
        </div>
        {!c.renewed_by && c.renews.length === 0 && (
          <p className="text-label text-txt3">{c.lifecycle_status === "RETIRED" ? "Retired — not renewed." : "No renewals yet."}</p>)}
        <div className="flex flex-col">
          {c.renewed_by && <ChainRow dir="Renewed by →" c={c.renewed_by} />}
          {c.renews.map((p) => <ChainRow key={p.id} dir="Renews ←" c={p} />)}
        </div>
      </Card>
      <Card>
        <div className="eyebrow mb-2">Alerts sent</div>
        {c.alerts.length === 0 ? (
          <p className="text-label text-txt3">
            {c.lifecycle_status !== "ACTIVE" || !c.expiry_date ? "No alerts: only active records with an expiry date are watched."
              : "None yet. The renewal owner is told at 90, 60 and 30 days, and on the expiry date."}</p>
        ) : (
          <div className="flex flex-col">
            {c.alerts.map((a) => (
              <div key={`${a.expiry_date}-${a.threshold_days}`} className="flex items-center gap-2 border-t border-bd py-1.5 text-label first:border-t-0">
                <span className="flex-1">{THRESHOLD_LABEL[a.threshold_days] ?? `${a.threshold_days}-day alert`}</span>
                <span className="text-caption text-txt3">for {fmtDate(a.expiry_date)} · sent {fmtDate(a.notified_at)}</span>
              </div>))}
          </div>)}
      </Card>
      {editing && <CertFormModal cert={c} onClose={() => setEditing(false)}
        onSaved={() => qc.invalidateQueries({ queryKey: ["certificate", id] })} />}
      {renewing && <RenewModal cert={c} onClose={() => setRenewing(false)}
        onRenewed={(nid) => { setRenewing(false); onOpen(nid); }} />}
    </Drawer>
  );
}

// ─────────────────────────────────────────────────────────── page
export default function Certificates() {
  const can = useCan();
  const qc = useQueryClient();
  const nav = useNavigate();
  const { id: openId } = useParams();
  const [params] = useSearchParams();
  const [kind, setKind] = useState<CertKind | "">("");
  const [badge, setBadge] = useState<string>(params.get("badge") ?? "");
  const [owner, setOwner] = useState("");
  const [vendor, setVendor] = useState("");
  const [asset, setAsset] = useState(params.get("asset_id") ?? "");
  const [dataItem, setDataItem] = useState(params.get("data_item_id") ?? "");
  const [q, setQ] = useState("");
  const [adding, setAdding] = useState(false);
  const vendors = useVendors(can("third_parties", "view"));
  const assets = useAssets(can("assets", "view"));
  const people = useQuery({ queryKey: ["people"], queryFn: () => get<{ id: string; full_name: string }[]>("/people"),
    enabled: can("people", "view") });

  const qs = useMemo(() => {
    const p = new URLSearchParams();
    if (kind) p.set("kind", kind);
    if (badge) p.set("badge", badge);
    if (owner) p.set("owner_person_id", owner);
    if (vendor) p.set("vendor_id", vendor);
    if (asset) p.set("asset_id", asset);
    if (dataItem) p.set("data_item_id", dataItem);
    if (q) p.set("q", q);
    return p.toString();
  }, [kind, badge, owner, vendor, asset, dataItem, q]);
  const list = useQuery({ queryKey: ["certificates", "list", qs],
    queryFn: () => get<Certificate[]>(`/certificates${qs ? `?${qs}` : ""}`), placeholderData: keepPreviousData });
  const summary = useQuery({ queryKey: ["certificates", "summary", kind],
    queryFn: () => get<CertSummary>(`/certificates/summary${kind ? `?kind=${kind}` : ""}`) });
  const open = (next: string | null) => nav(next ? `/certificates/view/${next}` : "/certificates");

  const columns: Column<Certificate>[] = [
    { key: "name", label: "Name", sortValue: (c) => c.name.toLowerCase(),
      render: (c) => (
        <div className="min-w-0">
          <div className="font-medium">{c.name}</div>
          {c.common_name && <div className="truncate font-mono text-caption text-txt3">{c.common_name}</div>}
        </div>) },
    { key: "kind", label: "Type", sortValue: (c) => c.kind,
      render: (c) => <span className="text-txt2">{KIND_LABEL[c.kind]}</span> },
    { key: "issuer", label: "Issuer / vendor", sortValue: (c) => (c.issuer_vendor ?? c.vendor_name ?? "").toLowerCase(),
      render: (c) => <span className="text-txt2">{c.issuer_vendor ?? c.vendor_name ?? "—"}</span> },
    { key: "version", label: "Version", sortValue: (c) => c.version,
      render: (c) => <span className="text-txt2">{c.version ?? "—"}</span> },
    { key: "expiry", label: "Expiry", sortValue: (c) => c.expiry_date ?? "9999",
      render: (c) => (
        <div className="flex items-center gap-2 whitespace-nowrap">
          <span className="tnum text-txt2">{c.expiry_date ? fmtDate(c.expiry_date) : "—"}</span>
          <BadgePill badge={c.badge} />
        </div>) },
    { key: "owner", label: "Renewal owner", sortValue: (c) => c.renewal_owner_name,
      render: (c) => <span className="text-txt2">{c.renewal_owner_name ?? "—"}</span> },
    { key: "linked", label: "Linked", sortValue: (c) => c.linked_count,
      render: (c) => <span className="tnum text-txt2" title={`${c.asset_count} asset(s), ${c.data_item_count} data item(s)`}>{c.linked_count || "—"}</span> },
  ];
  const filtered = !!(badge || owner || vendor || asset || dataItem || q);
  const rows = list.data ?? [];
  const sel = (value: string, set: (v: string) => void, label: string, opts: { id: string; name: string }[]) => (
    <select value={value} onChange={(e) => set(e.target.value)} aria-label={label}
      className={cn(inputCls, "w-auto min-w-[9rem]", value && "border-accent")}>
      <option value="">{label}: any</option>
      {opts.map((o) => <option key={o.id} value={o.id}>{o.name}</option>)}
    </select>);

  return (
    <>
      <PageHead eyebrow="Program" title="Certificates & licences"
        lead="TLS certificates, software licences and subscriptions — who renews them, when they expire, and which systems and data depend on them."
        action={
          <div className="flex gap-2">
            <ExpiryReportMenu kind={kind} />
            {can("certificates", "add") && (
              <button onClick={() => setAdding(true)} className="btn btn-primary"><Plus size={15} strokeWidth={2.4} /> Add</button>)}
          </div>} />

      <div className="mb-5 grid grid-cols-3 gap-3 md:grid-cols-6" data-testid="certificate-summary">
        {STRIP.map((s) => {
          const tone = BADGE_TONE[s.badge];
          const active = badge === s.badge;
          return (
            <button key={s.badge} onClick={() => setBadge(active ? "" : s.badge)} aria-pressed={active}
              className={cn("card p-3 text-left transition-colors hover:border-accent", active && "border-accent ring-2 ring-accent/20")}>
              <div className="text-caption text-txt3">{s.label}</div>
              <div className={cn("mt-0.5 text-title font-semibold tnum", (summary.data?.[s.badge] ?? 0) > 0 ? STRIP_TEXT[tone] : "text-txt3")}>
                {summary.data ? summary.data[s.badge] : "–"}</div>
            </button>);
        })}
      </div>

      <div className="mb-4 flex gap-1 border-b border-bd">
        {TABS.map((tb) => (
          <button key={tb.label} onClick={() => setKind(tb.kind)}
            className={cn("-mb-px border-b-2 px-3.5 py-2.5 text-sm font-medium",
              kind === tb.kind ? "border-accent text-ink" : "border-transparent text-txt2")}>
            {tb.label}</button>))}
      </div>

      <div className="mb-3 flex flex-wrap items-center gap-2">
        <select value={badge} onChange={(e) => setBadge(e.target.value)} aria-label="Status"
          className={cn(inputCls, "w-auto min-w-[9rem]", badge && "border-accent")}>
          <option value="">Status: any</option>
          {BADGES.map((b) => <option key={b} value={b}>{BADGE_LABEL[b]}</option>)}
        </select>
        {can("people", "view") && sel(owner, setOwner, "Owner", (people.data ?? []).map((p) => ({ id: p.id, name: p.full_name })))}
        {can("third_parties", "view") && sel(vendor, setVendor, "Vendor", vendors.data ?? [])}
        {can("assets", "view") && sel(asset, setAsset, "Linked asset", assets.data ?? [])}
        {dataItem && (
          <span className="flex items-center gap-1.5 rounded-md border border-accent bg-paper px-2.5 py-1.5 text-label">
            Linked to one data item
            <button onClick={() => setDataItem("")} aria-label="Clear data item filter" className="text-txt3 hover:text-ink">✕</button>
          </span>)}
        {filtered && (
          <button onClick={() => { setBadge(""); setOwner(""); setVendor(""); setAsset(""); setDataItem(""); }}
            className="text-label text-txt3 hover:text-accent">Clear filters</button>)}
      </div>

      {list.isLoading ? <Loading /> : rows.length === 0 && !filtered && !kind ? (
        <div className="rounded-xl border border-dashed border-bd bg-paper p-10 text-center text-sm text-txt2">
          No certificates or licences yet. Add your TLS certificates, software licences and subscriptions, link the systems
          they support, and AuditRail will warn the renewal owner 90, 60 and 30 days before each one expires.
        </div>
      ) : (
        <DataTable rows={rows} getId={(c) => c.id} columns={columns}
          onSearch={setQ} searchPlaceholder="Search name, issuer, serial, common name…"
          onRowClick={(c) => open(c.id)}
          canDelete={can("certificates", "delete")}
          getRowLabel={(c) => c.name}
          onDeleteOne={(cid) => api.delete(`/certificates/${cid}`).then(() => {
            qc.invalidateQueries({ queryKey: ["certificates"] }); })}
          emptyMessage="Nothing of this type yet."
          noMatchMessage="Nothing matches these filters." />
      )}
      {adding && <CertFormModal onClose={() => setAdding(false)} onSaved={(nid) => open(nid)} />}
      {openId && <CertDrawer id={openId} onClose={() => open(null)} onOpen={open} />}
    </>
  );
}

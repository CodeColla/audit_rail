import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useNavigate } from "react-router-dom";
import { api, downloadFile, errText, get } from "../../lib/api";
import { cn, Empty, inputCls, Loading, Modal, Pill, Table, Td } from "../../lib/ui";
import { fmtDay } from "../../lib/answerLibrary";
import { Application, PRIVILEGE_LABEL } from "./registerShared";

// #85 — reconcile a system's account export against the register, and pick register
// applications for an access review (from a campaign, or the register's Launch review).

type Change = [string | null, string | null];
type PreviewRow = {
  row: number; account_name: string | null; email: string | null; role: string | null;
  privilege_level: string; access_type: string; mfa_status: string; person_name: string | null;
  flags: { code: string; label: string }[]; error: string | null;
  action: "new" | "changed" | "unchanged" | "error"; changes?: Record<string, Change>;
};
type Missing = { grant_id: string; account_name: string; email: string | null; role: string | null;
                 status: string; proposed: string | null };
type Preview = {
  total: number; valid: number; invalid: number; matched: number; flagged: number;
  new: number; changed: number; unchanged: number; to_pending_revoke: number;
  ignored_columns: string[]; columns: string[]; rows: PreviewRow[]; missing: Missing[];
};
type Applied = { created: number; updated: number; unchanged: number; missing: number;
                 marked_pending_revoke: number; matched: number };

const ACTION_TONE: Record<PreviewRow["action"], string> = {
  new: "ok", changed: "warn", unchanged: "na", error: "bad",
};
const FIELD_LABEL: Record<string, string> = {
  person_id: "person", account_name: "account", email: "email", role: "role",
  privilege_level: "privilege", access_type: "type", mfa_status: "MFA", last_login: "last login",
  granted_at: "granted", expires_at: "expires", notes: "notes",
};

function changeText(changes: Record<string, Change> | undefined): string {
  return Object.entries(changes ?? {})
    .map(([k, [a, b]]) => k === "person_id" ? "person matched"
      : `${FIELD_LABEL[k] ?? k}: ${a ?? "—"} → ${b ?? "—"}`).join("; ");
}

export default function AccessRegisterImport({ app, canEdit, onClose, onDone }: {
  app: Application; canEdit: boolean; onClose: () => void; onDone: (r: Applied) => void;
}) {
  const [file, setFile] = useState<File | null>(null);
  const [preview, setPreview] = useState<Preview | null>(null);
  const [markMissing, setMarkMissing] = useState(false);
  const [err, setErr] = useState("");
  const form = () => {
    const fd = new FormData();
    if (file) fd.append("file", file);
    return fd;
  };
  const q = `application_id=${encodeURIComponent(app.id)}`;
  const doPreview = useMutation({
    mutationFn: () => api.post<Preview>(`/access-register/import/preview?${q}`, form()),
    onSuccess: (r) => { setErr(""); setPreview(r.data); setMarkMissing(false); },
    onError: (e) => { setPreview(null); setErr(errText(e, "Could not read that file.")); },
  });
  const commit = useMutation({
    mutationFn: () => {
      const fd = form();
      fd.append("mark_missing", markMissing ? "true" : "false");
      return api.post<Applied>(`/access-register/import?${q}`, fd);
    },
    onSuccess: (r) => onDone(r.data),
    onError: (e) => setErr(errText(e, "Could not import that file.")),
  });
  const needsEdit = !!preview && (preview.changed > 0 || (markMissing && preview.to_pending_revoke > 0));
  return (
    <Modal open onClose={onClose} size="xl" title={`Import accounts: ${app.name}`}>
      <p className="text-sm text-txt2">
        Upload the account list exported from <b>{app.name}</b> (CSV or .xlsx). Each row is matched to this
        application's register by account name; people are matched by email. The preview shows what
        would change before anything is saved.{" "}
        <button className="font-medium text-accent hover:underline" data-testid="reg-template"
          onClick={() => downloadFile("/access-register/import/template.xlsx", "access-register-template.xlsx")}>
          Download the template</button>
      </p>
      <label className="mt-3 block text-label font-medium">File
        <input type="file" accept=".csv,.xlsx" className={cn(inputCls, "mt-1")} aria-label="Account export file"
          onChange={(e) => { setFile(e.target.files?.[0] ?? null); setPreview(null); setErr(""); }} />
      </label>
      <div className="mt-3">
        <button className="btn disabled:cursor-not-allowed disabled:opacity-50" data-testid="reg-preview"
          disabled={!file || doPreview.isPending} onClick={() => doPreview.mutate()}>Preview</button>
      </div>
      {err && <div role="alert" data-testid="reg-import-error" className="mt-3 text-label text-bad">{err}</div>}
      {preview && (
        <div className="mt-4" data-testid="reg-preview-result">
          <div className="mb-2 flex flex-wrap gap-2 text-label" data-testid="reg-preview-summary">
            <Pill tone="ok">{preview.new} new</Pill>
            <Pill tone="warn">{preview.changed} changed</Pill>
            <Pill tone="na">{preview.unchanged} unchanged</Pill>
            <Pill tone={preview.missing.length ? "bad" : "na"}>{preview.missing.length} missing from the file</Pill>
            {preview.invalid > 0 && <Pill tone="bad">{preview.invalid} with problems</Pill>}
            <span className="text-txt3">{preview.matched} matched to People · {preview.flagged} flagged
              {preview.ignored_columns.length > 0 && ` · ignored columns: ${preview.ignored_columns.join(", ")}`}</span>
          </div>
          {preview.invalid > 0 && (
            <div className="mb-2 rounded-md bg-bad-bg p-2.5 text-label text-bad" data-testid="reg-preview-blocked">
              Fix the rows marked below and preview again. Nothing is imported while any row has a problem.
            </div>
          )}
          <div className="max-h-[36vh] overflow-y-auto">
            <Table head={["Row", "Account", "Person", "Access", "Result", "Flags / problem"]}>
              {preview.rows.map((r) => (
                <tr key={r.row} data-testid="reg-preview-row" data-action={r.action}
                  className={r.error ? "bg-bad-bg/50" : undefined}>
                  <Td className="tnum text-txt3">{r.row}</Td>
                  <Td className="break-all">{r.account_name ?? r.email ?? "—"}
                    {r.email && r.email !== r.account_name && <div className="text-caption text-txt3">{r.email}</div>}</Td>
                  <Td>{r.person_name ?? <span className="text-txt3">no match</span>}</Td>
                  <Td className="text-caption">{r.error ? "" : `${r.role ?? "—"} · ${PRIVILEGE_LABEL[r.privilege_level] ?? r.privilege_level}`}</Td>
                  <Td><Pill tone={ACTION_TONE[r.action]}>{r.action}</Pill>
                    {r.action === "changed" && <div className="mt-1 text-caption text-txt3">{changeText(r.changes)}</div>}</Td>
                  <Td className="text-caption">
                    {r.error ? <span className="font-semibold text-bad">{r.error}</span>
                      : r.flags.map((f) => f.label).join(", ") || "—"}
                  </Td>
                </tr>
              ))}
            </Table>
          </div>
          {preview.missing.length > 0 && (
            <div className="mt-3 rounded-lg border border-bd p-3" data-testid="reg-missing">
              <div className="eyebrow mb-1.5">In the register, not in this file</div>
              <ul className="space-y-0.5 text-label">
                {preview.missing.map((m) => (
                  <li key={m.grant_id} data-testid="reg-missing-row">
                    <span className="font-medium">{m.account_name}</span>
                    <span className="text-txt3"> · {m.role ?? "no role"} · {m.proposed ? "would become pending revoke" : "already pending revoke"}</span>
                  </li>
                ))}
              </ul>
              {preview.to_pending_revoke > 0 && (
                <label className="mt-2 flex items-center gap-2 text-label">
                  <input type="checkbox" checked={markMissing} onChange={(e) => setMarkMissing(e.target.checked)}
                    data-testid="reg-mark-missing" />
                  Mark the {preview.to_pending_revoke} missing account(s) pending revoke
                </label>
              )}
            </div>
          )}
          {needsEdit && !canEdit && (
            <div className="mt-2 text-label text-bad">Changing existing records needs permission to edit the access register.</div>
          )}
        </div>
      )}
      <div className="mt-5 flex justify-end gap-2">
        <button className="btn" onClick={onClose}>Cancel</button>
        <button className="btn btn-primary disabled:cursor-not-allowed disabled:opacity-50" data-testid="reg-commit"
          disabled={!preview || preview.invalid > 0 || commit.isPending || (needsEdit && !canEdit)}
          onClick={() => commit.mutate()}>Apply import</button>
      </div>
    </Modal>
  );
}

/** Tick register applications. Only ACTIVE ones with active access can be reviewed. */
function AppPicker({ selected, onChange, exclude }: {
  selected: string[]; onChange: (ids: string[]) => void; exclude?: Set<string>;
}) {
  const apps = useQuery({
    queryKey: ["access-register", "applications", "ACTIVE"],
    queryFn: () => get<Application[]>("/access-register/applications?status=ACTIVE"),
  });
  if (apps.isLoading) return <Loading />;
  const rows = (apps.data ?? []).filter((a) => a.counts.active > 0 && !exclude?.has(a.id));
  if (rows.length === 0) return <Empty>No application in the register has active access to review.</Empty>;
  const all = rows.every((a) => selected.includes(a.id));
  return (
    <div className="max-h-[40vh] overflow-y-auto rounded-lg border border-bd" data-testid="reg-app-picker">
      <label className="flex items-center gap-2 border-b border-bd bg-canvas px-3 py-2 text-label font-medium">
        <input type="checkbox" checked={all} aria-label="All applications"
          onChange={(e) => onChange(e.target.checked ? rows.map((a) => a.id) : [])} />
        All applications ({rows.length})
      </label>
      {rows.map((a) => (
        <label key={a.id} className="flex items-center gap-2 px-3 py-1.5 text-label hover:bg-canvas"
          data-testid="reg-app-option">
          <input type="checkbox" checked={selected.includes(a.id)} aria-label={a.name}
            onChange={(e) => onChange(e.target.checked ? [...selected, a.id] : selected.filter((x) => x !== a.id))} />
          <span className="font-medium">{a.name}</span>
          <span className="text-txt3">{a.counts.active} active · {a.counts.privileged} privileged
            {a.review_due ? ` · review due ${fmtDay(a.review_due)}` : ""}</span>
        </label>
      ))}
    </div>
  );
}

/** Campaign workspace: add register applications as sources (next to the CSV/XLSX upload). */
export function FromRegisterModal({ campaignId, existingRefs, onClose, onDone }: {
  campaignId: string; existingRefs: string[]; onClose: () => void; onDone: (n: number) => void;
}) {
  const [selected, setSelected] = useState<string[]>([]);
  const [err, setErr] = useState("");
  const exclude = new Set(existingRefs.filter((r) => r.startsWith("register:")).map((r) => r.slice(9)));
  const save = useMutation({
    mutationFn: () => api.post<{ created: number }>(`/access-reviews/${campaignId}/sources/from-register`,
      { application_ids: selected }),
    onSuccess: (r) => onDone(r.data.created),
    onError: (e) => setErr(errText(e, "Could not add the register accounts.")),
  });
  return (
    <Modal open onClose={onClose} size="lg" title="Add accounts from the access register">
      <p className="mb-3 text-sm text-txt2">
        Each application becomes a source with its active accounts, flagged like an imported list. A revoke
        decided here marks the access pending revoke in the register, and revoked once you mark it actioned.
      </p>
      <AppPicker selected={selected} onChange={setSelected} exclude={exclude} />
      {err && <div role="alert" className="mt-3 text-label text-bad">{err}</div>}
      <div className="mt-5 flex justify-end gap-2">
        <button className="btn" onClick={onClose}>Cancel</button>
        <button className="btn btn-primary disabled:cursor-not-allowed disabled:opacity-50" data-testid="reg-add-sources"
          disabled={!selected.length || save.isPending} onClick={() => save.mutate()}>
          Add {selected.length || ""} application{selected.length === 1 ? "" : "s"}</button>
      </div>
    </Modal>
  );
}

/** The register's Launch review: a new campaign, then its sources from the register. */
export function LaunchReviewModal({ preselect, onClose }: { preselect?: string[]; onClose: () => void }) {
  const qc = useQueryClient();
  const nav = useNavigate();
  const [name, setName] = useState(`Access review ${new Date().toISOString().slice(0, 10)}`);
  const [due, setDue] = useState("");
  const [selected, setSelected] = useState<string[]>(preselect ?? []);
  const [err, setErr] = useState("");
  const launch = useMutation({
    mutationFn: async () => {
      const id = (await api.post<{ id: string }>("/access-reviews",
        { name: name.trim(), due_at: due || null })).data.id;
      try {
        await api.post(`/access-reviews/${id}/sources/from-register`, { application_ids: selected });
      } catch (e) {
        // The draft stays (it is harmless and can be deleted); say where it is.
        throw Object.assign(e as object, { campaignId: id });
      }
      return id;
    },
    onSuccess: (id) => {
      qc.invalidateQueries({ queryKey: ["access-reviews"] });
      nav(`/access-reviews/${id}`);
    },
    onError: (e) => setErr(errText(e, "Could not launch the review.")),
  });
  return (
    <Modal open onClose={onClose} size="lg" title="Launch an access review from the register">
      <div className="grid gap-3 md:grid-cols-2">
        <label className="text-label font-medium">Campaign name
          <input className={cn(inputCls, "mt-1")} value={name} onChange={(e) => setName(e.target.value)}
            maxLength={200} aria-label="Campaign name" />
        </label>
        <label className="text-label font-medium">Due date
          <input type="date" className={cn(inputCls, "mt-1")} value={due} onChange={(e) => setDue(e.target.value)}
            aria-label="Due date" />
        </label>
      </div>
      <div className="mb-2 mt-4 text-label font-medium">Applications to review</div>
      <AppPicker selected={selected} onChange={setSelected} />
      <p className="mt-2 text-caption text-txt3">
        The campaign is created as a draft with these accounts. You can add CSV/XLSX lists too, then start it.
      </p>
      {err && <div role="alert" data-testid="reg-launch-error" className="mt-3 text-label text-bad">{err}</div>}
      <div className="mt-5 flex justify-end gap-2">
        <button className="btn" onClick={onClose}>Cancel</button>
        <button className="btn btn-primary disabled:cursor-not-allowed disabled:opacity-50" data-testid="reg-launch-confirm"
          disabled={!name.trim() || !selected.length || launch.isPending} onClick={() => launch.mutate()}>
          Create review</button>
      </div>
    </Modal>
  );
}

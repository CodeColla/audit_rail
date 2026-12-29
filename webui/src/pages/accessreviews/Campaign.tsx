import { useMemo, useState } from "react";
import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useNavigate, useParams } from "react-router-dom";
import { CheckCircle2, Download, FileText, Lock, Pencil, Trash2, Upload } from "lucide-react";
import { api, downloadFile, errText, get } from "../../lib/api";
import { useCan } from "../../lib/auth";
import { useDebounced } from "../../lib/useDebounced";
import { cn, Empty, inputCls, Loading, Modal, Pill, Table, Td } from "../../lib/ui";
import { fmtDay } from "../../lib/answerLibrary";
import { CampaignModal } from "./AccessReviews";
import { FromRegisterModal } from "./AccessRegisterImport"; // [1.6.0 #85]
import {
  accountLabel, Campaign as CampaignT, Counts, Decision, DECISION_LABEL, DECISION_TONE, Entry,
  FLAG_HELP, HistoryRow, pct, Source, STATUS_LABEL, STATUS_TONE,
} from "./shared";

// #32 — one access review campaign: sources, entries with flags, and the Decide dialog (mockup 08).

type Detail = CampaignT & {
  sources: (Source & { connector_ref?: string | null })[]; // [1.6.0 #85] register:<application id>
  document: { id: string; title: string; version_id: string | null; version_label: string | null } | null;
};
type FilterKey = "PENDING" | "FLAGGED" | "UNMATCHED" | "TO_ACTION" | "ALL";

const FILTERS: { key: FilterKey; label: string; count: (c: Counts) => number }[] = [
  { key: "PENDING", label: "Pending", count: (c) => c.pending },
  { key: "FLAGGED", label: "Flagged", count: (c) => c.flagged },
  { key: "UNMATCHED", label: "Unmatched", count: (c) => c.unmatched },
  { key: "TO_ACTION", label: "Revoke to action", count: (c) => c.revoke_open },
  { key: "ALL", label: "All", count: (c) => c.total },
];

function flagTone(code: string) {
  return code === "ADMIN_NO_MFA" || code === "ORPHANED" || code === "INACTIVE_PERSON" ? "bad" : "warn";
}

export default function Campaign() {
  const { id = "" } = useParams();
  const can = useCan();
  const canEdit = can("access_reviews", "edit");
  const canDelete = can("access_reviews", "delete");
  const canStoreDoc = canEdit && can("documents", "add");
  const qc = useQueryClient();
  const nav = useNavigate();
  const [filter, setFilter] = useState<FilterKey>("PENDING");
  const [sourceId, setSourceId] = useState("");
  const [q, setQ] = useState("");
  const dq = useDebounced(q, 250);
  const [deciding, setDeciding] = useState<Entry | null>(null);
  const [actioning, setActioning] = useState<Entry | null>(null);
  const [importing, setImporting] = useState(false);
  const [fromRegister, setFromRegister] = useState(false); // [1.6.0 #85]
  const [editing, setEditing] = useState(false);
  const [notice, setNotice] = useState("");
  const [err, setErr] = useState("");

  const detail = useQuery({ queryKey: ["access-review", id], queryFn: () => get<Detail>(`/access-reviews/${id}`) });
  const params = useMemo(() => {
    const p = new URLSearchParams();
    if (filter === "PENDING") p.set("status", "PENDING");
    if (filter === "FLAGGED") p.set("flagged", "true");
    if (filter === "UNMATCHED") p.set("unmatched", "true");
    if (filter === "TO_ACTION") p.set("to_action", "true");
    if (sourceId) p.set("source_id", sourceId);
    if (dq.trim()) p.set("q", dq.trim());
    return p.toString();
  }, [filter, sourceId, dq]);
  const entries = useQuery({
    queryKey: ["access-review", id, "entries", params],
    queryFn: () => get<Entry[]>(`/access-reviews/${id}/entries${params ? `?${params}` : ""}`),
    placeholderData: keepPreviousData,
  });

  const refresh = () => {
    qc.invalidateQueries({ queryKey: ["access-review", id] });
    qc.invalidateQueries({ queryKey: ["access-reviews"] });
  };
  const act = useMutation({
    mutationFn: async (what: "start" | "complete" | "cancel" | "delete" | "export") => {
      if (what === "delete") return (await api.delete(`/access-reviews/${id}`)).data;
      if (what === "export") return (await api.post(`/access-reviews/${id}/export-document`)).data;
      return (await api.post(`/access-reviews/${id}/${what}`)).data;
    },
    onSuccess: (res, what) => {
      setErr("");
      if (what === "delete") { qc.invalidateQueries({ queryKey: ["access-reviews"] }); nav("/access-reviews"); return; }
      if (what === "start") setNotice("Campaign started. Reviewers can now decide each account.");
      if (what === "complete") setNotice(res.status === "PENDING_ACTIONS"
        ? `Review closed. ${res.revoke_to_action} revoke decision(s) still need to be actioned in the source system.`
        : "Review completed.");
      if (what === "cancel") setNotice("Campaign cancelled.");
      if (what === "export") setNotice(`Evidence pack stored as a document (version ${res.version_label}).`);
      refresh();
    },
    onError: (e) => { setNotice(""); setErr(errText(e, "That did not work.")); },
  });
  const removeSource = useMutation({
    mutationFn: (sid: string) => api.delete(`/access-reviews/${id}/sources/${sid}`),
    onSuccess: () => { setErr(""); refresh(); },
    onError: (e) => setErr(errText(e, "Could not remove that source.")),
  });

  if (detail.isLoading) return <Loading />;
  if (detail.isError || !detail.data) return <Empty>This access review could not be found.</Empty>;
  const c = detail.data;
  const open = c.status === "IN_PROGRESS";
  const canImport = canEdit && (c.status === "DRAFT" || c.status === "IN_PROGRESS");
  const canAction = canEdit && (c.status === "IN_PROGRESS" || c.status === "PENDING_ACTIONS");
  const closed = c.status === "PENDING_ACTIONS" || c.status === "COMPLETED";
  const decided = c.counts.total - c.counts.pending;
  const rows = entries.data ?? [];
  const registerSources = new Set(c.sources.filter((s) => s.connector_ref?.startsWith("register:")).map((s) => s.id)); // [1.6.0 #85]
  const sub = [
    c.started_at ? `Started ${fmtDay(c.started_at)}` : "Not started",
    c.due_at ? `due ${fmtDay(c.due_at)}` : null,
    c.completed_at ? `completed ${fmtDay(c.completed_at)}` : null,
    `owner ${c.owner_name ?? "not set"}`,
  ].filter(Boolean).join(" · ");

  return (
    <>
      <div className="mb-5 flex flex-wrap items-start justify-between gap-4">
        <div className="min-w-0">
          <div className="eyebrow">
            Organisation · <Link to="/access-reviews" className="hover:text-accent">Access reviews</Link>
          </div>
          <h1 className="h1 mt-1 flex items-center gap-2" data-testid="ar-title">
            {c.name}
            {canEdit && (c.status === "DRAFT" || c.status === "IN_PROGRESS") && (
              <button aria-label="Edit campaign" data-testid="ar-edit" onClick={() => setEditing(true)}
                className="grid h-8 w-8 place-items-center rounded-md border border-bd text-txt2 hover:bg-canvas">
                <Pencil size={14} /></button>
            )}
          </h1>
          <p className="mt-1 text-sm text-txt2" data-testid="ar-sub">{sub}</p>
          {c.description && <p className="mt-1 max-w-[70ch] text-sm text-txt3">{c.description}</p>}
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <span data-testid="ar-status"><Pill tone={STATUS_TONE[c.status]}>{STATUS_LABEL[c.status]}</Pill></span>
          {canImport && (
            <button className="btn disabled:cursor-not-allowed disabled:opacity-50" data-testid="ar-import" onClick={() => setImporting(true)}>
              <Upload size={15} /> Import CSV</button>
          )}
          {canImport && can("access_register", "view") && ( /* [1.6.0 #85] */
            <button className="btn" data-testid="ar-from-register" onClick={() => setFromRegister(true)}>
              From the access register</button>
          )}
          {canEdit && c.status === "DRAFT" && (
            <button className="btn btn-primary disabled:cursor-not-allowed disabled:opacity-50" data-testid="ar-start" disabled={act.isPending || !c.counts.total}
              title={c.counts.total ? undefined : "Import an account list first"}
              onClick={() => act.mutate("start")}>Start campaign</button>
          )}
          {canEdit && open && (
            <button className="btn btn-primary disabled:cursor-not-allowed disabled:opacity-50" data-testid="ar-complete" disabled={act.isPending}
              onClick={() => act.mutate("complete")}>Complete campaign</button>
          )}
        </div>
      </div>

      {!canEdit && (
        <div data-testid="ar-view-only"
          className="card mb-4 flex items-center gap-2.5 px-4 py-2.5 text-label text-txt2">
          <Lock size={15} className="shrink-0 text-txt3" />
          View only. You can read this review and download its evidence pack, but deciding needs permission to edit access reviews.
        </div>
      )}
      {notice && <div role="status" data-testid="ar-notice" className="card mb-4 border-ok px-4 py-2.5 text-label text-ok">{notice}</div>}
      {err && <div role="alert" data-testid="ar-error" className="card mb-4 border-bad px-4 py-2.5 text-label text-bad">{err}</div>}

      {/* sources */}
      <div className="mb-4 grid gap-3 md:grid-cols-2 xl:grid-cols-3">
        {c.sources.length === 0 && (
          <div className="card p-4 text-sm text-txt3" data-testid="ar-no-sources">
            No account lists yet. {canImport ? "Use Import CSV to add the first one." : ""}
          </div>
        )}
        {c.sources.map((s) => (
          <div key={s.id} className="card flex items-start justify-between gap-3 p-4" data-testid="ar-source">
            <div className="min-w-0">
              <div className="font-medium">{s.name}</div>
              <div className="text-caption text-txt3">
                {s.entry_count} accounts · imported {fmtDay(s.imported_at)}
              </div>
              {s.file_name && (
                <button className="mt-1 text-caption text-accent hover:underline"
                  onClick={() => downloadFile(`/access-reviews/${id}/sources/${s.id}/file`, s.file_name ?? undefined)}>
                  {s.file_name}</button>
              )}
            </div>
            <div className="flex items-center gap-2">
              {s.connector_ref?.startsWith("register:") ? <Pill tone="info">Register</Pill> : <Pill tone="ok">CSV</Pill>}
              {canEdit && c.status === "DRAFT" && (
                <button aria-label={`Remove ${s.name}`} data-testid="ar-remove-source"
                  className="grid h-8 w-8 place-items-center rounded-md border border-bd text-txt2 hover:bg-canvas"
                  onClick={() => { if (window.confirm(`Remove ${s.name} and its ${s.entry_count} accounts?`)) removeSource.mutate(s.id); }}>
                  <Trash2 size={14} /></button>
              )}
            </div>
          </div>
        ))}
      </div>

      {/* progress */}
      <div className="card mb-4 flex flex-wrap items-center gap-6 p-4" data-testid="ar-progress">
        <div>
          <div className="eyebrow">Decided</div>
          <div className="mt-1 text-[26px] font-semibold leading-none tnum" data-testid="ar-decided">
            {decided} / {c.counts.total}</div>
        </div>
        <div className="min-w-[160px] flex-1">
          <div className="h-2 overflow-hidden rounded-full bg-bd">
            <div className={cn("h-full rounded-full", pct(c.counts) === 100 ? "bg-ok" : "bg-accent")}
              style={{ width: `${pct(c.counts)}%` }} />
          </div>
        </div>
        <div className="flex flex-wrap gap-4 text-label text-txt2 tnum" data-testid="ar-breakdown">
          <span><b className="text-ok">{c.counts.approved}</b> approved</span>
          <span><b className="text-bad">{c.counts.revoke}</b> revoke</span>
          <span><b className="text-warn">{c.counts.defer}</b> deferred</span>
          <span><b className="text-info">{c.counts.escalate}</b> escalated</span>
          <span><b>{c.counts.pending}</b> pending</span>
          {c.counts.revoke > 0 && <span><b className="text-bad">{c.counts.revoke_open}</b> revoke to action</span>}
        </div>
      </div>

      {/* filters */}
      <div className="mb-3 flex flex-wrap items-center gap-2">
        {FILTERS.map((f) => (
          <button key={f.key} onClick={() => setFilter(f.key)} data-testid={`ar-filter-${f.key}`}
            className={cn("rounded-full border px-3 py-1.5 text-label font-medium",
              filter === f.key ? "border-accent bg-[rgba(249,115,22,0.09)] text-ink" : "border-bd bg-paper text-txt2")}>
            {f.label} <span className="ml-1 text-txt3 tnum">{f.count(c.counts)}</span>
          </button>
        ))}
        <select className={cn(inputCls, "ml-auto w-auto")} value={sourceId} aria-label="Filter by source"
          onChange={(e) => setSourceId(e.target.value)}>
          <option value="">All sources</option>
          {c.sources.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}
        </select>
        <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search account or person…"
          aria-label="Search accounts" className={cn(inputCls, "w-56")} />
      </div>

      {/* entries */}
      {entries.isLoading ? <Loading /> : rows.length === 0 ? (
        <Empty>{c.counts.total === 0 ? "No accounts yet." : "No accounts match these filters."}</Empty>
      ) : (
        <Table head={["Account", "Type", "Access", "Last login", "Flags", "Decision", ""]}>
          {rows.map((e) => (
            <tr key={e.id} data-testid="ar-entry" data-account={accountLabel(e)} data-decision={e.decision}>
              <Td className="max-w-[280px]">
                <div className="break-all font-medium">{accountLabel(e)}</div>
                <div className={cn("text-caption", e.person_name ? "text-txt2" : "text-bad")}>
                  {e.person_name ?? "No matching person"}</div>
                <div className="text-caption text-txt3">{e.source_name}
                  {registerSources.has(e.source_id) && <span className="ml-1" data-testid="ar-register-badge"><Pill tone="info">register</Pill></span>}</div>
              </Td>
              <Td className="whitespace-nowrap text-caption text-txt2">
                {e.account_type === "SERVICE_ACCOUNT" ? "Service account" : "User"}</Td>
              <Td className="max-w-[220px]">
                <div className="flex flex-wrap gap-1">
                  {e.is_admin && <Pill tone="warn">Admin</Pill>}
                  <Pill tone={e.mfa_status === "ENABLED" ? "ok" : e.mfa_status === "DISABLED" ? "bad" : "na"}>
                    {e.mfa_status === "ENABLED" ? "MFA on" : e.mfa_status === "DISABLED" ? "MFA off" : "MFA unknown"}</Pill>
                </div>
                {e.roles.length > 0 && <div className="mt-1 line-clamp-2 text-caption text-txt3">{e.roles.join(", ")}</div>}
              </Td>
              <Td className="whitespace-nowrap tnum">{e.last_login ? fmtDay(e.last_login) : "—"}</Td>
              <Td className="max-w-[220px]">
                <div className="flex flex-wrap gap-1">
                  {e.flags.length === 0 ? <span className="text-txt3">—</span> : e.flags.map((f) => (
                    <span key={f.code} title={f.reason ?? undefined}
                      className={cn("rounded px-1.5 py-0.5 text-caption font-semibold",
                        flagTone(f.code) === "bad" ? "bg-bad-bg text-bad" : "bg-warn-bg text-warn")}>{f.label}</span>
                  ))}
                </div>
              </Td>
              <Td className="max-w-[220px]">
                <Pill tone={DECISION_TONE[e.decision]}>{DECISION_LABEL[e.decision]}</Pill>
                {e.decision === "REVOKE" && (
                  <div className={cn("mt-1 text-caption", e.revocation_actioned_at ? "text-ok" : "text-bad")}
                    data-testid="ar-actioned-state">
                    {e.revocation_actioned_at ? `Actioned ${fmtDay(e.revocation_actioned_at)}` : "Not yet actioned"}
                  </div>
                )}
                {e.decision !== "PENDING" && e.decided_by_name && (
                  <div className="mt-1 text-caption text-txt3">{e.decided_by_name} · {fmtDay(e.decided_at)}</div>
                )}
              </Td>
              <Td className="whitespace-nowrap text-right">
                {canEdit && open && !e.revocation_actioned_at && (
                  e.decision === "PENDING"
                    ? <button className="btn btn-primary disabled:opacity-50 !px-3 !py-1.5 text-label" data-testid="ar-decide"
                        onClick={() => setDeciding(e)}>Decide</button>
                    : <button className="text-label text-txt2 hover:text-accent" data-testid="ar-change"
                        onClick={() => setDeciding(e)}>Change…</button>
                )}
                {canAction && e.decision === "REVOKE" && !e.revocation_actioned_at && (
                  <button className="ml-2 text-label font-medium text-accent hover:underline" data-testid="ar-mark-actioned"
                    onClick={() => setActioning(e)}>Mark actioned</button>
                )}
                {(!canEdit || !open || e.revocation_actioned_at) && e.decision !== "PENDING" && (
                  <button className="ml-2 text-label text-txt3 hover:text-accent" data-testid="ar-history"
                    onClick={() => setDeciding(e)}>History</button>
                )}
              </Td>
            </tr>
          ))}
        </Table>
      )}

      {/* footer actions */}
      <div className="mt-5 flex flex-wrap items-center gap-2 border-t border-bd pt-4">
        <span className="mr-2 text-label text-txt2">Evidence pack:</span>
        <button className="btn disabled:cursor-not-allowed disabled:opacity-50" data-testid="ar-pack-pdf"
          onClick={() => downloadFile(`/access-reviews/${id}/pack.pdf`, "access-review.pdf")}>
          <Download size={15} /> PDF</button>
        <button className="btn disabled:cursor-not-allowed disabled:opacity-50" data-testid="ar-pack-docx"
          onClick={() => downloadFile(`/access-reviews/${id}/pack.docx`, "access-review.docx")}>
          <Download size={15} /> DOCX</button>
        {canStoreDoc && closed && (
          <button className="btn disabled:cursor-not-allowed disabled:opacity-50" data-testid="ar-store-doc" disabled={act.isPending}
            onClick={() => act.mutate("export")}>
            <FileText size={15} /> {c.document ? "Store new version as document" : "Store as document"}</button>
        )}
        {c.document && (
          <Link to={`/documents/${c.document.id}`} className="text-label font-medium text-accent hover:underline"
            data-testid="ar-doc-link">
            <FileText size={14} className="mr-1 inline" />{c.document.title} v{c.document.version_label}</Link>
        )}
        <div className="ml-auto flex gap-2">
          {canEdit && (c.status === "DRAFT" || c.status === "IN_PROGRESS") && (
            <button className="btn disabled:cursor-not-allowed disabled:opacity-50" data-testid="ar-cancel" disabled={act.isPending}
              onClick={() => { if (window.confirm("Cancel this access review? It becomes read-only.")) act.mutate("cancel"); }}>
              Cancel campaign</button>
          )}
          {canDelete && c.status === "DRAFT" && (
            <button className="btn text-bad" data-testid="ar-delete" disabled={act.isPending}
              onClick={() => { if (window.confirm("Delete this draft campaign and its imported lists?")) act.mutate("delete"); }}>
              <Trash2 size={15} /> Delete</button>
          )}
        </div>
      </div>

      <details className="mt-4 text-label text-txt2">
        <summary className="cursor-pointer text-txt3">What the flags mean</summary>
        <ul className="mt-2 space-y-1">
          {FLAG_HELP.map((f) => <li key={f.code}><b>{f.label}</b> — {f.help}</li>)}
        </ul>
      </details>

      {deciding && (
        <DecideModal key={deciding.id} campaign={c} entry={deciding}
          readOnly={!canEdit || !open || !!deciding.revocation_actioned_at}
          onClose={() => setDeciding(null)} onSaved={() => { setDeciding(null); refresh(); }} />
      )}
      {actioning && (
        <ActionedModal campaignId={id} entry={actioning} onClose={() => setActioning(null)}
          onSaved={(status) => {
            setActioning(null); refresh();
            setNotice(status === "COMPLETED" && c.status === "PENDING_ACTIONS"
              ? "Revoke marked actioned. Every revoke is actioned, so the review is now completed."
              : "Revoke marked actioned.");
          }} />
      )}
      {importing && (
        <ImportModal campaignId={id} onClose={() => setImporting(false)}
          onDone={(n) => { setImporting(false); refresh(); setNotice(`Imported ${n} account(s).`); }} />
      )}
      {fromRegister && ( /* [1.6.0 #85] */
        <FromRegisterModal campaignId={c.id} existingRefs={c.sources.map((s) => s.connector_ref ?? "")}
          onClose={() => setFromRegister(false)}
          onDone={(n) => { setFromRegister(false); refresh(); setNotice(`Added ${n} account(s) from the access register.`); }} />
      )}
      {editing && <CampaignModal campaign={c} onClose={() => setEditing(false)} onSaved={() => setEditing(false)} />}
    </>
  );
}

const OPTIONS: { v: Exclude<Decision, "PENDING">; label: string; help: string }[] = [
  { v: "APPROVED", label: "Approve", help: "Keep this access as it is." },
  { v: "REVOKE", label: "Revoke", help: "Access should be removed in the source system." },
  { v: "DEFER", label: "Defer", help: "Decide later; allowed when the campaign closes." },
  { v: "ESCALATE", label: "Escalate", help: "Needs a decision from the owner." },
];

function DecideModal({ campaign, entry, readOnly, onClose, onSaved }: {
  campaign: CampaignT; entry: Entry; readOnly: boolean; onClose: () => void; onSaved: () => void;
}) {
  const [choice, setChoice] = useState<Decision>(entry.decision === "PENDING" ? "APPROVED" : entry.decision);
  const [note, setNote] = useState("");
  const [err, setErr] = useState("");
  const history = useQuery({
    queryKey: ["access-review", campaign.id, "history", entry.id],
    queryFn: () => get<HistoryRow[]>(`/access-reviews/${campaign.id}/entries/${entry.id}/history`),
  });
  const needsNote = choice !== "APPROVED";
  const save = useMutation({
    mutationFn: () => api.post(`/access-reviews/${campaign.id}/entries/${entry.id}/decide`,
      { decision: choice, note: note || null }),
    onSuccess: onSaved,
    onError: (e) => setErr(errText(e, "Could not save this decision.")),
  });
  return (
    <Modal open onClose={onClose} size="lg" title={readOnly ? "Decision history" : "Decide access"}>
      <div className="-mt-2 mb-3 text-caption text-txt3">{entry.source_name} · {campaign.name}</div>
      <div className="mb-4 rounded-lg border border-bd bg-canvas p-3">
        <div className="text-sm font-medium" data-testid="ar-decide-account">
          {accountLabel(entry)}{entry.person_name ? ` · ${entry.person_name}` : " · No matching person"}</div>
        <div className="mt-1.5 flex flex-wrap gap-1.5">
          {entry.is_admin && <Pill tone="warn">Admin</Pill>}
          {entry.mfa_status === "DISABLED" && <Pill tone="bad">MFA off</Pill>}
          {entry.flags.map((f) => <span key={f.code} className="rounded bg-bad-bg px-1.5 py-0.5 text-caption font-semibold text-bad">{f.label}</span>)}
        </div>
      </div>
      {!readOnly && (
        <>
          <div className="grid grid-cols-2 gap-2.5" role="radiogroup" aria-label="Decision">
            {OPTIONS.map((o) => (
              <label key={o.v} data-testid={`ar-choice-${o.v}`}
                className={cn("flex cursor-pointer gap-3 rounded-lg border p-3",
                  choice === o.v ? "border-accent bg-[rgba(249,115,22,0.06)]" : "border-bd hover:bg-canvas")}>
                <input type="radio" name="decision" value={o.v} checked={choice === o.v}
                  onChange={() => setChoice(o.v)} className="mt-1 accent-[#f97316]" />
                <span>
                  <span className="block text-sm font-semibold">{o.label}</span>
                  <span className="block text-caption text-txt3">{o.help}</span>
                </span>
              </label>
            ))}
          </div>
          <label className="mt-4 block text-label font-medium">Note{needsNote ? "" : " (optional)"}
            <textarea className={cn(inputCls, "mt-1")} rows={3} value={note} onChange={(e) => setNote(e.target.value)}
              aria-label="Decision note" maxLength={2000}
              placeholder={needsNote ? "Why? This is kept as audit evidence." : "Optional"} />
          </label>
          <p className="mt-2 text-caption text-txt3">
            Decisions are kept as history and cannot be edited. Changing a decision adds a new entry.
            {choice === "REVOKE" && " Revoking records the decision only: remove the access in the source system, then mark it actioned here."}
          </p>
        </>
      )}
      <div className="mt-4">
        <div className="eyebrow mb-1.5">History</div>
        {history.isLoading ? <div className="text-caption text-txt3">Loading…</div> :
          (history.data ?? []).length === 0 ? <div className="text-caption text-txt3" data-testid="ar-history-empty">No decisions yet.</div> : (
          <ol className="space-y-1.5" data-testid="ar-history-list">
            {(history.data ?? []).map((h) => (
              <li key={h.id} className="text-label" data-testid="ar-history-row">
                <Pill tone={DECISION_TONE[h.decision]}>{DECISION_LABEL[h.decision]}</Pill>
                <span className="ml-2 text-txt2">{h.decided_by_name ?? "—"} · {h.decided_at.slice(0, 16).replace("T", " ")} UTC</span>
                {h.note && <div className="ml-1 mt-0.5 text-txt3">{h.note}</div>}
              </li>
            ))}
          </ol>
        )}
        {entry.revocation_actioned_at && (
          <div className="mt-3 rounded-md bg-ok-bg p-2.5 text-label text-ok" data-testid="ar-actioned-detail">
            <CheckCircle2 size={14} className="mr-1 inline" />
            Revocation actioned {fmtDay(entry.revocation_actioned_at)}{entry.actioned_by_name ? ` by ${entry.actioned_by_name}` : ""}: {entry.revocation_note}
          </div>
        )}
      </div>
      {err && <div role="alert" className="mt-3 text-label text-bad">{err}</div>}
      <div className="mt-5 flex justify-end gap-2">
        <button className="btn disabled:cursor-not-allowed disabled:opacity-50" onClick={onClose}>{readOnly ? "Done" : "Cancel"}</button>
        {!readOnly && (
          <button className="btn btn-primary disabled:cursor-not-allowed disabled:opacity-50" data-testid="ar-save-decision"
            disabled={save.isPending || (needsNote && !note.trim())} onClick={() => save.mutate()}>Save decision</button>
        )}
      </div>
    </Modal>
  );
}

function ActionedModal({ campaignId, entry, onClose, onSaved }: {
  campaignId: string; entry: Entry; onClose: () => void; onSaved: (status: string) => void;
}) {
  const [note, setNote] = useState("");
  const [err, setErr] = useState("");
  const save = useMutation({
    mutationFn: () => api.post(`/access-reviews/${campaignId}/entries/${entry.id}/revoke-actioned`, { note }),
    onSuccess: (r) => onSaved(r.data.campaign_status),
    onError: (e) => setErr(errText(e, "Could not mark this revoke actioned.")),
  });
  return (
    <Modal open onClose={onClose} title="Mark revoke actioned">
      <p className="text-sm text-txt2">
        Confirm that access for <b>{accountLabel(entry)}</b> has been removed in <b>{entry.source_name}</b>.
        This is recorded with your name and cannot be undone.
      </p>
      <label className="mt-3 block text-label font-medium">How and where was it removed?
        <textarea className={cn(inputCls, "mt-1")} rows={3} value={note} onChange={(e) => setNote(e.target.value)}
          aria-label="Actioned note" maxLength={2000} placeholder="e.g. Removed admin role in the console, ticket reference" />
      </label>
      {err && <div role="alert" className="mt-2 text-label text-bad">{err}</div>}
      <div className="mt-4 flex justify-end gap-2">
        <button className="btn disabled:cursor-not-allowed disabled:opacity-50" onClick={onClose}>Cancel</button>
        <button className="btn btn-primary disabled:cursor-not-allowed disabled:opacity-50" data-testid="ar-save-actioned" disabled={!note.trim() || save.isPending}
          onClick={() => save.mutate()}>Mark actioned</button>
      </div>
    </Modal>
  );
}

type PreviewRow = {
  row: number; email: string | null; account_name: string | null; roles: string[]; is_admin: boolean;
  mfa_status: string; account_type: string; last_login: string | null; person_name: string | null;
  flags: { code: string; label: string }[]; error: string | null;
};
type Preview = { total: number; valid: number; invalid: number; matched: number; flagged: number;
                 ignored_columns: string[]; rows: PreviewRow[] };

function ImportModal({ campaignId, onClose, onDone }: {
  campaignId: string; onClose: () => void; onDone: (n: number) => void;
}) {
  const [name, setName] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [preview, setPreview] = useState<Preview | null>(null);
  const [err, setErr] = useState("");
  const form = () => {
    const fd = new FormData();
    if (file) fd.append("file", file);
    return fd;
  };
  const doPreview = useMutation({
    mutationFn: () => api.post<Preview>(`/access-reviews/${campaignId}/sources/preview`, form()),
    onSuccess: (r) => { setErr(""); setPreview(r.data); },
    onError: (e) => { setPreview(null); setErr(errText(e, "Could not read that file.")); },
  });
  const commit = useMutation({
    mutationFn: () => { const fd = form(); fd.append("name", name.trim()); return api.post(`/access-reviews/${campaignId}/sources`, fd); },
    onSuccess: (r) => onDone(r.data.created),
    onError: (e) => setErr(errText(e, "Could not import that file.")),
  });
  return (
    <Modal open onClose={onClose} size="xl" title="Import account list">
      <p className="text-sm text-txt2">
        One CSV or .xlsx per system. Columns: <code>email</code>, <code>account_name</code>, <code>roles</code>,{" "}
        <code>is_admin</code>, <code>mfa_status</code>, <code>account_type</code>, <code>last_login</code>.
        Each row needs an email or an account name.{" "}
        <button className="font-medium text-accent hover:underline" data-testid="ar-template"
          onClick={() => downloadFile("/access-reviews/import/template.csv", "access-review-template.csv")}>
          Download the template</button>
      </p>
      <div className="mt-3 grid gap-3 md:grid-cols-2">
        <label className="text-label font-medium">Source name (the system)
          <input className={cn(inputCls, "mt-1")} value={name} onChange={(e) => setName(e.target.value)}
            placeholder="Cloud console" aria-label="Source name" maxLength={120} />
        </label>
        <label className="text-label font-medium">File
          <input type="file" accept=".csv,.xlsx" className={cn(inputCls, "mt-1")} aria-label="Account list file"
            onChange={(e) => { setFile(e.target.files?.[0] ?? null); setPreview(null); setErr(""); }} />
        </label>
      </div>
      <div className="mt-3 flex gap-2">
        <button className="btn disabled:cursor-not-allowed disabled:opacity-50" data-testid="ar-preview" disabled={!file || doPreview.isPending}
          onClick={() => doPreview.mutate()}>Preview</button>
      </div>
      {err && <div role="alert" data-testid="ar-import-error" className="mt-3 text-label text-bad">{err}</div>}
      {preview && (
        <div className="mt-4" data-testid="ar-preview-result">
          <div className="mb-2 text-label text-txt2" data-testid="ar-preview-summary">
            {preview.total} rows · {preview.valid} ready · <span className={preview.invalid ? "font-semibold text-bad" : ""}>
              {preview.invalid} with problems</span> · {preview.matched} matched to People · {preview.flagged} flagged
            {preview.ignored_columns.length > 0 && ` · ignored columns: ${preview.ignored_columns.join(", ")}`}
          </div>
          {preview.invalid > 0 && (
            <div className="mb-2 rounded-md bg-bad-bg p-2.5 text-label text-bad" data-testid="ar-preview-blocked">
              Fix the rows marked below and preview again. Nothing is imported while any row has a problem, so the list stays complete.
            </div>
          )}
          <div className="max-h-[40vh] overflow-y-auto">
            <Table head={["Row", "Account", "Person", "Admin / MFA", "Last login", "Flags / problem"]}>
              {preview.rows.map((r) => (
                <tr key={r.row} data-testid="ar-preview-row" data-error={r.error ? "1" : "0"}
                  className={r.error ? "bg-bad-bg/50" : undefined}>
                  <Td className="tnum text-txt3">{r.row}</Td>
                  <Td className="break-all">{r.email ?? r.account_name ?? "—"}</Td>
                  <Td>{r.person_name ?? <span className="text-txt3">no match</span>}</Td>
                  <Td className="whitespace-nowrap text-caption">{r.error ? "" : `${r.is_admin ? "Admin" : "—"} / ${r.mfa_status.toLowerCase()}`}</Td>
                  <Td className="whitespace-nowrap">{r.last_login ? fmtDay(r.last_login) : "—"}</Td>
                  <Td className="text-caption">
                    {r.error ? <span className="font-semibold text-bad">{r.error}</span>
                      : r.flags.map((f) => f.label).join(", ") || "—"}
                  </Td>
                </tr>
              ))}
            </Table>
          </div>
        </div>
      )}
      <div className="mt-5 flex justify-end gap-2">
        <button className="btn disabled:cursor-not-allowed disabled:opacity-50" onClick={onClose}>Cancel</button>
        <button className="btn btn-primary disabled:cursor-not-allowed disabled:opacity-50" data-testid="ar-commit"
          disabled={!preview || preview.invalid > 0 || !name.trim() || commit.isPending}
          onClick={() => commit.mutate()}>
          {preview && preview.invalid === 0 ? `Import ${preview.valid} accounts` : "Import accounts"}</button>
      </div>
    </Modal>
  );
}

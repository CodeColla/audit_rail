import { useMemo, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, ArrowLeft } from "lucide-react";
import { api, errText, get } from "../../lib/api";
import { useCan } from "../../lib/auth";
import { Card, Loading, Modal, PageHead, Pill, cn } from "../../lib/ui";
import { type Group, type Proposal, type ProposalItem, GROUP_LABEL, targetKindLabel } from "../../lib/scope";

/**
 * #86: review one SoA proposal. Every item is a change the scope rules suggest for one SoA clause
 * or one control. A proposal NEVER changes a clause or control a person decided (Decision 5): those
 * items are shown as conflicts, with no Accept, and a link to change them by hand. The server
 * enforces this at accept and again at apply time. Nothing is written until Apply, and Apply
 * writes accepted items only.
 */

const ORDER: Group[] = ["conflict", "not_applicable", "applicable", "unchanged"];
const verdict = (v: boolean) => (v ? "Applicable" : "Out of scope");

function Row({ it, open, busy, fid, onDecide }:
  { it: ProposalItem; open: boolean; busy: boolean; fid: string | undefined;
    onDecide: (d: "ACCEPTED" | "REJECTED" | "PENDING") => void }) {
  const changed = it.group !== "unchanged";
  const conflict = it.group === "conflict";
  const byHand = it.target_kind === "CLAUSE"
    ? (fid ? { to: `/frameworks/${fid}/soa`, label: "Change it on the SoA page" } : null)
    : { to: `/controls/view/${it.control_id}`, label: "Change it on the control's page" };
  return (
    <div data-testid="proposal-item" data-ref={it.ref} data-decision={it.decision}
      className={cn("flex flex-col gap-2 border-b border-bd px-4 py-3 last:border-0 md:flex-row md:items-start",
        it.decision === "REJECTED" && "opacity-60")}>
      <div className="w-40 shrink-0">
        <div className="font-mono text-label font-semibold">{it.ref}</div>
        <div className="text-micro uppercase tracking-wide text-txt3">{targetKindLabel(it.target_kind)}</div>
      </div>
      <div className="min-w-0 flex-1">
        <div className="text-sm">{it.title}</div>
        <div className="mt-1 flex flex-wrap items-center gap-2 text-label">
          <span className="text-txt3">Now:</span>
          <span>{verdict(it.current_applicable)}</span>
          {it.current_set_by_human && <Pill tone="warn">decided by a person</Pill>}
          {changed && <><span className="text-txt3">→</span><strong>{verdict(it.proposed_applicable)}</strong></>}
        </div>
        {it.current_set_by_human && it.current_justification && changed && (
          <div className="mt-1 text-caption text-txt3">Their reason: {it.current_justification}</div>
        )}
        {it.proposed_justification && <div className="mt-1 text-caption text-txt2">{it.proposed_justification}</div>}
        {conflict && (
          <div className="mt-1 text-caption text-warn" data-testid="conflict-note">
            A person decided this, so a proposal never changes it.
            {byHand && <> <Link to={byHand.to} className="text-accent hover:underline">{byHand.label}</Link> if the scope calls for it.</>}
          </div>
        )}
      </div>
      {changed && !conflict && (
        <div className="flex shrink-0 items-center gap-1.5">
          {open ? (
            it.decision === "PENDING" ? (
              <>
                <button className="btn" disabled={busy} onClick={() => onDecide("ACCEPTED")} aria-label={`Accept ${it.ref}`}>Accept</button>
                <button className="btn" disabled={busy} onClick={() => onDecide("REJECTED")} aria-label={`Reject ${it.ref}`}>Reject</button>
              </>
            ) : (
              <>
                <Pill tone={it.decision === "ACCEPTED" ? "ok" : "na"}>{it.decision === "ACCEPTED" ? "Accepted" : "Rejected"}</Pill>
                <button className="text-caption text-txt3 hover:underline" disabled={busy} onClick={() => onDecide("PENDING")}>undo</button>
              </>
            )
          ) : (
            <Pill tone={it.decision === "ACCEPTED" ? "ok" : "na"}>{it.decision.toLowerCase()}</Pill>
          )}
        </div>
      )}
    </div>
  );
}

export default function ProposalReview() {
  const { id = "" } = useParams();
  const qc = useQueryClient();
  const can = useCan();
  const editable = can("soa", "edit");
  const key = ["scope", "proposal", id];
  const q = useQuery({ queryKey: key, queryFn: () => get<Proposal>(`/scope/proposals/${id}`) });
  const [kind, setKind] = useState<"ALL" | "CLAUSE" | "CONTROL">("ALL");
  const [showUnchanged, setShowUnchanged] = useState(false);
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [confirming, setConfirming] = useState(false);

  const after = (p: Proposal) => { qc.setQueryData(key, p); qc.invalidateQueries({ queryKey: ["scope"] }); };
  const decide = useMutation({
    mutationFn: (body: Record<string, unknown>) => api.post(`/scope/proposals/${id}/decide`, body).then((r) => r.data as Proposal),
    onSuccess: after, onError: (e: any) => setMsg({ ok: false, text: errText(e, "Could not record the decision.") }),
  });
  const apply = useMutation({
    mutationFn: () => api.post(`/scope/proposals/${id}/apply`).then((r) => r.data as Proposal & {
      skipped_item_ids: string[]; blocked_item_ids: string[]; applied: { clauses: number; controls: number } }),
    onSuccess: (p) => {
      setConfirming(false); after(p);
      qc.invalidateQueries({ queryKey: ["soa"] }); qc.invalidateQueries({ queryKey: ["controls"] });
      const skipped = p.skipped_item_ids.length, blocked = p.blocked_item_ids.length;
      setMsg({ ok: true, text: `Applied: ${p.applied.clauses} SoA clause${p.applied.clauses === 1 ? "" : "s"} and ${p.applied.controls} control${p.applied.controls === 1 ? "" : "s"} updated.`
        + (skipped ? ` ${skipped} item${skipped === 1 ? " was" : "s were"} skipped because someone changed ${skipped === 1 ? "it" : "them"} after this proposal was made.` : "")
        + (blocked ? ` ${blocked} item${blocked === 1 ? " was" : "s were"} left alone because a person has decided ${blocked === 1 ? "it" : "them"}.` : "") });
    },
    onError: (e: any) => { setConfirming(false); setMsg({ ok: false, text: errText(e, "Could not apply the proposal.") }); },
  });
  const discard = useMutation({
    mutationFn: () => api.post(`/scope/proposals/${id}/discard`).then((r) => r.data as Proposal),
    onSuccess: after, onError: (e: any) => setMsg({ ok: false, text: errText(e, "Could not discard.") }),
  });

  const p = q.data;
  const items = useMemo(() => (p?.items ?? []).filter((i) => kind === "ALL" || i.target_kind === kind), [p, kind]);
  if (q.isLoading) return <Loading />;
  if (!p) return <Card>Proposal not found. <Link to="/scope?tab=proposals" className="text-accent hover:underline">Back to proposals</Link></Card>;

  const open = p.status === "OPEN" && editable;
  // An accepted item a person has decided since is shown as a conflict: apply leaves it alone.
  const accepted = p.items.filter((i) => i.decision === "ACCEPTED" && i.group !== "unchanged" && i.group !== "conflict");
  const pendingSafe = p.items.filter((i) => i.decision === "PENDING" && (i.group === "applicable" || i.group === "not_applicable"));
  const s = p.summary;
  const needs = s.needs ?? [];

  return (
    <>
      <Link to="/scope?tab=proposals" className="mb-3 inline-flex items-center gap-1 text-label text-txt2 hover:underline"><ArrowLeft size={14} /> Scope & SoA profile</Link>
      <PageHead eyebrow={`SoA proposal · ${p.framework?.name ?? "framework"}`} title="Review proposed applicability"
        lead={`Made ${p.created_at.slice(0, 16).replace("T", " ")} from scope profile revision ${p.profile_revision_no ?? "—"}. Nothing changes until you apply accepted items.`}
        action={<Pill tone={p.status === "OPEN" ? "info" : p.status === "APPLIED" ? "ok" : "na"}>{p.status.toLowerCase()}</Pill>} />

      {p.profile_changed_since && p.status === "OPEN" && (
        <div className="mb-4 flex items-center gap-2 rounded-md border border-warn bg-warn-bg px-3 py-2 text-label text-warn">
          <AlertTriangle size={15} /> The scope profile has changed since this proposal was made. Make a new proposal to see the latest answers.
        </div>
      )}
      {msg && <div role={msg.ok ? undefined : "alert"} className={cn("mb-4 rounded-md px-3 py-2 text-label", msg.ok ? "bg-ok-bg text-ok" : "bg-bad-bg text-bad")}>{msg.text}</div>}

      <Card className="mb-4 grid grid-cols-2 gap-4 md:grid-cols-5" >
        {([["Out of scope", s.not_applicable], ["Applicable", s.applicable], ["Decided by a person", s.conflict],
           ["Already as proposed", s.unchanged], ["Needs an answer", s.needs_answers]] as const).map(([l, n]) => (
          <div key={l}><div className="eyebrow">{l}</div><div className="mt-1 text-xl font-semibold tnum">{n ?? 0}</div></div>
        ))}
      </Card>

      {open && (
        <div className="mb-4 flex flex-wrap items-center gap-2">
          <button className="btn" disabled={!pendingSafe.length || decide.isPending}
            onClick={() => decide.mutate({ decision: "ACCEPTED", all_changes: true })}>
            Accept all changes ({pendingSafe.length})</button>
          <button className="btn btn-primary" disabled={!accepted.length || apply.isPending} onClick={() => setConfirming(true)}>
            Apply {accepted.length} accepted</button>
          <button className="btn ml-auto" disabled={discard.isPending} onClick={() => discard.mutate()}>Discard proposal</button>
        </div>
      )}

      <div className="mb-3 flex flex-wrap items-center gap-2 text-label">
        {(["ALL", "CLAUSE", "CONTROL"] as const).map((k) => (
          <button key={k} onClick={() => setKind(k)} aria-pressed={kind === k}
            className={cn("rounded-md border px-2.5 py-1", kind === k ? "border-accent text-ink" : "border-bd text-txt2")}>
            {k === "ALL" ? `Everything (${p.items.length})` : k === "CLAUSE" ? `SoA clauses (${s.clauses})` : `Controls (${s.controls})`}</button>
        ))}
        <label className="ml-auto flex items-center gap-1.5 text-txt2">
          <input type="checkbox" checked={showUnchanged} onChange={(e) => setShowUnchanged(e.target.checked)} /> Show items already as proposed</label>
      </div>

      {ORDER.filter((g) => showUnchanged || g !== "unchanged").map((g) => {
        const rows = items.filter((i) => i.group === g);
        if (!rows.length) return null;
        return (
          <section key={g} className="mb-4" data-group={g}>
            <h2 className="mb-1.5 flex items-center gap-2 text-sm font-semibold">
              {g === "conflict" && <AlertTriangle size={15} className="text-warn" />}{GROUP_LABEL[g]} <span className="text-txt3">({rows.length})</span></h2>
            {g === "conflict" && <p className="mb-2 text-caption text-txt3">The rules disagree with a decision a person made. A proposal never
              changes these; if the scope calls for it, change the clause on the SoA page or the control on its own page.</p>}
            <div className="rounded-xl border border-bd bg-paper">
              {rows.map((it) => (
                <Row key={it.id} it={it} open={open} busy={decide.isPending} fid={p.framework?.id}
                  onDecide={(d) => decide.mutate({ decision: d, item_ids: [it.id] })} />
              ))}
            </div>
          </section>
        );
      })}

      {needs.length > 0 && (
        <section className="mb-4">
          <h2 className="mb-1.5 text-sm font-semibold">Left for you to decide ({needs.length})</h2>
          <p className="mb-2 text-caption text-txt3">These depend on a question nobody has answered yet, so nothing is proposed for them.</p>
          <div className="rounded-xl border border-dashed border-bd bg-paper px-4 py-2 text-label">
            {needs.map((n) => (
              <div key={`${n.target_kind}-${n.ref}`} className="flex gap-3 py-1">
                <span className="w-24 shrink-0 font-mono">{n.ref}</span>
                <span className="flex-1 text-txt2">{n.title}</span>
                <span className="text-caption text-txt3">needs: {n.questions.join(", ")}</span>
              </div>
            ))}
            <Link to="/scope" className="mt-1 inline-block text-accent hover:underline">Answer the questionnaire</Link>
          </div>
        </section>
      )}

      <Modal open={confirming} onClose={() => setConfirming(false)} title="Apply accepted changes">
        <p className="text-sm">Write {accepted.length} accepted change{accepted.length === 1 ? "" : "s"} to the {p.framework?.name} SoA and the control library?
          Out-of-scope controls become dormant; their implementation status is kept. Items someone changed or decided since this proposal are left alone.</p>
        <div className="mt-4 flex justify-end gap-2">
          <button className="btn" onClick={() => setConfirming(false)}>Cancel</button>
          <button className="btn btn-primary" disabled={apply.isPending} onClick={() => apply.mutate()}>{apply.isPending ? "Applying…" : "Apply"}</button>
        </div>
      </Modal>
    </>
  );
}

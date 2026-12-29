import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useNavigate } from "react-router-dom";
import { Lock, Plus } from "lucide-react";
import { api, errText, get } from "../../lib/api";
import { useCan } from "../../lib/auth";
import { cn, Empty, inputCls, Loading, Modal, PageHead, Pill, Table, Td } from "../../lib/ui";
import { fmtDay } from "../../lib/answerLibrary";
import { Campaign, pct, STATUS_LABEL, STATUS_TONE } from "./shared";
import { SectionTabs } from "../../components/SectionTabs"; // [1.6.0 #85]
import { ACCESS_TABS } from "../../components/nav";

// #32 — periodic checks of who has access to each system (mockup 07).

type ListResponse = {
  summary: { open_campaigns: number; awaiting_decision: number; revoke_to_action: number;
             completed_this_year: number };
  campaigns: (Campaign & { source_count: number })[];
};
type PersonOpt = { id: string; full_name: string; email: string };

function Tile({ label, value, tone, sub, testid }: {
  label: string; value: number; tone?: string; sub?: string; testid: string;
}) {
  return (
    <div className="card p-4" data-testid={testid}>
      <div className="eyebrow">{label}</div>
      <div className={cn("mt-2 text-[28px] font-semibold leading-none tnum", tone)}>{value}</div>
      {sub && <div className="mt-2 text-caption text-txt3">{sub}</div>}
    </div>
  );
}

export default function AccessReviews() {
  const can = useCan();
  const canAdd = can("access_reviews", "add");
  const canEdit = can("access_reviews", "edit");
  const nav = useNavigate();
  const [creating, setCreating] = useState(false);
  const { data, isLoading } = useQuery({
    queryKey: ["access-reviews"], queryFn: () => get<ListResponse>("/access-reviews"),
  });
  const s = data?.summary;
  const rows = data?.campaigns ?? [];

  return (
    <>
      <SectionTabs label="Access" tabs={ACCESS_TABS} />
      <PageHead eyebrow="Organisation" title="Access reviews"
        lead="Periodic checks of who has access to each system. Import the account list as a CSV, decide keep or revoke for each account, and keep the result as audit evidence."
        action={canAdd ? (
          <button className="btn btn-primary disabled:cursor-not-allowed disabled:opacity-50" data-testid="ar-new" onClick={() => setCreating(true)}>
            <Plus size={16} strokeWidth={2.4} /> New campaign</button>
        ) : undefined} />

      {!canEdit && (
        <div data-testid="ar-view-only"
          className="card mb-4 flex items-center gap-2.5 px-4 py-2.5 text-label text-txt2">
          <Lock size={15} className="shrink-0 text-txt3" />
          View only. You can read campaigns and download the evidence pack, but running a review needs permission to edit access reviews.
        </div>
      )}

      {isLoading || !s ? <Loading /> : (
        <>
          <div className="mb-4 grid grid-cols-2 gap-3 lg:grid-cols-4">
            <Tile testid="ar-tile-open" label="Open campaigns" value={s.open_campaigns} />
            <Tile testid="ar-tile-awaiting" label="Entries awaiting decision" value={s.awaiting_decision}
              tone={s.awaiting_decision ? "text-warn" : undefined} />
            <Tile testid="ar-tile-revoke" label="Revoke decisions to action" value={s.revoke_to_action}
              tone={s.revoke_to_action ? "text-bad" : undefined} sub="in open campaigns" />
            <Tile testid="ar-tile-completed" label="Completed this year" value={s.completed_this_year}
              tone={s.completed_this_year ? "text-ok" : undefined} />
          </div>

          {rows.length === 0 ? (
            <Empty>{canAdd ? "No access reviews yet. Start one with New campaign." : "No access reviews yet."}</Empty>
          ) : (
            <Table head={["Campaign", "Sources", "Due", "Decided", "Status"]}>
              {rows.map((c) => {
                const p = pct(c.counts);
                return (
                  <tr key={c.id} data-testid="ar-row" data-status={c.status}
                    onClick={() => nav(`/access-reviews/${c.id}`)}
                    className={cn("cursor-pointer hover:bg-canvas", c.status === "CANCELLED" && "opacity-60")}>
                    <Td className="max-w-[360px]">
                      <div className="font-medium">{c.name}</div>
                      <div className="text-caption text-txt3">Owner: {c.owner_name ?? "not set"}</div>
                    </Td>
                    <Td className="whitespace-nowrap">
                      {c.source_count === 0 ? <span className="text-txt3">No sources yet</span>
                        : `${c.source_count} source${c.source_count === 1 ? "" : "s"} · ${c.counts.total} accounts`}
                    </Td>
                    <Td className="whitespace-nowrap tnum">{c.due_at ? fmtDay(c.due_at) : "—"}</Td>
                    <Td className="min-w-[160px]">
                      <div className="flex items-center gap-2">
                        <div className="h-1.5 w-24 overflow-hidden rounded-full bg-bd">
                          <div className={cn("h-full rounded-full", p === 100 ? "bg-ok" : "bg-accent")}
                            style={{ width: `${p}%` }} />
                        </div>
                        <span className="text-caption text-txt2 tnum">{p}%</span>
                      </div>
                    </Td>
                    <Td><Pill tone={STATUS_TONE[c.status]}>{STATUS_LABEL[c.status]}</Pill></Td>
                  </tr>
                );
              })}
            </Table>
          )}
        </>
      )}

      {creating && <CampaignModal onClose={() => setCreating(false)}
        onSaved={(id) => { setCreating(false); nav(`/access-reviews/${id}`); }} />}
    </>
  );
}

/** Create a campaign, or edit one (when `campaign` is given). */
export function CampaignModal({ campaign, onClose, onSaved }: {
  campaign?: Campaign; onClose: () => void; onSaved: (id: string) => void;
}) {
  const qc = useQueryClient();
  const can = useCan();
  const people = useQuery({
    queryKey: ["people", "for-owner"], queryFn: () => get<PersonOpt[]>("/people?state=ACTIVE"),
    enabled: can("people", "view"),
  });
  const [name, setName] = useState(campaign?.name ?? "");
  const [description, setDescription] = useState(campaign?.description ?? "");
  const [due, setDue] = useState((campaign?.due_at ?? "").slice(0, 10));
  const [owner, setOwner] = useState(campaign?.owner_person_id ?? "");
  const [err, setErr] = useState("");
  const save = useMutation({
    mutationFn: async () => {
      const body = { name, description: description || null, due_at: due || null, owner_person_id: owner || null };
      if (campaign) {
        await api.patch(`/access-reviews/${campaign.id}`, body);
        return campaign.id;
      }
      return (await api.post<{ id: string }>("/access-reviews", body)).data.id;
    },
    onSuccess: (id) => {
      qc.invalidateQueries({ queryKey: ["access-reviews"] });
      qc.invalidateQueries({ queryKey: ["access-review", id] });
      onSaved(id);
    },
    onError: (e) => setErr(errText(e, "Could not save this campaign.")),
  });
  return (
    <Modal open onClose={onClose} title={campaign ? "Edit campaign" : "New access review campaign"}>
      <form className="flex flex-col gap-3" onSubmit={(e) => { e.preventDefault(); save.mutate(); }}>
        <label className="text-label font-medium">Name
          <input className={cn(inputCls, "mt-1")} value={name} onChange={(e) => setName(e.target.value)}
            placeholder="Q4 2026 privileged access review" aria-label="Campaign name" maxLength={200} autoFocus />
        </label>
        <label className="text-label font-medium">Description
          <textarea className={cn(inputCls, "mt-1")} rows={3} value={description}
            onChange={(e) => setDescription(e.target.value)} aria-label="Description" />
        </label>
        <div className="grid grid-cols-2 gap-3">
          <label className="text-label font-medium">Due date
            <input type="date" className={cn(inputCls, "mt-1")} value={due} onChange={(e) => setDue(e.target.value)}
              aria-label="Due date" />
          </label>
          <label className="text-label font-medium">Owner
            <select className={cn(inputCls, "mt-1")} value={owner} onChange={(e) => setOwner(e.target.value)}
              aria-label="Owner" disabled={!can("people", "view")}>
              <option value="">Not set</option>
              {(people.data ?? []).map((p) => <option key={p.id} value={p.id}>{p.full_name}</option>)}
            </select>
          </label>
        </div>
        {err && <div role="alert" className="text-label text-bad">{err}</div>}
        <div className="mt-2 flex justify-end gap-2">
          <button type="button" className="btn disabled:cursor-not-allowed disabled:opacity-50" onClick={onClose}>Cancel</button>
          <button type="submit" className="btn btn-primary disabled:cursor-not-allowed disabled:opacity-50" data-testid="ar-save-campaign"
            disabled={!name.trim() || save.isPending}>{campaign ? "Save changes" : "Create campaign"}</button>
        </div>
      </form>
    </Modal>
  );
}

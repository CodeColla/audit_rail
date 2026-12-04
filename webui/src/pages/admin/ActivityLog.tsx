import { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { downloadFile, get, errText } from "../../lib/api";
import { Card, Empty, Loading, Table, Td, inputCls } from "../../lib/ui";

type Row = {
  created_at: string; seq: number; actor_kind: string; actor_user_id: string | null;
  actor_name: string | null; actor_email: string | null; actor_label: string | null;
  action: string; entity_type: string | null; entity_id: string | null; detail: string | null;
};
type Page = { total: number; rows: Row[] };
type Actor = { user_id: string; name: string };
type Filters = { date_from: string; date_to: string; actor_user_id: string;
                 action: string; entity_type: string; entity_id: string };

const EMPTY: Filters = { date_from: "", date_to: "", actor_user_id: "", action: "", entity_type: "", entity_id: "" };

// Empty fields are dropped so the URL carries only the filters the user actually set.
function toQuery(f: Filters, extra: Record<string, string> = {}): string {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries({ ...f, ...extra })) if (v) p.set(k, v);
  return p.toString();
}

// The export refuses (400) with a readable message; a blob response hides that message
// from errText, so read it out of the blob here.
async function readError(e: any): Promise<string> {
  const data = e?.response?.data;
  if (data instanceof Blob) {
    try { const j = JSON.parse(await data.text()); if (typeof j.detail === "string") return j.detail; } catch { /* not JSON */ }
  }
  return errText(e, "Download failed.");
}

export default function ActivityLog() {
  const [draft, setDraft] = useState<Filters>(EMPTY);
  const [applied, setApplied] = useState<Filters>(EMPTY);
  const [exportError, setExportError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const qs = useMemo(() => toQuery(applied, { limit: "100" }), [applied]);
  const preview = useQuery({ queryKey: ["activity", qs], queryFn: () => get<Page>(`/activity?${qs}`) });
  const actors = useQuery({ queryKey: ["activity-actors"], queryFn: () => get<Actor[]>("/activity/actors") });

  const set = (k: keyof Filters) => (e: React.ChangeEvent<HTMLInputElement | HTMLSelectElement>) =>
    setDraft({ ...draft, [k]: e.target.value });

  async function download() {
    setBusy(true); setExportError(null);
    try {
      const q = toQuery(applied);
      await downloadFile(`/activity/export.csv${q ? `?${q}` : ""}`, "activity-log.csv");
    } catch (e) {
      setExportError(await readError(e));
    } finally {
      setBusy(false);
    }
  }

  const rows = preview.data?.rows ?? [];
  return (
    <section className="mt-10">
      <div className="mb-3 flex flex-wrap items-end justify-between gap-3">
        <div>
          <h2 className="text-body font-semibold">Activity log</h2>
          <p className="text-label text-txt3">Tamper-evident record of changes in this organisation. Times are UTC.</p>
        </div>
        <button type="button" onClick={download} disabled={busy} className="btn btn-primary disabled:opacity-50">
          {busy ? "Preparing…" : "Download CSV"}
        </button>
      </div>

      <Card className="mb-4">
        <form className="grid grid-cols-1 gap-3 md:grid-cols-3 lg:grid-cols-6"
              onSubmit={(e) => { e.preventDefault(); setApplied(draft); setExportError(null); }}>
          <label className="text-label">From
            <input type="date" aria-label="From" value={draft.date_from} onChange={set("date_from")} className={inputCls + " mt-1"} /></label>
          <label className="text-label">To
            <input type="date" aria-label="To" value={draft.date_to} onChange={set("date_to")} className={inputCls + " mt-1"} /></label>
          <label className="text-label">Actor
            <select aria-label="Actor" value={draft.actor_user_id} onChange={set("actor_user_id")} className={inputCls + " mt-1"}>
              <option value="">Anyone</option>
              {(actors.data ?? []).map((a) => <option key={a.user_id} value={a.user_id}>{a.name}</option>)}
            </select></label>
          <label className="text-label">Action
            <input aria-label="Action" placeholder="e.g. role.updated" value={draft.action} onChange={set("action")} className={inputCls + " mt-1"} /></label>
          <label className="text-label">Entity type
            <input aria-label="Entity type" placeholder="e.g. control" value={draft.entity_type} onChange={set("entity_type")} className={inputCls + " mt-1"} /></label>
          <label className="text-label">Entity id
            <input aria-label="Entity id" value={draft.entity_id} onChange={set("entity_id")} className={inputCls + " mt-1"} /></label>
          <div className="flex gap-2 md:col-span-3 lg:col-span-6">
            <button type="submit" className="btn">Apply filters</button>
            <button type="button" className="btn" onClick={() => { setDraft(EMPTY); setApplied(EMPTY); setExportError(null); }}>Clear</button>
          </div>
        </form>
      </Card>

      {exportError && <div role="alert" className="mb-3 rounded-md bg-bad-bg px-3 py-2 text-label text-bad">{exportError}</div>}

      {preview.isLoading ? <Loading /> : rows.length === 0 ? <Empty>No activity matches these filters.</Empty> : (
        <>
          <p className="mb-2 text-label text-txt3">
            Showing the newest {rows.length} of {preview.data?.total.toLocaleString()} matching rows. The CSV contains all of them.
          </p>
          <Table head={["When (UTC)", "Who", "Action", "Entity", "Detail"]}>
            {rows.map((r) => (
              <tr key={r.seq} className="hover:bg-canvas">
                <Td className="whitespace-nowrap tnum">{r.created_at.replace("T", " ").replace("Z", "")}</Td>
                <Td>{r.actor_name ?? r.actor_email ?? r.actor_label ?? r.actor_kind}</Td>
                <Td className="font-mono text-label">{r.action}</Td>
                <Td>{r.entity_type ? `${r.entity_type}${r.entity_id ? ` · ${r.entity_id.slice(0, 8)}` : ""}` : "—"}</Td>
                <Td className="max-w-[28rem] truncate font-mono text-label text-txt3" >{r.detail ?? ""}</Td>
              </tr>
            ))}
          </Table>
        </>
      )}
    </section>
  );
}

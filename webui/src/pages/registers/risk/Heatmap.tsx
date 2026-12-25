import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { get } from "../../../lib/api";
import { Card, cn, Empty, inputCls, Loading, Pill, Segment } from "../../../lib/ui";
import { APPROVAL_TONE, Band, BandChip, Basis, onBasis, RiskSummary, ScaleLevel, tint, titleCase } from "./shared";

type Cell = {
  likelihood: number; impact: number; score: number; band: string | null; colour: string | null;
  count: number; risk_ids: string[];
};
type HeatmapData = {
  basis: "inherent" | "residual"; matrix_size: number; bands: Band[]; appetite_max_score: number;
  likelihood: ScaleLevel[]; impact: ScaleLevel[]; cells: Cell[]; unscored: number; risks: RiskSummary[];
};

const key = (l: number, i: number) => `${l}-${i}`;
const pos = (r: RiskSummary, b: Basis): [number, number] | null => {
  const { l, i } = onBasis(r, b);
  return l != null && i != null ? [l, i] : null;
};

/**
 * #66 — the 5x5 heatmap. Likelihood rows run 5 → 1 top-down, impact columns 1 → 5. Cells are
 * tinted with the organisation's band colour and always print their count, so no cell is read
 * by colour alone. Clicking a cell pins its risks; toggling inherent/residual keeps them pinned
 * and draws a dashed "moved from" ghost where they sat on the other basis.
 */
export function Heatmap() {
  const [basis, setBasis] = useState<Basis>("inherent");
  const [status, setStatus] = useState("OPEN");
  const [pinned, setPinned] = useState<{ ids: string[]; basis: Basis; cell: string } | null>(null);
  const q = useQuery({
    queryKey: ["risk-heatmap", basis, status],
    queryFn: () => get<HeatmapData>(`/risk-assessment/heatmap?${new URLSearchParams({ basis, status })}`),
    placeholderData: keepPreviousData,
  });
  const data = q.data;
  const byId = useMemo(() => new Map((data?.risks ?? []).map((r) => [r.id, r])), [data]);

  if (!data) return <Loading />;
  const cells = new Map(data.cells.map((c) => [key(c.likelihood, c.impact), c]));
  const pinnedRisks = (pinned?.ids ?? []).map((id) => byId.get(id)).filter(Boolean) as RiskSummary[];
  // Cells where the pinned risks sit now, and (after a toggle) where they sat on the other basis.
  const nowCells = new Set(pinnedRisks.map((r) => pos(r, basis)).filter(Boolean).map((p) => key(p![0], p![1])));
  const ghostCells = pinned && pinned.basis !== basis
    ? new Set(pinnedRisks.map((r) => pos(r, pinned.basis)).filter(Boolean).map((p) => key(p![0], p![1])))
    : new Set<string>();
  const label = (axis: ScaleLevel[], n: number) => axis.find((x) => x.level === n)?.label ?? String(n);

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center gap-3">
        <Segment value={basis} onChange={(v) => setBasis(v as Basis)} options={[
          { v: "inherent", label: "Inherent", tone: "info" },
          { v: "residual", label: "Residual", tone: "info" }]} />
        <label className="flex items-center gap-2 text-label text-txt2">Status
          <select aria-label="Status" value={status} onChange={(e) => setStatus(e.target.value)}
            className={cn(inputCls, "w-auto py-1.5")}>
            <option value="OPEN">Open</option><option value="CLOSED">Closed</option>
            <option value="all">All</option>
          </select></label>
        {data.unscored > 0 && (
          <span className="text-label text-txt3">{data.unscored} risk{data.unscored === 1 ? "" : "s"} not scored on this basis</span>)}
      </div>

      <div className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_320px]">
        <Card>
          <div className="eyebrow mb-3">{basis === "inherent" ? "Inherent risk (before treatment)" : "Residual risk (after treatment)"}</div>
          <div className="flex gap-2">
            <div className="flex w-5 items-center justify-center">
              <span className="-rotate-90 whitespace-nowrap text-caption font-semibold text-txt2">Likelihood →</span>
            </div>
            <div className="min-w-0 flex-1">
              <div role="grid" aria-label={`${basis} risk heatmap`} className="grid grid-cols-[110px_repeat(5,minmax(0,1fr))] gap-[2px]">
                {[5, 4, 3, 2, 1].map((l) => (
                  <div key={l} role="row" className="contents">
                    <div className="flex items-center pr-2 text-right text-caption text-txt2" title={label(data.likelihood, l)}>
                      <span className="w-full truncate"><b className="tnum">{l}</b> {label(data.likelihood, l)}</span>
                    </div>
                    {[1, 2, 3, 4, 5].map((i) => {
                      const c = cells.get(key(l, i))!;
                      const k = key(l, i);
                      const selected = pinned?.basis === basis && pinned.cell === k;
                      const hasPinned = nowCells.has(k) && !selected;
                      const ghost = ghostCells.has(k) && !nowCells.has(k);
                      return (
                        <button key={i} role="gridcell" type="button"
                          onClick={() => setPinned(c.count ? { ids: c.risk_ids, basis, cell: k } : null)}
                          title={`Likelihood ${l} × Impact ${i} = ${c.score} · ${titleCase(c.band)} · ${c.count} risk${c.count === 1 ? "" : "s"}`}
                          aria-label={`Likelihood ${l}, impact ${i}, score ${c.score}, ${titleCase(c.band)}, ${c.count} risks`}
                          className={cn("relative flex aspect-[4/3] min-h-[52px] flex-col items-center justify-center rounded-[4px] border-l-4 text-ink transition-shadow hover:ring-2 hover:ring-ink/20",
                            selected && "ring-2 ring-ink", hasPinned && "ring-2 ring-accent",
                            ghost && "outline-dashed outline-2 outline-offset-[-4px] outline-txt2")}
                          style={{ background: tint(c.colour, c.count ? "55" : "22"), borderLeftColor: c.colour ?? "transparent" }}>
                          <span className={cn("tnum text-lg font-semibold leading-none", !c.count && "text-txt3")}>{c.count || "·"}</span>
                          <span className="mt-1 text-micro text-txt2 tnum">{c.score}</span>
                          {ghost && <span className="absolute top-1 text-micro font-semibold text-txt2">moved from</span>}
                        </button>);
                    })}
                  </div>))}
                <div />
                {[1, 2, 3, 4, 5].map((i) => (
                  <div key={i} className="truncate pt-1 text-center text-caption text-txt2" title={label(data.impact, i)}>
                    <b className="tnum">{i}</b> {label(data.impact, i)}</div>))}
              </div>
              <div className="mt-1 text-center text-caption font-semibold text-txt2">Impact →</div>
            </div>
          </div>
          <div className="mt-4 flex flex-wrap items-center gap-2 border-t border-bd pt-3">
            {data.bands.map((b) => (
              <span key={b.band} className="inline-flex items-center gap-1.5 text-caption text-txt2">
                <span className="h-3 w-3 rounded-sm" style={{ background: b.colour }} />
                <b className="text-ink">{titleCase(b.band)}</b> {b.min_score}–{b.max_score}
              </span>))}
            <span className="ml-auto text-caption text-txt3">Risk appetite: score ≤ {data.appetite_max_score}</span>
          </div>
        </Card>

        <Card className="self-start">
          <div className="mb-2 flex items-center justify-between">
            <div className="eyebrow">{pinned ? `${pinnedRisks.length} risk${pinnedRisks.length === 1 ? "" : "s"}` : "Risks in a cell"}</div>
            {pinned && <button onClick={() => setPinned(null)} className="text-caption text-txt3 hover:underline">Clear</button>}
          </div>
          {!pinned ? (
            <p className="text-label text-txt3">Click a cell to list its risks. Toggle Inherent / Residual to see where they move.</p>
          ) : pinnedRisks.length === 0 ? (
            <Empty>None of these risks match the current filter.</Empty>
          ) : (
            <div className="flex flex-col">
              {pinnedRisks.map((r) => {
                const p = pos(r, basis);
                const s = onBasis(r, basis);
                return (
                  <Link key={r.id} to={`/risks/view/${r.id}`}
                    className="flex flex-col gap-1 border-t border-bd py-2 text-label first:border-t-0 hover:bg-canvas">
                    <span className="font-medium text-ink">
                      {r.reference && <span className="mr-1.5 font-mono text-txt3">{r.reference}</span>}{r.title}</span>
                    <span className="flex flex-wrap items-center gap-1.5 text-caption text-txt2">
                      <BandChip band={s.band} colour={s.colour} score={s.score} />
                      {p ? <span className="tnum">L{p[0]} × I{p[1]}</span> : <span>not scored</span>}
                      <Pill tone={APPROVAL_TONE[r.approval_status]}>{titleCase(r.approval_status)}</Pill>
                      {r.owner_name && <span>· {r.owner_name}</span>}
                    </span>
                  </Link>);
              })}
            </div>
          )}
        </Card>
      </div>
    </div>
  );
}

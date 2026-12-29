import { useCallback, useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { CalendarRange, ChevronLeft, ChevronRight, Download, Plus } from "lucide-react";
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { blobErrText, downloadFile, errText, get } from "../../lib/api";
import { cn, Empty, Loading, Modal } from "../../lib/ui";
import { useCan } from "../../lib/auth";
import { ComplianceActivities } from "../admin/AnnualCalendar";
import { AgendaList } from "./AgendaList";
import { CustomEventDrawer, DayListModal, EventDrawer, EventFormModal } from "./EventDrawer";
import { LayerDot } from "./EventPill";
import { MonthGrid } from "./MonthGrid";
import { OccurrenceDrawer } from "./OccurrenceDrawer";
import { WeekGrid } from "./WeekGrid";
import { YearGrid } from "./YearGrid";
import {
  Feed, FeedEvent, LAYERS, LAYERS_KEY, LAYER_META, Layer, STATUS_META, VIEWS, View, byDay, isDay,
  monthLabel, parseLayers, periodLabel, rangeFor, step, todayDay,
} from "./model";

/**
 * 1.6.0 #91 — the Cyber calendar: the Tasks page's "Cyber calendar" tab (`/tasks?tab=calendar`).
 *
 * One feed (GET /cyber-calendar/events) for the visible range, every layer at once, so the
 * layer toggles and their counts are instant and never refetch. Everything a link might want
 * to reopen lives in the URL: `view`, `date` (any day in the period), `layers`, and `event` /
 * `occurrence` for an open drawer. A browser with no `layers` in the URL gets the last set it
 * used (localStorage), so someone who only cares about compliance keeps it that way.
 */

function readStoredLayers(): Layer[] | null {
  try { return parseLayers(localStorage.getItem(LAYERS_KEY)); } catch { return null; }
}

const ICON_BTN = "grid h-9 w-9 place-items-center rounded-md border border-bd bg-paper text-txt2 transition-colors hover:bg-canvas hover:text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent/60";

function ViewSwitch({ view, onChange }: { view: View; onChange: (v: View) => void }) {
  return (
    <div role="group" aria-label="Calendar view" className="inline-flex rounded-lg border border-bd bg-canvas p-0.5">
      {VIEWS.map((v) => (
        <button key={v} type="button" aria-pressed={view === v} onClick={() => onChange(v)}
          className={cn("rounded-md px-3 py-1.5 text-label font-semibold capitalize transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent/60",
            view === v ? "bg-paper text-ink shadow-card" : "text-txt2 hover:text-ink")}>
          {v}</button>))}
    </div>
  );
}

function LayerToggle({ layer, on, count, onToggle }: {
  layer: Layer; on: boolean; count: number; onToggle: () => void;
}) {
  const meta = LAYER_META[layer];
  return (
    <button type="button" aria-pressed={on} onClick={onToggle} title={meta.hint}
      aria-label={`${meta.label}: ${count} item${count === 1 ? "" : "s"} (${meta.hint})`}
      className={cn("inline-flex items-center gap-2 rounded-full border py-1 pl-2.5 pr-1.5 text-label font-semibold transition-colors",
        "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent/60",
        on ? cn(meta.chipOn, "text-ink") : "border-bd bg-paper text-txt3 hover:border-hair hover:text-txt2")}>
      <span aria-hidden className={cn("h-2.5 w-2.5 rounded-full transition-colors",
        on ? meta.dot : "bg-transparent ring-[1.5px] ring-inset ring-current")} />
      {meta.label}
      <span className={cn("min-w-[22px] rounded-full px-1.5 py-px text-center text-caption tabular-nums",
        on ? "bg-paper/90 text-txt2" : "bg-canvas text-txt3")}>{count}</span>
    </button>
  );
}

function Legend() {
  return (
    <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-caption text-txt3" aria-hidden>
      {LAYERS.map((l) => (
        <span key={l} className="inline-flex items-center gap-1.5"><LayerDot layer={l} /> {LAYER_META[l].label}</span>))}
      <span className="h-3 w-px bg-bd" />
      {(["overdue", "due", "done"] as const).map((s) => {
        const Icon = STATUS_META[s].icon!;
        return <span key={s} className="inline-flex items-center gap-1"><Icon size={12} strokeWidth={2.4} className={STATUS_META[s].iconCls} /> {STATUS_META[s].label}</span>;
      })}
    </div>
  );
}

export default function CyberCalendar() {
  const can = useCan();
  const [params, setParams] = useSearchParams();
  const today = todayDay();
  const rawView = params.get("view") as View | null;
  const view: View = rawView && VIEWS.includes(rawView) ? rawView : "month";
  const rawDate = params.get("date");
  const anchor = isDay(rawDate) ? rawDate : today;
  const [stored, setStored] = useState<Layer[] | null>(readStoredLayers);
  const layers = parseLayers(params.get("layers")) ?? stored ?? LAYERS;
  const occurrenceId = params.get("occurrence");
  const eventId = params.get("event");

  const [selected, setSelected] = useState<FeedEvent | null>(null);
  const [dayOpen, setDayOpen] = useState<string | null>(null);
  const [creating, setCreating] = useState<{ day?: string } | null>(null);
  const [panel, setPanel] = useState(false);
  const [panelBusy, setPanelBusy] = useState(false);
  const [exportErr, setExportErr] = useState("");
  const [exporting, setExporting] = useState(false);

  const update = useCallback((patch: Record<string, string | null>) => {
    setParams((cur) => {
      const next = new URLSearchParams(cur);
      next.set("tab", "calendar");
      for (const [k, v] of Object.entries(patch)) { if (v === null) next.delete(k); else next.set(k, v); }
      return next;
    }, { replace: true });
  }, [setParams]);

  const toggleLayer = (l: Layer) => {
    const next = layers.includes(l) ? layers.filter((x) => x !== l) : LAYERS.filter((x) => x === l || layers.includes(x));
    try { localStorage.setItem(LAYERS_KEY, next.join(",")); } catch { /* private mode: URL still holds it */ }
    setStored(next);
    update({ layers: next.length === LAYERS.length ? null : next.join(",") });
  };
  const showAll = () => {
    try { localStorage.setItem(LAYERS_KEY, LAYERS.join(",")); } catch { /* ignore */ }
    setStored(LAYERS);
    update({ layers: null });
  };

  const { lo, hi } = rangeFor(view, anchor);
  const feed = useQuery({
    queryKey: ["cyber-calendar", lo, hi],
    queryFn: () => get<Feed>(`/cyber-calendar/events?from=${lo}&to=${hi}`),
    placeholderData: keepPreviousData,
  });
  const all = feed.data?.events ?? [];
  const counts = useMemo(() => Object.fromEntries(LAYERS.map((l) => [l, all.filter((e) => e.layer === l).length])) as Record<Layer, number>, [all]);
  const visible = useMemo(() => all.filter((e) => layers.includes(e.layer)), [all, layers]);
  const days = useMemo(() => byDay(visible, lo, hi), [visible, lo, hi]);
  const summary = useMemo(() => {
    const ids = new Set<string>();
    let overdue = 0, due = 0;
    for (const e of visible) {
      // Month view also fetches its spill-over days; the summary speaks for the period itself.
      const inPeriod = view !== "month" || (e.end.slice(0, 7) >= anchor.slice(0, 7) && e.start.slice(0, 7) <= anchor.slice(0, 7));
      if (!inPeriod || ids.has(e.id)) continue;
      ids.add(e.id);
      if (e.status === "overdue") overdue++;
      if (e.status === "due") due++;
    }
    return { n: ids.size, overdue, due };
  }, [visible, view, anchor]);
  const truncated = Object.entries(feed.data?.truncated ?? {}).filter(([, v]) => v).map(([k]) => LAYER_META[k as Layer].label);

  const open = (e: FeedEvent) => {
    setDayOpen(null);
    if (e.source === "occurrence") update({ occurrence: e.record_id });
    else if (e.source === "custom_event") update({ event: e.record_id });
    else setSelected(e);
  };

  async function exportIcs() {
    setExportErr(""); setExporting(true);
    try {
      await downloadFile(`/cyber-calendar/export.ics?from=${lo}&to=${hi}&layers=${layers.join(",")}`,
        `cyber-calendar-${lo}-to-${hi}.ics`);
    } catch (e: any) {
      setExportErr(await blobErrText(e, "Could not export the calendar."));
    } finally { setExporting(false); }
  }

  const isCurrent = lo <= today && today <= hi && (view !== "month" || anchor.slice(0, 7) === today.slice(0, 7));
  const empty = (
    <Empty>
      <div className="mx-auto flex max-w-sm flex-col items-center gap-2">
        <CalendarRange size={22} className="text-txt3" aria-hidden />
        <div className="font-medium text-txt2">Nothing scheduled in {view === "year" ? anchor.slice(0, 4) : monthLabel(anchor)}</div>
        <p className="text-caption">Due tasks, compliance activities, reviews, renewals and events appear here as they are planned.</p>
      </div>
    </Empty>
  );

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-col gap-3 rounded-xl border border-bd bg-paper p-3 shadow-card sm:p-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex min-w-0 flex-wrap items-center gap-2">
            <button type="button" onClick={() => update({ date: null })} disabled={isCurrent}
              className="btn h-9 py-0 disabled:opacity-50">Today</button>
            <button type="button" onClick={() => update({ date: step(view, anchor, -1) })} className={ICON_BTN}
              aria-label={`Previous ${view === "agenda" ? "month" : view}`}><ChevronLeft size={17} /></button>
            <button type="button" onClick={() => update({ date: step(view, anchor, 1) })} className={ICON_BTN}
              aria-label={`Next ${view === "agenda" ? "month" : view}`}><ChevronRight size={17} /></button>
            <div className="ml-1.5 min-w-[10rem]">
              <h2 className="text-title font-semibold text-ink" aria-live="polite">{periodLabel(view, anchor)}</h2>
              <p className="text-caption text-txt3">
                {feed.isLoading ? "Loading…" : summary.n === 0 ? "Nothing scheduled" : (
                  <>
                    {summary.n} item{summary.n === 1 ? "" : "s"}
                    {summary.overdue > 0 && <span className="font-semibold text-bad"> · {summary.overdue} overdue</span>}
                    {summary.due > 0 && <span className="font-semibold text-warn"> · {summary.due} due soon</span>}
                  </>)}
              </p>
            </div>
          </div>
          <ViewSwitch view={view} onChange={(v) => update({ view: v === "month" ? null : v })} />
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-bd pt-3">
          <div role="group" aria-label="Layers" className="flex flex-wrap items-center gap-2">
            {LAYERS.map((l) => (
              <LayerToggle key={l} layer={l} on={layers.includes(l)} count={counts[l]} onToggle={() => toggleLayer(l)} />))}
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button type="button" onClick={exportIcs} disabled={exporting || layers.length === 0}
              className="btn disabled:opacity-50" title="Download what is on screen as an .ics file">
              <Download size={15} /> {exporting ? "Exporting…" : "Export .ics"}</button>
            <button type="button" onClick={() => setPanel(true)} className="btn">Compliance activities</button>
            {can("tasks", "add") && (
              <button type="button" onClick={() => setCreating({})} className="btn btn-primary">
                <Plus size={15} strokeWidth={2.4} /> New event</button>)}
          </div>
        </div>
        {exportErr && <div role="alert" className="rounded-md bg-bad-bg px-3 py-2 text-label text-bad">{exportErr}</div>}
      </div>

      {truncated.length > 0 && (
        <div role="status" className="rounded-md bg-warn-bg px-3 py-2 text-label text-warn">
          {truncated.join(" and ")}: only the first 2,000 items in this period are shown. Pick a shorter view to see the rest.
        </div>)}

      {feed.isLoading ? <Loading /> : feed.isError ? (
        <div role="alert" className="rounded-md bg-bad-bg px-3 py-2 text-label text-bad">
          {errText(feed.error, "Could not load the calendar.")}</div>
      ) : layers.length === 0 ? (
        <Empty>
          <div className="flex flex-col items-center gap-3">
            <span>Every layer is switched off.</span>
            <button type="button" onClick={showAll} className="btn">Show all layers</button>
          </div>
        </Empty>
      ) : (
        <div className={cn("transition-opacity", feed.isPlaceholderData && "opacity-60")} aria-busy={feed.isFetching}>
          {view === "month" && (
            <MonthGrid lo={lo} hi={hi} month={anchor.slice(0, 7)} today={today} days={days}
              onOpen={open} onDay={setDayOpen} onAdd={can("tasks", "add") ? (d) => setCreating({ day: d }) : undefined} />)}
          {view === "week" && <WeekGrid lo={lo} hi={hi} today={today} days={days} onOpen={open} onDay={setDayOpen} />}
          {view === "year" && (
            <YearGrid year={anchor.slice(0, 4)} today={today} days={days} onDay={setDayOpen}
              onMonth={(first) => update({ view: null, date: first })} />)}
          {view === "agenda" && <AgendaList events={visible} lo={lo} hi={hi} today={today} onOpen={open} empty={empty} />}
        </div>
      )}
      {view !== "agenda" && layers.length > 0 && !feed.isLoading && <Legend />}

      {dayOpen && (
        <DayListModal day={dayOpen} events={days.get(dayOpen) ?? []} onOpen={open} onClose={() => setDayOpen(null)}
          onAdd={can("tasks", "add") ? () => { setCreating({ day: dayOpen }); setDayOpen(null); } : undefined} />)}
      {selected && <EventDrawer e={selected} onClose={() => setSelected(null)} />}
      {occurrenceId && <OccurrenceDrawer id={occurrenceId} onClose={() => update({ occurrence: null })} />}
      {eventId && <CustomEventDrawer id={eventId} onClose={() => update({ event: null })} />}
      {creating && (
        <EventFormModal day={creating.day ?? (lo <= today && today <= hi ? today : anchor)}
          onClose={() => setCreating(null)} />)}
      {panel && (
        <Modal open onClose={panelBusy ? () => {} : () => setPanel(false)} title="Compliance activities" size="xl">
          <p className="mb-4 text-sm text-txt2">
            The recurring obligations behind the Compliance layer. Add or change a series, archive one you no
            longer run, and export the annual calendar as CSV, PDF or ICS.</p>
          <ComplianceActivities initialYear={Number(anchor.slice(0, 4))} onBusyChange={setPanelBusy} />
        </Modal>)}
    </div>
  );
}

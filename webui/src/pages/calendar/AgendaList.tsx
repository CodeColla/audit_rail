import { ChevronRight } from "lucide-react";
import { ReactNode } from "react";
import { cn, Pill } from "../../lib/ui";
import { eventAria } from "./EventPill";
import {
  FeedEvent, LAYER_META, STATUS_META, dayOrder, longDay, monthName, parseDay, shortDay, spans, timeOf, weekdayShort,
} from "./model";

/** One item as a full-width row: the layer bar, title, what it is, who owns it, its status. */
/** `dense` drops the layer label (the bar colour and the accessible name still carry it) for
 * the narrow day list. */
export function AgendaRow({ e, onOpen, dense }: { e: FeedEvent; onOpen: (e: FeedEvent) => void; dense?: boolean }) {
  const meta = LAYER_META[e.layer];
  const st = STATUS_META[e.status];
  const time = timeOf(e);
  const range = spans(e) ? `${shortDay(e.start)} – ${shortDay(e.end)}` : null;
  const sub = [e.kind, e.detail, e.owner].filter(Boolean).join(" · ");
  return (
    <li>
      <button type="button" onClick={() => onOpen(e)} aria-label={eventAria(e)}
        className="group flex w-full items-center gap-3 rounded-lg px-2.5 py-2 text-left transition-colors hover:bg-canvas focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent/60">
        <span aria-hidden className={cn("h-9 w-1 shrink-0 rounded-full", meta.bar)} />
        <span className="w-[92px] shrink-0 whitespace-nowrap text-caption font-medium tabular-nums text-txt2">
          {time ?? range ?? "All day"}</span>
        <span className="min-w-0 flex-1">
          <span className={cn("block truncate text-sm font-semibold", e.status === "done" ? "text-txt3" : "text-ink")}>{e.title}</span>
          {sub && <span className="block truncate text-caption text-txt2">{sub}</span>}
        </span>
        <span className={cn("hidden shrink-0 text-caption font-medium", !dense && "sm:inline")}>
          <span className={meta.text}>{meta.label}</span></span>
        {e.status !== "upcoming" && <span className="shrink-0"><Pill tone={st.tone}>{st.label}</Pill></span>}
        <ChevronRight aria-hidden size={16} className="shrink-0 text-txt3 transition-transform group-hover:translate-x-0.5" />
      </button>
    </li>
  );
}

export function AgendaList({ events, lo, hi, today, onOpen, empty }: {
  events: FeedEvent[]; lo: string; hi: string; today: string;
  onOpen: (e: FeedEvent) => void; empty: ReactNode;
}) {
  // Listed once, on the day it starts (or the first day shown, for one that began earlier).
  const groups = new Map<string, FeedEvent[]>();
  for (const e of events) {
    const d = e.start.slice(0, 10) < lo ? lo : e.start.slice(0, 10);
    if (d > hi) continue;
    groups.set(d, [...(groups.get(d) ?? []), e]);
  }
  const days = [...groups.keys()].sort();
  if (!days.length) return <>{empty}</>;
  return (
    <div className="overflow-hidden rounded-xl border border-bd bg-paper shadow-card">
      <ol aria-label="Agenda">
        {days.map((d) => {
          const isToday = d === today;
          return (
            <li key={d} className="flex gap-4 border-b border-bd px-3 py-3 last:border-b-0 sm:px-4">
              <div className={cn("w-12 shrink-0 pt-1.5 text-center", d < today && !isToday && "opacity-70")}>
                <div className={cn("text-caption font-semibold uppercase tracking-wide", isToday ? "text-accent" : "text-txt3")}>
                  {weekdayShort(d)}</div>
                <div className={cn("mx-auto mt-0.5 grid h-9 w-9 place-items-center rounded-full text-subtitle font-semibold tabular-nums",
                  isToday ? "bg-accent text-white" : "text-ink")} aria-current={isToday ? "date" : undefined}>
                  {parseDay(d).getDate()}</div>
                <div className="mt-0.5 text-micro font-medium text-txt3">{monthName(d, "short")}</div>
              </div>
              <ul className="min-w-0 flex-1" aria-label={longDay(d)}>
                {(groups.get(d) ?? []).sort(dayOrder).map((e) => <AgendaRow key={e.id} e={e} onOpen={onOpen} />)}
              </ul>
            </li>
          );
        })}
      </ol>
    </div>
  );
}

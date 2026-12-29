import { cn } from "../../lib/ui";
import { EventPill } from "./EventPill";
import { DayNumber } from "./MonthGrid";
import { FeedEvent, eachDay, weekdayShort } from "./model";

/** A week column shows this many before "+N more" (PLAN 2.3 risk: a week full of all-day
 * items must not grow into a page-long column). */
const PER_DAY = 8;

/**
 * Seven day columns of stacked items rather than an hourly time grid: nearly everything in this
 * feed is a due date with no time of day, so hour rows would be empty space around one strip of
 * all-day items. Timed custom events sort to the top of their day with their start time.
 */
export function WeekGrid({ lo, hi, today, days, onOpen, onDay }: {
  lo: string; hi: string; today: string; days: Map<string, FeedEvent[]>;
  onOpen: (e: FeedEvent) => void; onDay: (day: string) => void;
}) {
  return (
    <div role="table" aria-label="Week"
      className="grid grid-cols-1 overflow-hidden rounded-xl border border-bd bg-paper shadow-card md:grid-cols-7">
      {eachDay(lo, hi).map((d, i) => {
        const items = days.get(d) ?? [];
        const shown = items.length > PER_DAY ? items.slice(0, PER_DAY - 1) : items;
        const more = items.length - shown.length;
        const isToday = d === today;
        return (
          <div role="row" key={d}
            className={cn("flex min-w-0 flex-col border-b border-bd last:border-b-0 md:min-h-[440px] md:border-b-0 md:border-r md:last:border-r-0",
              i >= 5 && "bg-canvas/30")}>
            <div role="rowheader"
              className={cn("flex items-center gap-2 border-b border-bd px-2.5 py-2",
                isToday && "bg-accent/[0.06]")}>
              <span className={cn("text-caption font-semibold uppercase tracking-wide", isToday ? "text-accent" : "text-txt3")}>
                {weekdayShort(d)}</span>
              <DayNumber day={d} today={today} size="lg" onClick={() => onDay(d)} />
              {items.length > 0 && <span className="ml-auto text-caption font-medium text-txt3 md:hidden">{items.length}</span>}
            </div>
            <div role="cell" className="flex flex-1 flex-col gap-1 p-1.5">
              {items.length === 0 ? (
                <span className="hidden px-1 pt-1 text-caption text-txt3 md:block">—</span>
              ) : shown.map((e) => (
                <EventPill key={e.id} e={e} day={d} onOpen={onOpen} variant="comfortable"
                  muted={d < today && e.status === "done"} />))}
              {more > 0 && (
                <button type="button" onClick={() => onDay(d)}
                  className="rounded-md px-2 py-1 text-left text-caption font-semibold text-txt2 hover:bg-canvas hover:text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent/60">
                  +{more} more</button>)}
            </div>
          </div>
        );
      })}
    </div>
  );
}

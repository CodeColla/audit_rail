import { Plus } from "lucide-react";
import { cn } from "../../lib/ui";
import { EventPill, LayerDot } from "./EventPill";
import { FeedEvent, LAYERS, addDays, eachDay, longDay, weekdayShort } from "./model";

/** How many items a month cell shows before "+N more". Three lines keep every week the same
 * height on a laptop screen; the rest is one click away in the day list. */
const PER_CELL = 3;

export function WeekdayHeader({ lo }: { lo: string }) {
  return (
    <div className="grid grid-cols-7 border-b border-bd bg-paper" aria-hidden>
      {eachDay(lo, addDays(lo, 6)).map((d, i) => (
        <div key={d} className={cn("px-2.5 py-2 text-caption font-semibold text-txt2", i >= 5 && "text-txt3")}>
          {weekdayShort(d)}</div>))}
    </div>
  );
}

export function DayNumber({ day, today, inMonth = true, onClick, size = "sm" }: {
  day: string; today: string; inMonth?: boolean; onClick?: () => void; size?: "sm" | "lg";
}) {
  const isToday = day === today;
  const cls = cn(
    "grid place-items-center rounded-full font-semibold tabular-nums transition-colors",
    size === "lg" ? "h-8 min-w-8 px-1.5 text-subtitle" : "h-6 min-w-6 px-1 text-label",
    isToday ? "bg-accent text-white" : inMonth ? "text-ink" : "text-txt3",
    onClick && !isToday && "hover:bg-canvas",
    onClick && "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent/60",
  );
  const label = Number(day.slice(8, 10));
  if (!onClick) return <span className={cls} aria-current={isToday ? "date" : undefined}>{label}</span>;
  return (
    <button type="button" onClick={onClick} className={cls} aria-current={isToday ? "date" : undefined}
      aria-label={`${longDay(day)}${isToday ? " (today)" : ""}: show everything on this day`}>{label}</button>
  );
}

export function MonthGrid({ lo, hi, month, today, days, onOpen, onDay, onAdd }: {
  lo: string; hi: string; month: string; today: string; days: Map<string, FeedEvent[]>;
  onOpen: (e: FeedEvent) => void; onDay: (day: string) => void; onAdd?: (day: string) => void;
}) {
  const all = eachDay(lo, hi);
  const weeks = Array.from({ length: all.length / 7 }, (_, w) => all.slice(w * 7, w * 7 + 7));
  return (
    <div className="overflow-hidden rounded-xl border border-bd bg-paper shadow-card">
      <WeekdayHeader lo={lo} />
      <div role="table" aria-label="Month">
        {weeks.map((week) => (
          <div role="row" key={week[0]} className="grid grid-cols-7 border-b border-bd last:border-b-0">
            {week.map((d, i) => {
              const items = days.get(d) ?? [];
              const inMonth = d.slice(0, 7) === month;
              const shown = items.length > PER_CELL ? items.slice(0, PER_CELL - 1) : items;
              const more = items.length - shown.length;
              const past = d < today;
              return (
                <div role="cell" key={d}
                  className={cn("group/cell flex min-h-[84px] min-w-0 flex-col gap-[3px] border-r border-bd p-1 last:border-r-0 sm:min-h-[118px] sm:p-1.5",
                    !inMonth ? "bg-canvas/70" : i >= 5 ? "bg-canvas/30" : "bg-paper")}>
                  <div className="flex items-center justify-between">
                    <DayNumber day={d} today={today} inMonth={inMonth} onClick={() => onDay(d)} />
                    {onAdd && (
                      // Mouse shortcut only: the toolbar's "New event" is the keyboard path.
                      <button type="button" tabIndex={-1} aria-hidden onClick={() => onAdd(d)}
                        title={`New event on ${longDay(d)}`}
                        className="hidden h-6 w-6 place-items-center rounded-md text-txt3 opacity-0 transition-opacity hover:bg-canvas hover:text-ink group-hover/cell:opacity-100 sm:grid">
                        <Plus size={14} strokeWidth={2.4} /></button>)}
                  </div>
                  {/* Phones: a row of dots per day, the list is a tap on the date away. */}
                  {items.length > 0 && (
                    <button type="button" onClick={() => onDay(d)} aria-hidden tabIndex={-1}
                      className="flex flex-wrap gap-1 px-1 pt-0.5 sm:hidden">
                      {LAYERS.filter((l) => items.some((e) => e.layer === l)).map((l) => <LayerDot key={l} layer={l} />)}
                    </button>)}
                  <div className="hidden flex-col gap-[3px] sm:flex">
                    {shown.map((e) => (
                      <EventPill key={e.id} e={e} day={d} onOpen={onOpen} muted={!inMonth || (past && e.status === "done")} />))}
                    {more > 0 && (
                      <button type="button" onClick={() => onDay(d)}
                        className="rounded-md px-1.5 py-0.5 text-left text-caption font-semibold text-txt2 hover:bg-canvas hover:text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent/60">
                        +{more} more</button>)}
                  </div>
                </div>
              );
            })}
          </div>
        ))}
      </div>
    </div>
  );
}

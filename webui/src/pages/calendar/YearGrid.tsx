import { cn } from "../../lib/ui";
import { LayerDot } from "./EventPill";
import {
  FeedEvent, LAYERS, addDays, eachDay, endOfMonth, longDay, monthName, startOfWeek, weekdayShort,
} from "./model";

/**
 * The annual overview: twelve small months, each day marked with one dot per layer that has
 * something on it, and its number in red when something is overdue. It is a map, not a list:
 * a day opens the day list, a month name opens that month.
 */
export function YearGrid({ year, today, days, onDay, onMonth }: {
  year: string; today: string; days: Map<string, FeedEvent[]>;
  onDay: (day: string) => void; onMonth: (firstOfMonth: string) => void;
}) {
  const months = Array.from({ length: 12 }, (_, i) => `${year}-${String(i + 1).padStart(2, "0")}-01`);
  const head = eachDay(startOfWeek(months[0]), addDays(startOfWeek(months[0]), 6));
  return (
    <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3 2xl:grid-cols-4">
      {months.map((first) => {
        const last = endOfMonth(first);
        const cells = eachDay(startOfWeek(first), addDays(startOfWeek(last), 6));
        const inMonth = eachDay(first, last).flatMap((d) => days.get(d) ?? []);
        const unique = new Map(inMonth.map((e) => [e.id, e]));
        const overdue = [...unique.values()].filter((e) => e.status === "overdue").length;
        const isCurrent = today.slice(0, 7) === first.slice(0, 7);
        return (
          <section key={first} aria-label={`${monthName(first)} ${year}`}
            className={cn("rounded-xl border bg-paper p-3 shadow-card", isCurrent ? "border-accent/40" : "border-bd")}>
            <div className="mb-2 flex items-baseline justify-between gap-2">
              <button type="button" onClick={() => onMonth(first)}
                className="rounded-md text-body font-semibold text-ink hover:text-accent focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent/60">
                {monthName(first)}</button>
              <span className="text-caption text-txt3">
                {unique.size === 0 ? "Nothing scheduled" : `${unique.size} item${unique.size === 1 ? "" : "s"}`}
                {overdue > 0 && <span className="font-semibold text-bad"> · {overdue} overdue</span>}
              </span>
            </div>
            <div className="grid grid-cols-7 gap-y-0.5 text-center" aria-hidden>
              {head.map((d) => <span key={d} className="pb-1 text-micro font-semibold text-txt3">{weekdayShort(d).slice(0, 2)}</span>)}
            </div>
            <div className="grid grid-cols-7 gap-y-0.5">
              {cells.map((d) => {
                if (d.slice(0, 7) !== first.slice(0, 7)) return <span key={d} />;
                const items = days.get(d) ?? [];
                const late = items.some((e) => e.status === "overdue");
                const isToday = d === today;
                const layers = LAYERS.filter((l) => items.some((e) => e.layer === l));
                const inner = (
                  <>
                    <span className={cn("grid h-6 w-6 place-items-center rounded-full text-caption tabular-nums",
                      isToday ? "bg-accent font-semibold text-white"
                        : late ? "font-semibold text-bad" : items.length ? "font-semibold text-ink" : "text-txt3")}>
                      {Number(d.slice(8, 10))}</span>
                    <span className="flex h-1.5 items-center gap-[2px]">
                      {layers.map((l) => <LayerDot key={l} layer={l} className="h-[5px] w-[5px]" />)}
                    </span>
                  </>
                );
                if (!items.length) return <span key={d} className="flex flex-col items-center py-0.5">{inner}</span>;
                return (
                  <button key={d} type="button" onClick={() => onDay(d)}
                    aria-label={`${longDay(d)}: ${items.length} item${items.length === 1 ? "" : "s"}${late ? ", some overdue" : ""}`}
                    className="flex flex-col items-center rounded-md py-0.5 hover:bg-canvas focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent/60">
                    {inner}</button>
                );
              })}
            </div>
          </section>
        );
      })}
    </div>
  );
}

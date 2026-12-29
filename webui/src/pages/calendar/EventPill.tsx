import { cn } from "../../lib/ui";
import { FeedEvent, LAYER_META, STATUS_META, parseDay, timeOf, whenLabel } from "./model";

/** The accessible name says everything the colour and icon say, so neither is the only cue. */
export function eventAria(e: FeedEvent): string {
  return [e.title, e.kind, LAYER_META[e.layer].label, STATUS_META[e.status].label, whenLabel(e)].join(", ");
}

export function StatusIcon({ e, size = 13 }: { e: FeedEvent; size?: number }) {
  const meta = STATUS_META[e.status];
  if (!meta.icon) return null;
  const Icon = meta.icon;
  return <Icon size={size} strokeWidth={2.4} aria-hidden className={cn("shrink-0", meta.iconCls)} />;
}

/**
 * One item in a day. `compact` is the month cell (one line, 22px); `comfortable` is the week
 * column (title over its kind). A multi-day event drawn on a day it neither starts nor ends on
 * loses the rounded edge on that side, so a change freeze reads as one bar across the week.
 */
export function EventPill({ e, day, onOpen, variant = "compact", muted }: {
  e: FeedEvent; day?: string; onOpen: (e: FeedEvent) => void;
  variant?: "compact" | "comfortable"; muted?: boolean;
}) {
  const meta = LAYER_META[e.layer];
  const done = e.status === "done";
  const continuesIn = !!day && e.start.slice(0, 10) < day;
  const continuesOut = !!day && e.end.slice(0, 10) > day;
  const time = timeOf(e);
  // A continuing bar is labelled again only where a week row starts, as calendars do.
  const quiet = continuesIn && parseDay(day!).getDay() !== 1;
  const base = cn(
    "group relative flex w-full min-w-0 items-center gap-1.5 text-left text-ink transition-colors",
    "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent/60 focus-visible:ring-offset-1",
    meta.tint, meta.hover,
    continuesIn ? "rounded-l-none" : "rounded-l-md",
    continuesOut ? "rounded-r-none" : "rounded-r-md",
    muted && "opacity-60",
  );
  const bar = <span aria-hidden className={cn("w-[3px] shrink-0 self-stretch rounded-full", meta.bar,
    continuesIn && "opacity-0")} />;

  if (variant === "comfortable" && !quiet) {
    return (
      <button type="button" onClick={() => onOpen(e)} aria-label={eventAria(e)} title={e.title}
        className={cn(base, "items-stretch py-1.5 pl-1.5 pr-2")}>
        {bar}
        <span className="min-w-0 flex-1">
          <span className={cn("line-clamp-2 text-label font-semibold leading-snug", done && "text-txt3")}>
            {time && <span className="mr-1 font-semibold tabular-nums text-txt2">{time}</span>}
            {e.title}
          </span>
          <span className="mt-0.5 block truncate text-caption text-txt2">{e.kind}</span>
        </span>
        <span className="pt-0.5"><StatusIcon e={e} /></span>
      </button>
    );
  }
  return (
    <button type="button" onClick={() => onOpen(e)} aria-label={eventAria(e)} title={e.title}
      className={cn(base, "h-[22px] py-[3px] pl-1 pr-1.5")}>
      {bar}
      {time && !quiet && <span className="shrink-0 text-micro font-semibold tabular-nums tracking-normal text-txt2">{time}</span>}
      <span className={cn("min-w-0 flex-1 truncate text-caption font-medium", done && "text-txt3")}>
        {quiet ? "" : e.title}
      </span>
      {!quiet && <StatusIcon e={e} size={12} />}
    </button>
  );
}

/** A layer swatch, for legends and chips. */
export function LayerDot({ layer, className }: { layer: FeedEvent["layer"]; className?: string }) {
  return <span aria-hidden className={cn("inline-block h-2 w-2 shrink-0 rounded-full", LAYER_META[layer].dot, className)} />;
}

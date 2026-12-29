import { AlertCircle, CheckCircle2, Clock3, LucideIcon } from "lucide-react";

/**
 * The Cyber calendar's vocabulary (1.6.0 #91): the feed's shape, the three layers and their
 * colours, the derived statuses, and plain-date arithmetic.
 *
 * Every date here is a local calendar day as "YYYY-MM-DD" text, never a Date crossing a
 * time zone: the feed is all-day by nature (due dates, review dates), and building Dates at
 * local midnight keeps "16 June" on the 16th wherever the browser is.
 */

export type Layer = "tasks" | "compliance" | "other";
export type Status = "upcoming" | "due" | "overdue" | "done" | "info";
export type View = "month" | "week" | "year" | "agenda";

export type FeedEvent = {
  id: string; layer: Layer; source: string; kind: string; record_id: string;
  title: string; start: string; end: string; all_day: boolean; status: Status;
  href: string | null; owner_person_id: string | null; owner: string | null;
  detail: string | null; category?: string; task_run_id?: string | null;
};
export type Feed = {
  from: string; to: string; today: string; layers: Layer[]; sources: string[];
  events: FeedEvent[]; counts: Partial<Record<Layer, number>>;
  truncated: Partial<Record<Layer, boolean>>;
};

export const LAYERS: Layer[] = ["tasks", "compliance", "other"];
export const VIEWS: View[] = ["month", "week", "year", "agenda"];

/**
 * Layer = colour, status = icon. Kept apart on purpose: the status tones (ok / warn / bad) are
 * the app's semantic colours, so a layer must never borrow one, or "green" would mean both
 * "Other" and "done". Blue reuses the `info` token; violet and teal are new, muted to sit with
 * it. The classes are literal strings because Tailwind only sees whole class names.
 */
export const LAYER_META: Record<Layer, {
  label: string; hint: string; bar: string; tint: string; hover: string; dot: string;
  text: string; chipOn: string;
}> = {
  tasks: {
    label: "Tasks", hint: "Task runs, CAPAs and risk treatments",
    bar: "bg-[#2F5D8C]", tint: "bg-[#EEF3F9]", hover: "hover:bg-[#E1EAF4]", dot: "bg-[#2F5D8C]",
    text: "text-[#2F5D8C]", chipOn: "border-[#2F5D8C]/35 bg-[#EEF3F9]",
  },
  compliance: {
    label: "Compliance", hint: "Annual activities, reviews, renewals, VAPT and audits",
    bar: "bg-[#6D4AA8]", tint: "bg-[#F3EFFA]", hover: "hover:bg-[#E8E0F5]", dot: "bg-[#6D4AA8]",
    text: "text-[#6D4AA8]", chipOn: "border-[#6D4AA8]/35 bg-[#F3EFFA]",
  },
  other: {
    label: "Other", hint: "Org events, change freezes, privacy deadlines",
    bar: "bg-[#0F766E]", tint: "bg-[#EAF5F3]", hover: "hover:bg-[#DAEEEA]", dot: "bg-[#0F766E]",
    text: "text-[#0F766E]", chipOn: "border-[#0F766E]/35 bg-[#EAF5F3]",
  },
};

export const STATUS_META: Record<Status, {
  label: string; tone: string; icon: LucideIcon | null; iconCls: string; rank: number;
}> = {
  overdue: { label: "Overdue", tone: "bad", icon: AlertCircle, iconCls: "text-bad", rank: 0 },
  due: { label: "Due soon", tone: "warn", icon: Clock3, iconCls: "text-warn", rank: 1 },
  upcoming: { label: "Upcoming", tone: "na", icon: null, iconCls: "", rank: 2 },
  info: { label: "Scheduled", tone: "info", icon: null, iconCls: "", rank: 3 },
  done: { label: "Done", tone: "ok", icon: CheckCircle2, iconCls: "text-ok", rank: 4 },
};

// ── plain-date arithmetic ───────────────────────────────────────────────────────────────

const pad = (n: number) => String(n).padStart(2, "0");
export const toDay = (d: Date) => `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
export const parseDay = (s: string) => {
  const [y, m, d] = s.slice(0, 10).split("-").map(Number);
  return new Date(y, m - 1, d);
};
export const todayDay = () => toDay(new Date());
export const isDay = (s: string | null | undefined): s is string =>
  !!s && /^\d{4}-\d{2}-\d{2}$/.test(s) && !Number.isNaN(parseDay(s).getTime()) && toDay(parseDay(s)) === s;

export function addDays(day: string, n: number): string {
  const d = parseDay(day);
  d.setDate(d.getDate() + n);
  return toDay(d);
}

/** Month arithmetic that clamps (31 Jan + 1 month = 28/29 Feb), never rolls into March. */
export function addMonths(day: string, n: number): string {
  const d = parseDay(day);
  const target = new Date(d.getFullYear(), d.getMonth() + n, 1);
  const last = new Date(target.getFullYear(), target.getMonth() + 1, 0).getDate();
  target.setDate(Math.min(d.getDate(), last));
  return toDay(target);
}

export const startOfMonth = (day: string) => `${day.slice(0, 7)}-01`;
export const endOfMonth = (day: string) => addDays(addMonths(startOfMonth(day), 1), -1);
/** Weeks start on Monday (ISO 8601, and the usual working-week view in India). */
export function startOfWeek(day: string): string {
  const dow = (parseDay(day).getDay() + 6) % 7;
  return addDays(day, -dow);
}

export function eachDay(lo: string, hi: string): string[] {
  const out: string[] = [];
  for (let d = lo; d <= hi; d = addDays(d, 1)) out.push(d);
  return out;
}

/** The days the API is asked for, per view. Month includes the spill-over days its grid shows. */
export function rangeFor(view: View, anchor: string): { lo: string; hi: string } {
  if (view === "week") { const lo = startOfWeek(anchor); return { lo, hi: addDays(lo, 6) }; }
  if (view === "year") return { lo: `${anchor.slice(0, 4)}-01-01`, hi: `${anchor.slice(0, 4)}-12-31` };
  if (view === "agenda") return { lo: startOfMonth(anchor), hi: endOfMonth(anchor) };
  const lo = startOfWeek(startOfMonth(anchor));
  return { lo, hi: addDays(startOfWeek(endOfMonth(anchor)), 6) };
}

export function step(view: View, anchor: string, dir: 1 | -1): string {
  if (view === "week") return addDays(anchor, 7 * dir);
  if (view === "year") return addMonths(anchor, 12 * dir);
  return addMonths(anchor, dir);
}

// ── labels ──────────────────────────────────────────────────────────────────────────────

const fmt = (day: string, o: Intl.DateTimeFormatOptions) => parseDay(day).toLocaleDateString(undefined, o);
export const monthLabel = (day: string) => fmt(day, { month: "long", year: "numeric" });
export const monthName = (day: string, style: "long" | "short" = "long") => fmt(day, { month: style });
export const longDay = (day: string) => fmt(day, { weekday: "long", day: "numeric", month: "long", year: "numeric" });
export const shortDay = (day: string) => fmt(day, { day: "numeric", month: "short" });
export const weekdayShort = (day: string) => fmt(day, { weekday: "short" });

export function periodLabel(view: View, anchor: string): string {
  if (view === "year") return anchor.slice(0, 4);
  if (view !== "week") return monthLabel(anchor);
  const { lo, hi } = rangeFor("week", anchor);
  const sameMonth = lo.slice(0, 7) === hi.slice(0, 7);
  const sameYear = lo.slice(0, 4) === hi.slice(0, 4);
  const left = fmt(lo, sameMonth ? { day: "numeric" } : sameYear ? { day: "numeric", month: "short" }
    : { day: "numeric", month: "short", year: "numeric" });
  return `${left} – ${fmt(hi, { day: "numeric", month: sameMonth ? "long" : "short", year: "numeric" })}`;
}

export const timeOf = (e: FeedEvent) => (e.all_day ? null : e.start.slice(11, 16));

/** The full "when" line for a drawer or an accessible name. */
export function whenLabel(e: FeedEvent): string {
  const s = e.start.slice(0, 10), en = e.end.slice(0, 10);
  if (!e.all_day) {
    const t = `${e.start.slice(11, 16)} – ${e.end.slice(11, 16)}`;
    return s === en ? `${longDay(s)}, ${t}` : `${shortDay(s)}, ${e.start.slice(11, 16)} – ${shortDay(en)}, ${e.end.slice(11, 16)}`;
  }
  const mid = (d: string) => fmt(d, { weekday: "short", day: "numeric", month: "short", year: "numeric" });
  return s === en ? longDay(s) : `${mid(s)} – ${mid(en)}`;
}

// ── grouping ────────────────────────────────────────────────────────────────────────────

export const spans = (e: FeedEvent) => e.start.slice(0, 10) !== e.end.slice(0, 10);

/** What to show first in a crowded day: multi-day bars, then timed items by time, then the
 * things needing attention (overdue, due), with done last. */
export function dayOrder(a: FeedEvent, b: FeedEvent): number {
  return Number(spans(b)) - Number(spans(a))
    || (timeOf(a) ?? "").localeCompare(timeOf(b) ?? "")
    || STATUS_META[a.status].rank - STATUS_META[b.status].rank
    || LAYERS.indexOf(a.layer) - LAYERS.indexOf(b.layer)
    || a.title.localeCompare(b.title);
}

/** Day → the events on it (a multi-day event on every day it covers), clipped to [lo, hi]. */
export function byDay(events: FeedEvent[], lo: string, hi: string): Map<string, FeedEvent[]> {
  const m = new Map<string, FeedEvent[]>();
  for (const e of events) {
    const first = e.start.slice(0, 10) < lo ? lo : e.start.slice(0, 10);
    const last = e.end.slice(0, 10) > hi ? hi : e.end.slice(0, 10);
    for (let d = first; d <= last; d = addDays(d, 1)) {
      const list = m.get(d);
      if (list) list.push(e); else m.set(d, [e]);
    }
  }
  for (const list of m.values()) list.sort(dayOrder);
  return m;
}

export const LAYERS_KEY = "ar.cyberCalendar.layers";

export function parseLayers(raw: string | null): Layer[] | null {
  if (raw === null) return null;
  return LAYERS.filter((l) => raw.split(",").includes(l));
}

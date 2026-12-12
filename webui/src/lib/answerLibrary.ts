// #28 — shared by the Answer library page and the audit workspace drawer.

export type LibraryStatus = "DRAFT" | "APPROVED" | "RETIRED";

export type LibrarySuggestion = {
  id: string; title: string; response_value: string; answer_text: string | null;
  score: number; match: "exact" | "close"; approved_at: string | null; evidence_count: number;
};

export const VALUE_LABEL: Record<string, string> = { yes: "Yes", partial: "Partial", no: "No", na: "N/A" };

export const VALUE_OPTIONS = [
  { v: "yes", label: "Yes", tone: "yes" },
  { v: "partial", label: "Partial", tone: "partial" },
  { v: "no", label: "No", tone: "no" },
  { v: "na", label: "N/A", tone: "na" },
];

/** "28 Nov 2026" from an ISO timestamp, in UTC so it matches the stored day. */
export function fmtDay(iso: string | null | undefined): string {
  if (!iso) return "";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso.slice(0, 10);
  return d.toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });
}

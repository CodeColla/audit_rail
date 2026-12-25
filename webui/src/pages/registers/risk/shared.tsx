import { useQuery } from "@tanstack/react-query";
import { get } from "../../../lib/api";

/**
 * #66 — types and the methodology hook shared by the risk screens. Bands and colours always
 * come from the API (`/risk-assessment/methodology`, or the `*_band_colour` fields on a risk):
 * never compute a band here, or an organisation's edited bands would not show.
 */
export type ScaleLevel = { level: number; label: string; definition: string | null };
export type Band = { band: string; min_score: number; max_score: number; colour: string };
export type Methodology = {
  matrix_size: number; appetite_max_score: number;
  likelihood: ScaleLevel[]; impact: ScaleLevel[]; bands: Band[];
  is_default: boolean; updated_at: string | null;
};

export type RiskSummary = {
  id: string; reference: string | null; title: string; category: string | null;
  status: string; approval_status: string; treatment: string | null;
  owner_person_id: string | null; owner_name: string | null;
  inherent_likelihood: number | null; inherent_impact: number | null;
  inherent_score: number | null; inherent_band: string | null; inherent_band_colour: string | null;
  residual_likelihood: number | null; residual_impact: number | null;
  residual_score: number | null; residual_band: string | null; residual_band_colour: string | null;
  next_review_at: string | null;
};

export const BAND_ORDER = ["LOW", "MEDIUM", "HIGH", "CRITICAL"];
export const APPROVAL_STATUSES = ["DRAFT", "SUBMITTED", "APPROVED", "ACCEPTED"];
/** Pill tones for the approval workflow. */
export const APPROVAL_TONE: Record<string, string> = {
  DRAFT: "na", SUBMITTED: "info", APPROVED: "ok", ACCEPTED: "ok",
};

export const titleCase = (s: string | null | undefined) =>
  s ? s.replace(/_/g, " ").toLowerCase().replace(/^\w/, (c) => c.toUpperCase()) : "—";
export const day = (v: string | null | undefined) => (v ? v.slice(0, 10) : "—");
export const when = (v: string | null | undefined) => (v ? v.slice(0, 16).replace("T", " ") : "—");

export function useMethodology() {
  return useQuery({
    queryKey: ["risk-methodology"],
    queryFn: () => get<Methodology>("/risk-assessment/methodology"),
    staleTime: 60_000,
  });
}

/** A band chip: the band's colour as a swatch, its name in text ink (never colour alone). */
export function BandChip({ band, colour, score }:
  { band: string | null; colour: string | null; score?: number | null }) {
  if (!band) return <span className="text-txt3">—</span>;
  return (
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-full border border-bd bg-paper px-2 py-[2px] text-caption font-semibold text-ink">
      <span className="h-2.5 w-2.5 rounded-sm" style={{ background: colour ?? "#9AA1AB" }} />
      {score != null && <span className="tnum">{score} ·</span>}
      {titleCase(band)}
    </span>
  );
}

/** A translucent tint of a #RRGGBB colour, for cell backgrounds that keep dark text legible. */
export const tint = (hex: string | null | undefined, alpha = "33") =>
  hex && /^#[0-9a-fA-F]{6}$/.test(hex) ? `${hex}${alpha}` : "transparent";

export type Basis = "inherent" | "residual";
/** One basis of a risk's scoring, without string-built keys the type checker cannot follow. */
export function onBasis(r: RiskSummary, b: Basis) {
  return b === "inherent"
    ? { l: r.inherent_likelihood, i: r.inherent_impact, score: r.inherent_score,
        band: r.inherent_band, colour: r.inherent_band_colour }
    : { l: r.residual_likelihood, i: r.residual_impact, score: r.residual_score,
        band: r.residual_band, colour: r.residual_band_colour };
}

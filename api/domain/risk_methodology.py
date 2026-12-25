"""#66 — an organisation's risk assessment methodology: the 5x5 scale labels, the score bands
and their colours, and the risk appetite.

An organisation with no rows uses the defaults below, which match `util.risk_band` exactly, so
every risk keeps the band it had before 1.4.0 until an admin changes the methodology.
"""

from __future__ import annotations

import re

from sqlalchemy import delete, insert, select, update

from api.core.database import t
from api.core.util import now_iso

MATRIX_SIZE = 5
AXES = ("LIKELIHOOD", "IMPACT")
BANDS = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
DEFAULT_APPETITE = 8
HEX_COLOUR = re.compile(r"^#[0-9a-fA-F]{6}$")

DEFAULT_LABELS = {
    "LIKELIHOOD": [
        ("Rare", "May happen only in exceptional circumstances."),
        ("Unlikely", "Could happen at some time, but is not expected to."),
        ("Possible", "Might happen at some time."),
        ("Likely", "Will probably happen in most circumstances."),
        ("Almost certain", "Is expected to happen in most circumstances."),
    ],
    "IMPACT": [
        ("Insignificant", "No meaningful effect on operations, customers or compliance."),
        ("Minor", "Small, contained effect; handled within normal operations."),
        ("Moderate", "Noticeable disruption or a reportable compliance gap."),
        ("Major", "Serious disruption, customer harm or regulatory attention."),
        ("Severe", "Critical loss, regulatory sanction or lasting reputational damage."),
    ],
}

# An ordinal severity ramp checked for colour-vision separation; every screen also prints the
# band name, so no band is ever told apart by colour alone.
DEFAULT_BANDS = [
    {"band": "LOW", "min_score": 1, "max_score": 4, "colour": "#16a34a"},
    {"band": "MEDIUM", "min_score": 5, "max_score": 8, "colour": "#d4a20a"},
    {"band": "HIGH", "min_score": 9, "max_score": 14, "colour": "#ea580c"},
    {"band": "CRITICAL", "min_score": 15, "max_score": 25, "colour": "#991b1b"},
]


def default_scale(axis: str) -> list[dict]:
    return [{"level": i + 1, "label": label, "definition": definition}
            for i, (label, definition) in enumerate(DEFAULT_LABELS[axis])]


def default_methodology() -> dict:
    return {
        "matrix_size": MATRIX_SIZE,
        "appetite_max_score": DEFAULT_APPETITE,
        "likelihood": default_scale("LIKELIHOOD"),
        "impact": default_scale("IMPACT"),
        "bands": [dict(b) for b in DEFAULT_BANDS],
        "is_default": True,
        "updated_at": None,
        "updated_by_user_id": None,
    }


# ── lookups ─────────────────────────────────────────────────────────────────────────────

def bands_for(conn, tenant_id: str) -> list[dict]:
    """The organisation's bands, lowest first. Falls back to the defaults as a whole set, never
    per band: a partial set would leave scores with no band."""
    rb = t("risk_bands")
    rows = [dict(r) for r in conn.execute(
        select(rb.c.band, rb.c.min_score, rb.c.max_score, rb.c.colour)
        .where(rb.c.tenant_id == tenant_id).order_by(rb.c.min_score)).mappings()]
    if len(rows) != len(BANDS):
        return [dict(b) for b in DEFAULT_BANDS]
    return rows


def scale_for(conn, tenant_id: str, axis: str) -> list[dict]:
    sl = t("risk_scale_levels")
    got = {r["level"]: dict(r) for r in conn.execute(
        select(sl.c.level, sl.c.label, sl.c.definition)
        .where(sl.c.tenant_id == tenant_id, sl.c.axis == axis)).mappings()}
    return [got.get(d["level"], d) for d in default_scale(axis)]


def methodology_for(conn, tenant_id: str) -> dict:
    rm = t("risk_methodologies")
    row = conn.execute(select(rm).where(rm.c.tenant_id == tenant_id)).mappings().first()
    out = default_methodology()
    out.update(likelihood=scale_for(conn, tenant_id, "LIKELIHOOD"),
               impact=scale_for(conn, tenant_id, "IMPACT"),
               bands=bands_for(conn, tenant_id))
    if row:
        out.update(appetite_max_score=row["appetite_max_score"], is_default=False,
                   updated_at=row["updated_at"], updated_by_user_id=row["updated_by_user_id"])
    return out


def appetite_for(conn, tenant_id: str) -> int:
    rm = t("risk_methodologies")
    v = conn.execute(select(rm.c.appetite_max_score).where(rm.c.tenant_id == tenant_id)).scalar()
    return v if v is not None else DEFAULT_APPETITE


def band_of(score: int | None, bands: list[dict]) -> dict | None:
    if score is None:
        return None
    for b in bands:
        if b["min_score"] <= score <= b["max_score"]:
            return b
    return None


def decorate(d: dict, bands: list[dict]) -> dict:
    """Add inherent/residual band and colour to a risk row, from the tenant's bands."""
    for basis in ("inherent", "residual"):
        b = band_of(d.get(f"{basis}_score"), bands)
        d[f"{basis}_band"] = b["band"] if b else None
        d[f"{basis}_band_colour"] = b["colour"] if b else None
    return d


# ── validation and save ─────────────────────────────────────────────────────────────────

def validate_bands(bands: list[dict]) -> list[str]:
    """Problems with a proposed band set, empty when it is valid: each of the four bands once,
    in LOW→CRITICAL order, covering 1..25 contiguously with no gap or overlap, #RRGGBB colours."""
    problems: list[str] = []
    names = [b.get("band") for b in bands]
    if sorted(n for n in names if isinstance(n, str)) != sorted(BANDS) or len(names) != len(BANDS):
        return [f"bands must list each of {', '.join(BANDS)} exactly once"]
    for b in bands:
        lo, hi = b.get("min_score"), b.get("max_score")
        if not isinstance(lo, int) or not isinstance(hi, int) or isinstance(lo, bool) or isinstance(hi, bool):
            problems.append(f"{b['band']}: min_score and max_score must be whole numbers")
        elif not (1 <= lo <= hi <= 25):
            problems.append(f"{b['band']}: scores must satisfy 1 ≤ min ≤ max ≤ 25")
        if not isinstance(b.get("colour"), str) or not HEX_COLOUR.match(b["colour"]):
            problems.append(f"{b['band']}: colour must be a hex colour like #16a34a")
    if problems:
        return problems
    by_name = {b["band"]: b for b in bands}
    ordered = [by_name[n] for n in BANDS]
    expected = 1
    for b in ordered:
        if b["min_score"] > expected:
            problems.append(f"scores {expected}–{b['min_score'] - 1} are not in any band")
        elif b["min_score"] < expected:
            problems.append(f"{b['band']} overlaps the band below it (starts at {b['min_score']}, "
                            f"expected {expected})")
        expected = b["max_score"] + 1
    if not problems and expected != 26:
        problems.append(f"scores {expected}–25 are not in any band")
    return problems


def validate_scale(axis: str, levels: list[dict]) -> list[str]:
    nice = axis.lower()
    if sorted(l.get("level") for l in levels if isinstance(l.get("level"), int)) != [1, 2, 3, 4, 5] \
            or len(levels) != MATRIX_SIZE:
        return [f"the {nice} scale must list levels 1 to 5 exactly once"]
    problems = []
    for l in levels:
        if not isinstance(l.get("label"), str) or not l["label"].strip():
            problems.append(f"{nice} level {l['level']} needs a label")
        elif len(l["label"].strip()) > 60:
            problems.append(f"{nice} level {l['level']}: keep the label under 60 characters")
    return problems


def save(conn, tenant_id: str, user_id: str | None, *, likelihood=None, impact=None,
         bands=None, appetite_max_score=None) -> None:
    """Write whichever parts were given (already validated). Every save pins a methodology row,
    so the organisation stops following the code defaults from then on."""
    rm, sl, rb = t("risk_methodologies"), t("risk_scale_levels"), t("risk_bands")
    now = now_iso()
    existing = conn.execute(select(rm.c.id, rm.c.appetite_max_score)
                            .where(rm.c.tenant_id == tenant_id)).mappings().first()
    appetite = appetite_max_score if appetite_max_score is not None else (
        existing["appetite_max_score"] if existing else DEFAULT_APPETITE)
    if existing:
        conn.execute(update(rm).where(rm.c.tenant_id == tenant_id).values(
            appetite_max_score=appetite, updated_by_user_id=user_id, updated_at=now))
    else:
        conn.execute(insert(rm).values(tenant_id=tenant_id, matrix_size=MATRIX_SIZE,
                                       appetite_max_score=appetite, updated_by_user_id=user_id,
                                       created_at=now, updated_at=now))
    for axis, levels in (("LIKELIHOOD", likelihood), ("IMPACT", impact)):
        if levels is None:
            continue
        conn.execute(delete(sl).where(sl.c.tenant_id == tenant_id, sl.c.axis == axis))
        conn.execute(insert(sl), [{"tenant_id": tenant_id, "axis": axis, "level": l["level"],
                                   "label": l["label"].strip(),
                                   "definition": (l.get("definition") or "").strip() or None}
                                  for l in levels])
    if bands is not None:
        conn.execute(delete(rb).where(rb.c.tenant_id == tenant_id))
        conn.execute(insert(rb), [{"tenant_id": tenant_id, "band": b["band"],
                                   "min_score": b["min_score"], "max_score": b["max_score"],
                                   "colour": b["colour"].lower()} for b in bands])

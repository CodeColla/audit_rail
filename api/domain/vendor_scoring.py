"""#35 — weighted scoring for vendor questionnaires.

Same config shape as api/domain/scoring.py (`response_weights`, `verdict_thresholds`), so a
template's `scoring_config` reads like an audit template's. Two differences:

* each answer carries a weight, and the score is `Σ weight·w(value) / Σ weight` over the
  answers whose value has a numeric weight (N/A and unknown values are left out). With every
  weight 1 that is exactly `scoring.evaluate`.
* the verdicts are the third_party_assessments outcomes (PASS / PASS_WITH_ACTIONS / FAIL), and
  any failed critical item caps the *suggestion* at PASS_WITH_ACTIONS. The reviewer decides;
  this only suggests.
"""

from __future__ import annotations

from api.domain.scoring import DEFAULT_CONFIG

OUTCOMES = ("PASS", "PASS_WITH_ACTIONS", "FAIL")

VENDOR_DEFAULT_CONFIG = {
    "response_weights": dict(DEFAULT_CONFIG["response_weights"]),
    "na_handling": "excluded",
    "verdict_thresholds": [
        {"verdict": "PASS", "min_pct": 85},
        {"verdict": "PASS_WITH_ACTIONS", "min_pct": 60},
        {"verdict": "FAIL", "min_pct": 0},
    ],
}


def effective_config(config: dict | None) -> dict:
    """The template's config over the vendor defaults; `{}` means "all defaults"."""
    config = config or {}
    return {
        "response_weights": config.get("response_weights") or VENDOR_DEFAULT_CONFIG["response_weights"],
        "na_handling": "excluded",
        "verdict_thresholds": config.get("verdict_thresholds") or VENDOR_DEFAULT_CONFIG["verdict_thresholds"],
    }


def validate_config(config: dict) -> str | None:
    """None if `config` is a usable scoring config, else what is wrong with it."""
    if not isinstance(config, dict):
        return "scoring_config must be an object"
    unknown = set(config) - {"response_weights", "verdict_thresholds", "na_handling"}
    if unknown:
        return f"scoring_config has unknown keys: {', '.join(sorted(unknown))}"
    weights = config.get("response_weights")
    if weights is not None:
        if not isinstance(weights, dict) or not weights:
            return "response_weights must be an object of value → weight"
        for k, v in weights.items():
            if not isinstance(k, str) or not k.strip():
                return "response_weights keys must be response values"
            if v is not None and (isinstance(v, bool) or not isinstance(v, (int, float))
                                  or not 0 <= v <= 1):
                return f"response_weights[{k!r}] must be a number between 0 and 1, or null"
    bands = config.get("verdict_thresholds")
    if bands is not None:
        if not isinstance(bands, list) or not bands:
            return "verdict_thresholds must be a non-empty list"
        seen = set()
        for b in bands:
            if not isinstance(b, dict) or b.get("verdict") not in OUTCOMES:
                return f"each verdict threshold needs a verdict in {', '.join(OUTCOMES)}"
            pct = b.get("min_pct")
            if isinstance(pct, bool) or not isinstance(pct, (int, float)) or not 0 <= pct <= 100:
                return "each verdict threshold needs min_pct between 0 and 100"
            if b["verdict"] in seen:
                return f"verdict {b['verdict']} appears twice"
            seen.add(b["verdict"])
        if not any(b["min_pct"] == 0 for b in bands):
            return "one verdict threshold must start at min_pct 0"
    return None


def is_failed(answer: dict) -> bool:
    """A value the item lists as failing, or a reviewer's REJECTED."""
    if answer.get("review_status") == "REJECTED":
        return True
    value = answer.get("value")
    return value is not None and value in (answer.get("fail_values") or [])


def evaluate_weighted(answers: list[dict], config: dict | None = None) -> dict:
    """answers: dicts with value, weight, is_critical, fail_values, review_status."""
    cfg = effective_config(config)
    weights = cfg["response_weights"]
    num = den = 0.0
    for a in answers:
        if a.get("value") is None:
            continue
        w = weights.get(a["value"])
        if w is None:
            continue
        item_weight = float(a.get("weight") or 1)
        num += item_weight * w
        den += item_weight
    # round() as in scoring.evaluate, so equal inputs give an equal score.
    pct = round(100 * num / den) if den else 0
    verdict = None
    for band in sorted(cfg["verdict_thresholds"], key=lambda b: b["min_pct"], reverse=True):
        if pct >= band["min_pct"]:
            verdict = band["verdict"]
            break
    verdict = verdict or "FAIL"
    failed = [a for a in answers if is_failed(a)]
    failed_critical = [a for a in failed if a.get("is_critical")]
    suggested = verdict
    if failed_critical and suggested == "PASS":
        suggested = "PASS_WITH_ACTIONS"
    answered = sum(1 for a in answers if a.get("value") is not None)
    return {"score_pct": pct, "verdict": verdict, "suggested_outcome": suggested,
            "scored": round(den, 2), "answered": answered, "total": len(answers),
            "failed_count": len(failed), "failed_critical_count": len(failed_critical),
            "failed_answer_ids": [a["id"] for a in failed if "id" in a],
            "failed_critical_answer_ids": [a["id"] for a in failed_critical if "id" in a]}

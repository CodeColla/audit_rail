"""GitHub organisation tests, over what the #36 GitHub connector collected."""

from __future__ import annotations

from api.control_tests.base import CannotEvaluate, EvalContext, Outcome, TestDef, plural, ref
from api.control_tests.data import latest_summaries as _latest_summaries
from api.control_tests.data import objects as _objects


def org_requires_2fa(ctx: EvalContext) -> Outcome:
    rows = _latest_summaries(ctx, "github.org_security_settings")
    if not rows:
        raise CannotEvaluate("No organisation security settings have been collected yet.")
    unknown = [r for r in rows if r["summary"].get("two_factor_required") is None]
    if unknown:
        raise CannotEvaluate("The GitHub token cannot see whether 2FA is required (an "
                             "organisation owner's token is needed) for "
                             + ", ".join(r["source_label"] for r in unknown) + ".")
    off = [r for r in rows if r["summary"].get("two_factor_required") is not True]
    failing = [ref("evidence", r["evidence_id"], r["source_label"], connector_id=r["connector_id"])
               for r in off]
    if off:
        return Outcome("FAIL", "Two-factor authentication is not required in "
                       + ", ".join(r["source_label"] for r in off) + ".",
                       {"organisations": len(rows), "not_required": len(off)}, failing)
    return Outcome("PASS", f"Two-factor authentication is required in "
                   f"{plural(len(rows), 'organisation')}.", {"organisations": len(rows)})


def no_members_without_2fa(ctx: EvalContext) -> Outcome:
    members = _objects(ctx, "github.member")
    if not members:
        raise CannotEvaluate("No organisation members have been collected yet.")
    known = [m for m in members if (m["payload"] or {}).get("two_factor_disabled") is not None]
    if not known:
        raise CannotEvaluate("The GitHub token cannot list members without 2FA (an "
                             "organisation owner's token is needed).")
    bad = [m for m in known if m["payload"].get("two_factor_disabled") is True]
    details = {"members": len(members), "checked": len(known), "without_2fa": len(bad)}
    if bad:
        return Outcome("FAIL", f"{plural(len(bad), 'member')} without two-factor authentication: "
                       + ", ".join(m["display_name"] or m["external_id"] for m in bad[:10])
                       + ("…" if len(bad) > 10 else "") + ".", details,
                       [ref("connector_object", m["id"], m["display_name"],
                            connector_id=m["connector_id"]) for m in bad])
    return Outcome("PASS", f"All {plural(len(known), 'member')} use two-factor authentication.",
                   details)


def default_branches_protected(ctx: EvalContext) -> Outcome:
    repos = _objects(ctx, "github.repo")
    visible = [r for r in repos if (r["payload"] or {}).get("protection_visible", True)]
    if repos and not visible:
        raise CannotEvaluate("Branch protection is not readable on any repository — grant the "
                             "token Repository › Administration (read).")
    bad = [r for r in visible if not (r["payload"] or {}).get("protected")]
    details = {"repositories": len(repos), "checked": len(visible), "unprotected": len(bad),
               "not_visible": len(repos) - len(visible)}
    if bad:
        return Outcome("FAIL", f"{plural(len(bad), 'repository', 'repositories')} with an "
                       "unprotected default branch: "
                       + ", ".join(r["display_name"] for r in bad[:10])
                       + ("…" if len(bad) > 10 else "") + ".", details,
                       [ref("connector_object", r["id"], r["display_name"],
                            connector_id=r["connector_id"]) for r in bad])
    note = f" ({details['not_visible']} not readable)" if details["not_visible"] else ""
    return Outcome("PASS", f"Every default branch is protected across "
                   f"{plural(len(visible), 'repository', 'repositories')}{note}.", details)


TESTS = (
    TestDef("github.org_requires_2fa", "GitHub organisation requires 2FA",
            "Every connected GitHub organisation enforces two-factor authentication for its "
            "members.", "github", org_requires_2fa, ("AM 3.a",)),
    TestDef("github.no_members_without_2fa", "No GitHub members without 2FA",
            "No member of a connected GitHub organisation has two-factor authentication turned "
            "off.", "github", no_members_without_2fa, ("AM 3.a",)),
    TestDef("github.default_branches_protected", "GitHub default branches are protected",
            "Every repository's default branch has branch protection or a ruleset, so changes "
            "go through review.", "github", default_branches_protected, ("VP 5.a",)),
)

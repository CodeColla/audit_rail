"""#86 — ISMS scope & SoA profile: the questionnaire and facts, the rules engine, proposals that
never overwrite a person's decision, presets across organisations, the SoA export's scope section,
the Controls scope filter, onboarding skip, webhooks and RBAC."""

from __future__ import annotations

import uuid

import pytest
from sqlalchemy import text as sqltext

from tests.test_rbac import _member_with_role, _signup
from tests.test_readiness_soa import _docx_text, _pdf_text

ISO = "ISO27001-2022"
SDLC = ("A.8.25", "A.8.26", "A.8.28", "A.8.29", "A.8.31")
NO_DEV = "Out of scope: the organisation does not develop software, in house or outsourced."


# ─────────────────────────────────────────────────────────────── helpers

def _ok(r, code=200):
    assert r.status_code == code, r.text
    return r.json()


def _org(client):
    org, email = _signup(client)
    tok = client.post("/api/auth/login", json={"email": email, "password": "Passw0rdOne"})
    h = {"Authorization": f"Bearer {tok.json()['access_token']}"}
    return {"tid": org["tenant_id"], "h": h}


def _owner():
    from api.core.database import owner_engine
    return owner_engine


def _q(sql, **kw):
    with _owner().connect() as c:
        return c.execute(sqltext(sql), kw).all()


def _framework(client, h, code=ISO):
    return next(f for f in _ok(client.get("/api/scope/frameworks", headers=h)) if f["code"] == code)


def _manufacturing(client, h):
    return _ok(client.post("/api/scope/presets/builtin:manufacturing-it-office/apply", headers=h, json={}))


def _propose(client, h, code=ISO):
    fid = _framework(client, h, code)["id"]
    return _ok(client.post(f"/api/scope/proposals?framework_id={fid}", headers=h), 201), fid


def _items(p, ref=None, kind=None):
    return [i for i in p["items"] if (ref is None or i["ref"] == ref) and (kind is None or i["target_kind"] == kind)]


def _one(p, ref, kind="CLAUSE"):
    found = _items(p, ref, kind)
    assert len(found) == 1, (ref, kind, [i["ref"] for i in p["items"]])
    return found[0]


def _soa_rows(client, h, fid):
    return {c["ref"]: c for c in _ok(client.get(f"/api/frameworks/{fid}/soa", headers=h))["clauses"]}


def _controls(client, h, **params):
    qs = "&".join(f"{k}={v}" for k, v in params.items())
    return {c["code"]: c for c in _ok(client.get(f"/api/library/controls?{qs}", headers=h))}


# ─────────────────────────────────────────────────────────────── pure: catalogue, facts, rules

def test_facts_are_derived_from_answers_and_premises():
    from api.domain import scope_catalog as cat
    facts, known = cat.derive({"sdlc_model": "BOTH", "hosting_model": "ON_PREM",
                               "processes_sensitive_data": True, "regulations": ["DPDP", "RBI"],
                               "client_domains": ["BANKING"], "work_model": "HYBRID",
                               "headcount_contractors": 0}, [])
    assert {"in_house_dev", "outsourced_dev", "own_datacenter", "processes_personal_data",
            "processes_sensitive_data", "reg_dpdp", "reg_rbi", "serves_banking",
            "remote_workforce"} <= facts
    assert "uses_cloud" not in facts and "uses_cloud" in known       # known false
    assert "has_contractors" not in facts and "has_contractors" in known
    assert "reg_gdpr" in known and "reg_gdpr" not in facts
    assert "own_platform" not in known and "premises_in_scope" not in known   # never answered

    premises = cat.validate_premises([
        {"name": "DC", "kind": "DATA_CENTRE", "in_isms_scope": True},
        {"name": "Plant", "kind": "PLANT", "in_isms_scope": False, "exclusion_reason": "no IT"}])
    facts, known = cat.derive({}, premises)
    assert {"own_datacenter", "premises_in_scope"} <= facts
    assert "it_premises_in_scope" in known and "it_premises_in_scope" not in facts


def test_answers_and_premises_are_validated():
    from fastapi import HTTPException
    from api.domain import scope_catalog as cat
    assert cat.validate_answers({"sector": "MANUFACTURING", "sector_other": " ", "regulations": ["GDPR", "DPDP", "DPDP"]}) \
        == {"sector": "MANUFACTURING", "regulations": ["DPDP", "GDPR"]}
    for bad in ({"nope": 1}, {"sector": "SPACE"}, {"uses_ai_ml": "yes"}, {"headcount_fte": -1},
                {"headcount_fte": True}, {"regulations": "DPDP"}):
        with pytest.raises(HTTPException):
            cat.validate_answers(bad)
    for bad in ([{"name": ""}], [{"name": "X", "in_isms_scope": False}], [{"name": "X", "country": "IND"}],
                [{"name": "X", "kind": "MOON"}], [{"name": "X", "colour": "red"}]):
        with pytest.raises(HTTPException):
            cat.validate_premises(bad)
    assert cat.validate_premises([{"name": " HQ ", "country": "in"}])[0]["country"] == "IN"


def test_rule_evaluation_any_all_none_and_unknowns():
    from fastapi import HTTPException
    from api.domain.scope_rules import evaluate, validate_condition
    known = {"a", "b", "c"}
    assert evaluate({"any": ["a", "b"]}, {"b"}, known)[0] is True
    assert evaluate({"any": ["a", "b"]}, set(), known)[0] is False
    assert evaluate({"all": ["a", "b"]}, {"a"}, known)[0] is False
    assert evaluate({"all": ["a", "b"]}, {"a", "b"}, known)[0] is True
    assert evaluate({"none": ["c"]}, {"c"}, known)[0] is False
    assert evaluate({"any": ["a"], "none": ["c"]}, {"a"}, known)[0] is True
    # three-valued: an answer that already settles it is enough, an open one is not
    assert evaluate({"any": ["a", "x"]}, {"a"}, known)[0] is True
    assert evaluate({"any": ["a", "x"]}, set(), known)[0] is None
    assert evaluate({"all": ["a", "x"]}, set(), known)[0] is False
    assert evaluate({"all": ["a", "x"]}, {"a"}, known)[0] is None
    assert validate_condition({"any": ["uses_cloud", "uses_cloud"], "none": []}) == {"any": ["uses_cloud"]}
    for bad in ({}, {"any": []}, {"any": ["not_a_fact"]}, {"some": ["uses_cloud"]}, {"all": "uses_cloud"}):
        with pytest.raises(HTTPException):
            validate_condition(bad)


def test_every_builtin_rule_is_valid_and_names_a_seeded_target():
    from api.domain import control_library, frameworks
    from api.domain.scope_rules import BUILTIN_RULES, validate_condition
    refs = {code: {r for r, _ in clauses} for code, (_n, _v, clauses) in frameworks.BASELINE.items()}
    codes = {c[0] for defs in control_library.F.values() for c in defs}
    keys = [r["key"] for r in BUILTIN_RULES]
    assert len(keys) == len(set(keys))
    for r in BUILTIN_RULES:
        assert validate_condition(r["condition"]) == r["condition"], r["key"]
        assert r["na_justification"].startswith("Out of scope:"), r["key"]
        if r["target_kind"] == "CLAUSE":
            assert r["target_ref"] in refs[r["framework_code"]], r["key"]
        else:
            assert r["framework_code"] is None and r["target_ref"] in codes, r["key"]


# ─────────────────────────────────────────────────────────────── profile, revisions, history

def test_profile_is_created_lazily_saved_atomically_and_revised(app_client):
    o = _org(app_client)
    h = o["h"]
    p = _ok(app_client.get("/api/scope/profile", headers=h))
    assert p["status"] == "NOT_STARTED" and p["revision_no"] is None and p["premises"] == []
    assert "sdlc_model" in p["unanswered"]
    cat = _ok(app_client.get("/api/scope/catalog", headers=h))
    assert [s["key"] for s in cat["sections"]][:2] == ["organisation", "premises"]
    assert any(f["key"] == "in_house_dev" for f in cat["facts"])

    body = {"answers": {"sector": "IT_SERVICES", "sdlc_model": "IN_HOUSE", "hosting_model": "CLOUD"},
            "premises": [{"name": "HQ", "city": "Pune", "country": "IN", "it_operations": True},
                         {"name": "Depot", "kind": "WAREHOUSE", "in_isms_scope": False,
                          "exclusion_reason": "storage only"}],
            "scope_statement": "All IT services.", "change_note": "first pass"}
    saved = _ok(app_client.put("/api/scope/profile", headers=h, json=body))
    assert saved["changed"] and saved["status"] == "DRAFT" and saved["revision_no"] == 1
    assert {f["key"] for f in saved["facts"]} >= {"in_house_dev", "uses_cloud", "premises_in_scope",
                                                  "it_premises_in_scope"}
    assert saved["premises_in_scope"] == 1 and saved["premises_total"] == 2
    # the same content again writes nothing
    again = _ok(app_client.put("/api/scope/profile", headers=h, json=body))
    assert again["changed"] is False and again["revision_no"] == 1
    stored = _q("SELECT facts FROM scope_profiles WHERE tenant_id=:t", t=o["tid"])[0][0]
    assert "in_house_dev" in stored

    # a bad premise rolls back the whole save
    bad = {**body, "answers": {"sector": "BFSI"}, "premises": [{"name": "X", "in_isms_scope": False}]}
    assert app_client.put("/api/scope/profile", headers=h, json=bad).status_code == 400
    assert _ok(app_client.get("/api/scope/profile", headers=h))["answers"]["sector"] == "IT_SERVICES"

    conf = _ok(app_client.post("/api/scope/profile/confirm", headers=h))
    assert conf["status"] == "CONFIRMED" and conf["confirmed_at"] and conf["revision_no"] == 2
    # editing a confirmed profile sends it back to DRAFT
    edited = _ok(app_client.put("/api/scope/profile", headers=h, json={
        **body, "premises": body["premises"][:1], "answers": {**body["answers"], "work_model": "HYBRID"}}))
    assert edited["status"] == "DRAFT" and edited["revision_no"] == 3

    revs = _ok(app_client.get("/api/scope/profile/revisions", headers=h))
    assert [r["revision_no"] for r in revs] == [3, 2, 1]
    assert revs[2]["change_note"] == "first pass" and revs[1]["change_note"] == "Confirmed"
    assert revs[0]["facts_added"] == ["remote_workforce"]
    r3 = _ok(app_client.get("/api/scope/profile/revisions/3", headers=h))
    assert r3["diff"]["premises_removed"] == ["Depot"]
    assert [a["key"] for a in r3["diff"]["answers"]] == ["work_model"]
    assert r3["diff"]["status_before"] == "CONFIRMED" and r3["diff"]["status_after"] == "DRAFT"
    assert app_client.get("/api/scope/profile/revisions/99", headers=h).status_code == 404
    acts = {a for (a,) in _q("SELECT action FROM activity_log WHERE tenant_id=:t", t=o["tid"])}
    assert {"scope.profile_updated", "scope.profile_confirmed"} <= acts


def test_confirm_needs_a_saved_profile(app_client):
    h = _org(app_client)["h"]
    assert app_client.post("/api/scope/profile/confirm", headers=h).status_code == 409


def test_revisions_are_append_only(app_client):
    o = _org(app_client)
    _manufacturing(app_client, o["h"])
    from api.core.database import tenant_scope
    with tenant_scope(o["tid"]):
        with pytest.raises(Exception, match="append-only"):
            with _owner().begin() as c:
                c.execute(sqltext("UPDATE scope_profile_revisions SET change_note='x' WHERE tenant_id=:t"),
                          {"t": o["tid"]})


def test_onboarding_skip_marks_the_profile_and_keeps_it_not_started(app_client):
    o = _org(app_client)
    p = _ok(app_client.post("/api/scope/profile/skip", headers=o["h"]))
    assert p["skipped_at"] and p["status"] == "NOT_STARTED" and p["revision_no"] is None
    first = p["skipped_at"]
    assert _ok(app_client.post("/api/scope/profile/skip", headers=o["h"]))["skipped_at"] == first


# ─────────────────────────────────────────────────────────────── preview and proposals

def _counts(tid):
    return {tbl: _q(f"SELECT count(*) FROM {tbl} WHERE tenant_id=:t", t=tid)[0][0]
            for tbl in ("applicability_statements", "statements_of_applicability", "soa_proposals",
                        "soa_proposal_items", "scope_applicability_rules")}


def test_preview_has_no_side_effects(app_client):
    o = _org(app_client)
    h = o["h"]
    fid = _framework(app_client, h)["id"]
    assert app_client.get(f"/api/scope/rules/preview?framework_id={fid}", headers=h).status_code == 409
    _manufacturing(app_client, h)
    before = _counts(o["tid"])
    pv = _ok(app_client.get(f"/api/scope/rules/preview?framework_id={fid}", headers=h))
    assert _counts(o["tid"]) == before
    assert before["scope_applicability_rules"] == 0 and before["statements_of_applicability"] == 0
    assert {i["ref"] for i in pv["items"] if i["group"] == "not_applicable"} >= set(SDLC)
    assert pv["summary"]["total"] == len(pv["items"])


def test_proposal_marks_the_right_clauses_and_controls_not_applicable(app_client):
    o = _org(app_client)
    h = o["h"]
    _manufacturing(app_client, h)
    p, fid = _propose(app_client, h)
    assert p["status"] == "OPEN" and p["profile_revision_no"] == 1 and p["framework"]["code"] == ISO
    for ref in SDLC:
        it = _one(p, ref)
        assert (it["proposed_applicable"], it["proposed_justification"], it["group"]) == (False, NO_DEV, "not_applicable")
    assert _one(p, "A.5.23")["proposed_applicable"] is False                 # no cloud
    assert "cloud" in _one(p, "A.5.23")["proposed_justification"]
    pii = _one(p, "A.5.34")                                                  # employee PII under DPDP
    assert pii["proposed_applicable"] is True and pii["group"] == "unchanged"
    assert pii["proposed_justification"] == "In scope: the organisation processes personal data."
    assert _one(p, "A.7.1")["proposed_applicable"] is True                   # the IT office is in scope
    assert _one(p, "A.6.7")["proposed_applicable"] is False                  # everyone on site
    assert not _items(p, "A.5.1")                                            # no rule: not in the proposal
    assert _one(p, "AS 1.a", "CONTROL")["proposed_applicable"] is False
    assert _one(p, "CS 3.a", "CONTROL")["proposed_applicable"] is False
    assert _one(p, "PE 1.a", "CONTROL")["proposed_applicable"] is True
    assert all(i["decision"] == "PENDING" for i in p["items"])
    s = p["summary"]
    assert s["not_applicable"] >= 5 + 6 + 7 and s["conflict"] == 0
    # nothing changed yet
    assert _soa_rows(app_client, h, fid)["A.8.25"]["applicable"] is True
    assert _controls(app_client, h)["AS 1.a"]["applicability"] == "applicable"
    # a second proposal replaces the open one
    p2, _ = _propose(app_client, h)
    assert _ok(app_client.get(f"/api/scope/proposals/{p['id']}", headers=h))["status"] == "DISCARDED"
    listed = _ok(app_client.get(f"/api/scope/proposals?framework_id={fid}", headers=h))
    assert [x["id"] for x in listed][:2] == [p2["id"], p["id"]]
    assert _framework(app_client, h)["open_proposal_id"] == p2["id"]


def test_accept_all_and_apply_writes_soa_and_controls(app_client):
    o = _org(app_client)
    h = o["h"]
    _manufacturing(app_client, h)
    fid = _framework(app_client, h)["id"]
    # an implementation status a person set must survive the apply
    clause = _soa_rows(app_client, h, fid)["A.8.28"]["clause_id"]
    _ok(app_client.patch(f"/api/frameworks/{fid}/soa/clauses/{clause}", headers=h,
                         json={"implementation_status": "PLANNED"}))
    p, _ = _propose(app_client, h)
    # A.8.28 now has a person's row, but it says "applicable": the change still overturns it
    assert _one(p, "A.8.28")["group"] == "conflict"
    assert app_client.post(f"/api/scope/proposals/{p['id']}/apply", headers=h).status_code == 400
    d = _ok(app_client.post(f"/api/scope/proposals/{p['id']}/decide", headers=h,
                            json={"decision": "ACCEPTED", "all_changes": True}))
    assert d["decided"] == p["summary"]["applicable"] + p["summary"]["not_applicable"]
    assert _one(d, "A.8.28")["decision"] == "PENDING"
    res = _ok(app_client.post(f"/api/scope/proposals/{p['id']}/apply", headers=h))
    assert res["status"] == "APPLIED" and res["skipped_item_ids"] == [] and res["blocked_item_ids"] == []
    assert res["applied"]["clauses"] == p["summary"]["not_applicable"] - sum(
        1 for i in p["items"] if i["target_kind"] == "CONTROL" and i["group"] == "not_applicable")
    rows = _soa_rows(app_client, h, fid)
    for ref in ("A.8.25", "A.8.26", "A.8.29", "A.8.31"):
        assert rows[ref]["applicable"] is False and rows[ref]["justification"] == NO_DEV
    assert rows["A.8.28"]["applicable"] is True and rows["A.8.28"]["implementation_status"] == "PLANNED"
    assert rows["A.5.1"]["applicable"] is True and rows["A.5.1"]["justification"] is None
    ctl = _controls(app_client, h)
    assert ctl["AS 1.a"]["applicability"] == "not_applicable" and ctl["AS 1.a"]["na_justification"] == NO_DEV
    assert ctl["CS 1.a"]["applicability"] == "not_applicable"
    assert ctl["AM 3.a"]["applicability"] == "applicable"                   # no rule, untouched
    assert app_client.post(f"/api/scope/proposals/{p['id']}/apply", headers=h).status_code == 409
    acts = {a for (a,) in _q("SELECT action FROM activity_log WHERE tenant_id=:t", t=o["tid"])}
    assert {"soa.proposal_created", "soa.proposal_applied"} <= acts
    # the applied rows are people's decisions now: a new proposal shows them unchanged, not changes
    p2, _ = _propose(app_client, h)
    assert _one(p2, "A.8.25")["group"] == "unchanged" and _one(p2, "A.8.25")["current_set_by_human"]
    assert _one(p2, "AS 1.a", "CONTROL")["current_set_by_human"]


NEVER = "a proposal never changes it"


def _accept(client, h, pid, item_ids=None):
    body = {"decision": "ACCEPTED", **({"item_ids": item_ids} if item_ids else {"all_changes": True})}
    return client.post(f"/api/scope/proposals/{pid}/decide", headers=h, json=body)


def test_a_person_s_decision_is_a_conflict_that_can_never_be_accepted(app_client):
    """Decision 5 as approved: proposals NEVER overwrite a person's applicability decision,
    for SoA clauses and controls, accepted one by one or in bulk."""
    o = _org(app_client)
    h = o["h"]
    _manufacturing(app_client, h)
    fid = _framework(app_client, h)["id"]
    clause = _soa_rows(app_client, h, fid)["A.5.34"]["clause_id"]
    _ok(app_client.patch(f"/api/frameworks/{fid}/soa/clauses/{clause}", headers=h,
                         json={"applicable": False, "justification": "Our own call"}))
    cs1 = _controls(app_client, h)["CS 1.a"]["id"]
    _ok(app_client.patch(f"/api/library/controls/{cs1}", headers=h, json={"applicability": "applicable"}))
    p, _ = _propose(app_client, h)
    pii, cs = _one(p, "A.5.34"), _one(p, "CS 1.a", "CONTROL")
    assert (pii["group"], pii["current_set_by_human"], pii["current_justification"]) == ("conflict", True, "Our own call")
    assert (cs["group"], cs["current_set_by_human"]) == ("conflict", True)
    assert p["summary"]["conflict"] == 2
    assert _one(p, "CS 2.a", "CONTROL")["group"] == "not_applicable"       # nobody touched this one

    # one by one: refused, for the clause and for the control, alone or mixed with a fine item
    for ids in ([pii["id"]], [cs["id"]], [_one(p, "CS 2.a", "CONTROL")["id"], pii["id"]]):
        r = _accept(app_client, h, p["id"], ids)
        assert r.status_code == 409 and NEVER in r.json()["detail"], ids
    assert all(i["decision"] == "PENDING" for i in _ok(app_client.get(f"/api/scope/proposals/{p['id']}", headers=h))["items"])
    # rejecting or resetting one is harmless and allowed
    _ok(app_client.post(f"/api/scope/proposals/{p['id']}/decide", headers=h,
                        json={"decision": "REJECTED", "item_ids": [pii["id"]]}))
    # in bulk: held back
    d = _ok(_accept(app_client, h, p["id"]))
    assert _one(d, "CS 1.a", "CONTROL")["decision"] == "PENDING"
    assert _one(d, "CS 2.a", "CONTROL")["decision"] == "ACCEPTED"
    # the flag that used to let bulk take conflicts in is gone
    assert app_client.post(f"/api/scope/proposals/{p['id']}/decide", headers=h, json={
        "decision": "ACCEPTED", "all_changes": True, "include_conflicts": True}).status_code == 422

    # even forced into ACCEPTED behind the API's back, apply refuses to write them
    with _owner().begin() as c:
        c.execute(sqltext("UPDATE soa_proposal_items SET decision='ACCEPTED' WHERE id IN (:a, :b)"),
                  {"a": pii["id"], "b": cs["id"]})
    res = _ok(app_client.post(f"/api/scope/proposals/{p['id']}/apply", headers=h))
    assert sorted(res["blocked_item_ids"]) == sorted([pii["id"], cs["id"]])
    assert res["summary"]["applied"]["blocked_human_decision"] == 2
    rows = _soa_rows(app_client, h, fid)
    assert rows["A.5.34"]["applicable"] is False and rows["A.5.34"]["justification"] == "Our own call"
    ctl = _controls(app_client, h)
    assert ctl["CS 1.a"]["applicability"] == "applicable" and ctl["CS 2.a"]["applicability"] == "not_applicable"

    # a later proposal still cannot change them
    p2, _ = _propose(app_client, h)
    assert _one(p2, "A.5.34")["group"] == "conflict" and _one(p2, "CS 1.a", "CONTROL")["group"] == "conflict"
    assert _accept(app_client, h, p2["id"], [_one(p2, "A.5.34")["id"]]).status_code == 409
    assert _accept(app_client, h, p2["id"], [_one(p2, "CS 1.a", "CONTROL")["id"]]).status_code == 409


def test_a_decision_made_after_the_proposal_keeping_the_same_value_still_wins(app_client):
    """Nobody had decided A.8.26 / AS 2.a when the proposal was made; a person then confirms the
    current value (applicable). The snapshot still matches, but the person's decision wins."""
    h = _org(app_client)["h"]
    _manufacturing(app_client, h)
    p, fid = _propose(app_client, h)
    a826, as2 = _one(p, "A.8.26"), _one(p, "AS 2.a", "CONTROL")
    a829, as3 = _one(p, "A.8.29"), _one(p, "AS 3.a", "CONTROL")
    assert not a826["current_set_by_human"] and a826["group"] == "not_applicable"
    _ok(_accept(app_client, h, p["id"]))                                    # all accepted while nobody had decided
    _ok(app_client.patch(f"/api/frameworks/{fid}/soa/clauses/{a826['clause_id']}", headers=h, json={"applicable": True}))
    _ok(app_client.patch(f"/api/library/controls/{as2['control_id']}", headers=h, json={"applicability": "applicable"}))
    # and two more, decided after generation but before anyone accepted them
    _ok(app_client.post(f"/api/scope/proposals/{p['id']}/decide", headers=h,
                        json={"decision": "PENDING", "item_ids": [a829["id"], as3["id"]]}))
    _ok(app_client.patch(f"/api/frameworks/{fid}/soa/clauses/{a829['clause_id']}", headers=h,
                         json={"implementation_status": "PLANNED"}))
    _ok(app_client.patch(f"/api/library/controls/{as3['control_id']}", headers=h, json={"applicability": "applicable"}))

    live = _ok(app_client.get(f"/api/scope/proposals/{p['id']}", headers=h))
    for ref, kind in (("A.8.26", "CLAUSE"), ("AS 2.a", "CONTROL"), ("A.8.29", "CLAUSE"), ("AS 3.a", "CONTROL")):
        it = _one(live, ref, kind)
        assert (it["group"], it["current_set_by_human"]) == ("conflict", True), ref
    assert live["summary"]["conflict"] == 4
    for it in (a829, as3):                                                  # one by one: refused
        assert _accept(app_client, h, p["id"], [it["id"]]).status_code == 409
    d = _ok(_accept(app_client, h, p["id"]))                                # in bulk: held back
    assert d["decided"] == 0 and d["held_back_human_decisions"] == 2

    res = _ok(app_client.post(f"/api/scope/proposals/{p['id']}/apply", headers=h))
    assert sorted(res["blocked_item_ids"]) == sorted([a826["id"], as2["id"]])
    assert res["skipped_item_ids"] == []
    rows = _soa_rows(app_client, h, fid)
    assert rows["A.8.26"]["applicable"] is True and rows["A.8.29"]["applicable"] is True
    assert rows["A.8.25"]["applicable"] is False                            # nobody decided this one
    ctl = _controls(app_client, h)
    assert ctl["AS 2.a"]["applicability"] == "applicable" and ctl["AS 3.a"]["applicability"] == "applicable"
    assert ctl["AS 1.a"]["applicability"] == "not_applicable"
    assert res["applied"]["clauses"] >= 1 and res["applied"]["controls"] >= 1


def test_only_accepted_control_items_change_controls(app_client):
    h = _org(app_client)["h"]
    _manufacturing(app_client, h)
    p, _ = _propose(app_client, h)
    as1, as2 = _one(p, "AS 1.a", "CONTROL"), _one(p, "AS 2.a", "CONTROL")
    _ok(app_client.post(f"/api/scope/proposals/{p['id']}/decide", headers=h,
                        json={"decision": "ACCEPTED", "item_ids": [as1["id"]]}))
    _ok(app_client.post(f"/api/scope/proposals/{p['id']}/decide", headers=h,
                        json={"decision": "REJECTED", "item_ids": [as2["id"]]}))
    res = _ok(app_client.post(f"/api/scope/proposals/{p['id']}/apply", headers=h))
    assert res["applied"] == {"clauses": 0, "controls": 1}
    p2, _ = _propose(app_client, h)
    as2 = _one(p2, "AS 2.a", "CONTROL")
    _ok(app_client.post(f"/api/scope/proposals/{p2['id']}/decide", headers=h,
                        json={"decision": "REJECTED", "item_ids": [as2["id"]]}))
    d = _ok(app_client.post(f"/api/scope/proposals/{p2['id']}/decide", headers=h,
                            json={"decision": "ACCEPTED", "all_changes": True}))
    assert _one(d, "AS 2.a", "CONTROL")["decision"] == "REJECTED"      # bulk never reverses a single call
    _ok(app_client.post(f"/api/scope/proposals/{p2['id']}/discard", headers=h))
    ctl = _controls(app_client, h)
    assert ctl["AS 1.a"]["applicability"] == "not_applicable"
    assert ctl["AS 2.a"]["applicability"] == "applicable" and ctl["AS 3.a"]["applicability"] == "applicable"


def test_an_item_changed_since_the_proposal_is_skipped(app_client):
    h = _org(app_client)["h"]
    _manufacturing(app_client, h)
    p, fid = _propose(app_client, h)
    _ok(app_client.post(f"/api/scope/proposals/{p['id']}/decide", headers=h,
                        json={"decision": "ACCEPTED", "all_changes": True}))
    clause = _one(p, "A.8.25")["clause_id"]
    _ok(app_client.patch(f"/api/frameworks/{fid}/soa/clauses/{clause}", headers=h,
                         json={"justification": "Decided in the meantime"}))
    as1 = _one(p, "AS 1.a", "CONTROL")
    _ok(app_client.patch(f"/api/library/controls/{as1['control_id']}", headers=h,
                         json={"applicability": "not_applicable", "na_justification": "Retired with the old app"}))
    res = _ok(app_client.post(f"/api/scope/proposals/{p['id']}/apply", headers=h))
    assert sorted(res["skipped_item_ids"]) == sorted([_one(p, "A.8.25")["id"], as1["id"]])
    assert res["blocked_item_ids"] == []          # changed since is reported as such, first
    rows = _soa_rows(app_client, h, fid)
    assert rows["A.8.25"]["applicable"] is True and rows["A.8.25"]["justification"] == "Decided in the meantime"
    assert rows["A.8.26"]["applicable"] is False
    assert _controls(app_client, h)["AS 1.a"]["na_justification"] == "Retired with the old app"
    assert res["summary"]["applied"]["skipped_changed_since"] == 2


def test_apply_is_atomic(app_client, monkeypatch):
    o = _org(app_client)
    h = o["h"]
    _manufacturing(app_client, h)
    p, fid = _propose(app_client, h)
    _ok(app_client.post(f"/api/scope/proposals/{p['id']}/decide", headers=h,
                        json={"decision": "ACCEPTED", "all_changes": True}))

    def boom(*a, **kw):
        raise RuntimeError("late failure")
    monkeypatch.setattr("api.routers.scope.webhooks.emit", boom)
    r = app_client.post(f"/api/scope/proposals/{p['id']}/apply", headers=h)
    assert r.status_code == 500 and "late failure" not in r.text
    monkeypatch.undo()
    assert _q("SELECT count(*) FROM applicability_statements WHERE tenant_id=:t", t=o["tid"])[0][0] == 0
    assert _controls(app_client, h)["AS 1.a"]["applicability"] == "applicable"
    assert _ok(app_client.get(f"/api/scope/proposals/{p['id']}", headers=h))["status"] == "OPEN"


def test_not_applicable_always_carries_a_justification(app_client):
    o = _org(app_client)
    h = o["h"]
    _manufacturing(app_client, h)
    p, _ = _propose(app_client, h)
    assert all(i["proposed_justification"] for i in p["items"])
    from api.core.database import tenant_scope
    with tenant_scope(o["tid"]):
        with pytest.raises(Exception, match="spi_na_needs_reason"):
            with _owner().begin() as c:
                c.execute(sqltext("UPDATE soa_proposal_items SET proposed_justification = NULL "
                                  "WHERE proposal_id = :p AND NOT proposed_applicable"), {"p": p["id"]})
        with pytest.raises(Exception, match="as_na_needs_reason"):
            with _owner().begin() as c:
                c.execute(sqltext("UPDATE applicability_statements SET justification = NULL "
                                  "WHERE tenant_id = :t"), {"t": o["tid"]})
                c.execute(sqltext("INSERT INTO applicability_statements (tenant_id, soa_id, clause_id, applicable) "
                                  "SELECT :t, s.id, fc.id, false FROM statements_of_applicability s "
                                  "JOIN framework_clauses fc ON fc.framework_id = s.framework_id "
                                  "WHERE s.tenant_id = :t LIMIT 1"), {"t": o["tid"]})


def test_unanswered_questions_propose_nothing(app_client):
    h = _org(app_client)["h"]
    _ok(app_client.put("/api/scope/profile", headers=h, json={"answers": {"sector": "BFSI"}}))
    p, _ = _propose(app_client, h)
    assert not _items(p, "A.8.25") and not _items(p, "AS 1.a", "CONTROL")
    needs = {n["ref"]: n["questions"] for n in p["summary"]["needs"]}
    assert needs["A.8.25"] == ["sdlc_model"]
    assert "hosting_model" in needs["A.5.23"]
    assert p["summary"]["needs_answers"] == len(p["summary"]["needs"])


def test_discard_and_closed_proposals_refuse_changes(app_client):
    h = _org(app_client)["h"]
    _manufacturing(app_client, h)
    p, _ = _propose(app_client, h)
    assert _ok(app_client.post(f"/api/scope/proposals/{p['id']}/discard", headers=h))["status"] == "DISCARDED"
    for path, kw in ((f"/api/scope/proposals/{p['id']}/decide", {"json": {"decision": "ACCEPTED", "all_changes": True}}),
                     (f"/api/scope/proposals/{p['id']}/apply", {}),
                     (f"/api/scope/proposals/{p['id']}/discard", {})):
        assert app_client.post(path, headers=h, **kw).status_code == 409, path
    assert app_client.post(f"/api/scope/proposals/{p['id']}/decide", headers=h,
                           json={"decision": "ACCEPTED"}).status_code == 400
    p2, _ = _propose(app_client, h)
    assert app_client.post(f"/api/scope/proposals/{p2['id']}/decide", headers=h,
                           json={"decision": "ACCEPTED", "item_ids": ["nope"]}).status_code == 404


def test_proposal_notices_a_newer_profile(app_client):
    h = _org(app_client)["h"]
    _manufacturing(app_client, h)
    p, _ = _propose(app_client, h)
    assert p["profile_changed_since"] is False
    prof = _ok(app_client.get("/api/scope/profile", headers=h))
    _ok(app_client.put("/api/scope/profile", headers=h, json={
        "answers": {**prof["answers"], "sdlc_model": "IN_HOUSE"},
        "premises": [{k: v for k, v in x.items() if k != "id"} for x in prof["premises"]]}))
    assert _ok(app_client.get(f"/api/scope/proposals/{p['id']}", headers=h))["profile_changed_since"] is True
    p2, _ = _propose(app_client, h)
    assert _one(p2, "A.8.25")["proposed_applicable"] is True


# ─────────────────────────────────────────────────────────────── rules

def test_rules_seed_lazily_and_builtins_can_be_disabled_not_deleted(app_client):
    o = _org(app_client)
    h = o["h"]
    from api.domain.scope_rules import BUILTIN_RULES
    rules = _ok(app_client.get("/api/scope/rules", headers=h))["rules"]
    assert len(rules) == len(BUILTIN_RULES) and all(r["verdict"] is None for r in rules)
    assert len(_ok(app_client.get("/api/scope/rules", headers=h))["rules"]) == len(BUILTIN_RULES)
    sdlc = next(r for r in rules if r["builtin_key"] == "iso.A.8.25.dev")
    assert sdlc["description"].startswith("Applies when the organisation develops software in house or")
    assert app_client.delete(f"/api/scope/rules/{sdlc['id']}", headers=h).status_code == 400
    assert app_client.patch(f"/api/scope/rules/{sdlc['id']}", headers=h,
                            json={"condition": {"all": ["uses_cloud"]}}).status_code == 400
    off = _ok(app_client.patch(f"/api/scope/rules/{sdlc['id']}", headers=h,
                               json={"enabled": False, "na_justification": "Out of scope: no code here."}))
    assert off["enabled"] is False and off["na_justification"] == "Out of scope: no code here."
    _manufacturing(app_client, h)
    p, _ = _propose(app_client, h)
    assert not _items(p, "A.8.25") and _items(p, "A.8.26")
    assert next(r for r in _ok(app_client.get("/api/scope/rules", headers=h))["rules"]
                if r["builtin_key"] == "iso.A.8.26.dev")["verdict"] == "FAILS"


def test_custom_rules_are_validated_and_drive_proposals(app_client):
    h = _org(app_client)["h"]
    for bad in ({"target_kind": "CLAUSE", "target_ref": "A.5.1", "condition": {"all": ["uses_cloud"]},
                 "na_justification": "x"},                                   # no framework_code
                {"target_kind": "CONTROL", "target_ref": "AM 3.a", "condition": {"all": ["nope"]},
                 "na_justification": "x"},
                {"target_kind": "CONTROL", "target_ref": "AM 3.a", "condition": {"all": ["uses_cloud"]},
                 "na_justification": " "}):
        assert app_client.post("/api/scope/rules", headers=h, json=bad).status_code == 400, bad
    rule = _ok(app_client.post("/api/scope/rules", headers=h, json={
        "target_kind": "CONTROL", "target_ref": "AM 3.a", "condition": {"any": ["uses_cloud", "in_house_dev"]},
        "na_justification": "Out of scope: no cloud and no development, so SSO is not required."}), 201)
    assert rule["source"] == "CUSTOM"
    clause_rule = _ok(app_client.post("/api/scope/rules", headers=h, json={
        "target_kind": "CLAUSE", "framework_code": ISO, "target_ref": "A.5.7",
        "condition": {"none": ["sector_manufacturing"]},
        "na_justification": "Out of scope: threat intelligence is handled by the group."}), 201)
    _manufacturing(app_client, h)
    p, _ = _propose(app_client, h)
    assert _one(p, "AM 3.a", "CONTROL")["proposed_applicable"] is False
    assert _one(p, "A.5.7")["proposed_justification"] == "Out of scope: threat intelligence is handled by the group."
    upd = _ok(app_client.patch(f"/api/scope/rules/{rule['id']}", headers=h,
                               json={"condition": {"all": ["processes_personal_data"]}}))
    assert upd["condition"] == {"all": ["processes_personal_data"]} and upd["verdict"] == "HOLDS"
    _ok(app_client.delete(f"/api/scope/rules/{clause_rule['id']}", headers=h))
    p2, _ = _propose(app_client, h)
    assert not _items(p2, "A.5.7") and _one(p2, "AM 3.a", "CONTROL")["proposed_applicable"] is True


# ─────────────────────────────────────────────────────────────── presets

def test_builtin_presets_are_listed_and_cannot_be_deleted(app_client):
    h = _org(app_client)["h"]
    presets = _ok(app_client.get("/api/scope/presets", headers=h))
    assert [p["id"] for p in presets] == ["builtin:manufacturing-it-office", "builtin:it-services-aws-dev",
                                          "builtin:saas-cloud-pii"]
    assert presets[0]["name"] == "Manufacturing — 1 IT office + plant floors" and presets[0]["premises"] == 4
    assert app_client.delete("/api/scope/presets/builtin:saas-cloud-pii", headers=h).status_code == 400
    assert app_client.get("/api/scope/presets/builtin:nope", headers=h).status_code == 404
    prof = _ok(app_client.post("/api/scope/presets/builtin:saas-cloud-pii/apply", headers=h, json={}))
    assert prof["preset_key"] == "builtin:saas-cloud-pii" and prof["status"] == "DRAFT"
    assert {"own_platform", "uses_cloud", "processes_sensitive_data"} <= {f["key"] for f in prof["facts"]}
    assert _ok(app_client.get("/api/scope/profile/revisions", headers=h))[0]["change_note"] \
        == "Started from preset: SaaS — cloud-only + customer PII"


def test_preset_export_import_round_trip_into_a_second_organisation(app_client):
    a, b = _org(app_client), _org(app_client)
    _manufacturing(app_client, a["h"])
    prof_a = _ok(app_client.get("/api/scope/profile", headers=a["h"]))
    assert app_client.post("/api/scope/presets", headers=b["h"], json={"name": "x"}).status_code == 409
    rules = _ok(app_client.get("/api/scope/rules", headers=a["h"]))["rules"]
    a75 = next(r for r in rules if r["builtin_key"] == "iso.A.6.7.remote")
    _ok(app_client.patch(f"/api/scope/rules/{a75['id']}", headers=a["h"], json={"enabled": False}))
    _ok(app_client.post("/api/scope/rules", headers=a["h"], json={
        "target_kind": "CONTROL", "target_ref": "LM 3.a", "condition": {"all": ["it_premises_in_scope"]},
        "na_justification": "Out of scope: no IT site, nothing to monitor."}), 201)
    saved = _ok(app_client.post("/api/scope/presets", headers=a["h"], json={
        "name": "Our plants", "description": "Two plants and an IT office", "include_rules": True}), 201)
    assert saved["rule_overrides"]["disabled_builtins"] == ["iso.A.6.7.remote"]
    assert app_client.post("/api/scope/presets", headers=a["h"], json={"name": "Our plants"}).status_code == 409

    exp = app_client.get(f"/api/scope/presets/{saved['id']}/export.json", headers=a["h"])
    assert exp.status_code == 200 and "attachment" in exp.headers["content-disposition"]
    doc = exp.json()
    assert doc["format"] == "auditrail.scope-preset" and "id" not in doc and a["tid"] not in exp.text
    # the file is for B, but B cannot read A's preset directly
    assert app_client.get(f"/api/scope/presets/{saved['id']}/export.json", headers=b["h"]).status_code == 404

    imp = _ok(app_client.post("/api/scope/presets/import", headers=b["h"], json=doc), 201)
    assert imp["name"] == "Our plants" and imp["source"] == "CUSTOM"
    again = _ok(app_client.post("/api/scope/presets/import", headers=b["h"], json=doc), 201)
    assert again["name"] == "Our plants (2)"
    for bad in ({**doc, "format": "x"}, {**doc, "answers": {"sector": "SPACE"}},
                {**doc, "rule_overrides": {"disabled_builtins": ["nope"]}}, {**doc, "extra": 1}):
        assert app_client.post("/api/scope/presets/import", headers=b["h"], json=bad).status_code == 400

    prof_b = _ok(app_client.post(f"/api/scope/presets/{imp['id']}/apply", headers=b["h"], json={}))
    assert prof_b["answers"] == prof_a["answers"] and prof_b["rules_changed"] == 2
    assert [p["name"] for p in prof_b["premises"]] == [p["name"] for p in prof_a["premises"]]
    b_rules = _ok(app_client.get("/api/scope/rules", headers=b["h"]))["rules"]
    assert next(r for r in b_rules if r["builtin_key"] == "iso.A.6.7.remote")["enabled"] is False
    assert any(r["source"] == "CUSTOM" and r["target_ref"] == "LM 3.a" for r in b_rules)
    # applying twice adds nothing new
    assert _ok(app_client.post(f"/api/scope/presets/{imp['id']}/apply", headers=b["h"], json={}))["rules_changed"] == 0
    _ok(app_client.delete(f"/api/scope/presets/{again['id']}", headers=b["h"]))
    assert len(_ok(app_client.get("/api/scope/presets", headers=b["h"]))) == 4


# ─────────────────────────────────────────────────────────────── SoA export, Controls, webhooks

def test_soa_export_carries_the_scope_section(app_client):
    h = _org(app_client)["h"]
    fid = _framework(app_client, h)["id"]
    before = _pdf_text(app_client.get(f"/api/frameworks/{fid}/soa/export.pdf", headers=h).content)
    assert "ISMS scope" not in before
    _manufacturing(app_client, h)
    _ok(app_client.post("/api/scope/profile/confirm", headers=h))
    soa = _ok(app_client.get(f"/api/frameworks/{fid}/soa", headers=h))["scope_profile"]
    assert soa["status"] == "CONFIRMED" and soa["revision_no"] == 2 and len(soa["premises_in_scope"]) == 1
    pdf = _pdf_text(app_client.get(f"/api/frameworks/{fid}/soa/export.pdf", headers=h).content)
    for s in ("ISMS scope", "Scope profile revision 2", "confirmed on", "Premises in scope",
              "Corporate & IT office", "Excluded premises", "Plant 1",
              "Plant floor: no IT operations, outside the ISMS scope", "Exclusions."):
        assert s in pdf, s
    assert pdf.index("ISMS scope") < pdf.index("A.5.1 Policies for information security")
    docx = app_client.get(f"/api/frameworks/{fid}/soa/export.docx", headers=h)
    text = _docx_text(docx.content)
    assert "ISMS scope" in text and "Central warehouse" in text and "Storage only" in text
    snap = app_client.post(f"/api/frameworks/{fid}/soa/snapshot?format=pdf", headers=h)
    if snap.status_code == 200:          # needs the signer as a person, which signup makes
        assert "ISMS scope" in _pdf_text(snap.content)


def test_controls_scope_filter_and_suggestions(app_client):
    h = _org(app_client)["h"]
    all_ = _controls(app_client, h)
    assert all(c["scope_suggestion"] is None for c in all_.values())     # no profile yet
    assert _controls(app_client, h, scope="out") == {}
    assert app_client.get("/api/library/controls?scope=maybe", headers=h).status_code == 422
    _manufacturing(app_client, h)
    sug = _controls(app_client, h)["AS 1.a"]["scope_suggestion"]
    assert sug == {"applicable": False, "reason": NO_DEV}
    assert _controls(app_client, h)["PE 1.a"]["scope_suggestion"]["applicable"] is True
    assert _controls(app_client, h)["AM 3.a"]["scope_suggestion"] is None
    p, _ = _propose(app_client, h)
    _ok(app_client.post(f"/api/scope/proposals/{p['id']}/decide", headers=h,
                        json={"decision": "ACCEPTED", "all_changes": True}))
    _ok(app_client.post(f"/api/scope/proposals/{p['id']}/apply", headers=h))
    inside, outside, every = (_controls(app_client, h, scope="in"), _controls(app_client, h, scope="out"),
                              _controls(app_client, h, scope="all"))
    assert "AS 1.a" not in inside and "AM 3.a" in inside
    assert outside["AS 1.a"]["out_of_scope_reason"] == NO_DEV and "AM 3.a" not in outside
    assert len(every) == len(inside) + len(outside) == len(all_)
    assert inside["AM 3.a"]["out_of_scope_reason"] is None
    assert set(_controls(app_client, h, scope="out", domain_code="CS")) == {f"CS {n}.a" for n in range(1, 7)}


def test_webhooks_fire_on_profile_save_and_apply(app_client):
    from api.core.database import owner_engine
    from tests.test_webhooks import _create, _deliveries
    h = _org(app_client)["h"]
    ep = _create(app_client, h, "https://scope.invalid/h", ["scope_profile.updated", "soa_proposal.applied"])
    _manufacturing(app_client, h)
    p, _ = _propose(app_client, h)
    _ok(app_client.post(f"/api/scope/proposals/{p['id']}/decide", headers=h,
                        json={"decision": "ACCEPTED", "all_changes": True}))
    _ok(app_client.post(f"/api/scope/proposals/{p['id']}/apply", headers=h))
    got = _deliveries(owner_engine, ep["id"])
    assert sorted(d["event_type"] for d in got) == ["scope_profile.updated", "soa_proposal.applied"]
    assert not any("Corporate" in str(d["payload"]) for d in got)   # ids and facts only, never premises


# ─────────────────────────────────────────────────────────────── RBAC

def _role_without_soa(tenant_id: str) -> str:
    rid = str(uuid.uuid4())
    with _owner().begin() as c:
        c.execute(sqltext("INSERT INTO roles (id, tenant_id, name, is_system) VALUES (:r, :t, :n, 0)"),
                  {"r": rid, "t": tenant_id, "n": f"Controls only {rid[:6]}"})
        c.execute(sqltext("INSERT INTO role_permissions (role_id, module, action) VALUES (:r, 'controls', 'view')"),
                  {"r": rid})
    return rid


def test_viewer_reads_editor_edits_and_no_soa_is_refused(app_client):
    o = _org(app_client)
    _manufacturing(app_client, o["h"])
    p, _ = _propose(app_client, o["h"])
    viewer, _ = _member_with_role(app_client, o["tid"], "Viewer")
    editor, _ = _member_with_role(app_client, o["tid"], "Editor")
    for path in ("/api/scope/catalog", "/api/scope/profile", "/api/scope/profile/revisions",
                 "/api/scope/rules", "/api/scope/presets", "/api/scope/frameworks",
                 f"/api/scope/proposals/{p['id']}", "/api/scope/proposals"):
        assert app_client.get(path, headers=viewer).status_code == 200, path
    prof = {"answers": {"sector": "BFSI"}}
    for method, path, kw in (("put", "/api/scope/profile", {"json": prof}),
                             ("post", "/api/scope/profile/skip", {}),
                             ("post", "/api/scope/profile/confirm", {}),
                             ("post", f"/api/scope/proposals/{p['id']}/apply", {}),
                             ("post", "/api/scope/presets/builtin:saas-cloud-pii/apply", {"json": {}}),
                             ("post", "/api/scope/rules", {"json": {}})):
        assert getattr(app_client, method)(path, headers=viewer, **kw).status_code == 403, path
    assert _ok(app_client.put("/api/scope/profile", headers=editor, json=prof))["changed"] is True

    from tests.test_rbac import _member_with_role as member
    rid = _role_without_soa(o["tid"])
    with _owner().connect() as c:
        name = c.execute(sqltext("SELECT name FROM roles WHERE id=:r"), {"r": rid}).scalar()
    nosoa, _ = member(app_client, o["tid"], name)
    assert app_client.get("/api/library/controls", headers=nosoa).status_code == 200
    for path in ("/api/scope/profile", "/api/scope/catalog", "/api/scope/rules", f"/api/scope/proposals/{p['id']}"):
        assert app_client.get(path, headers=nosoa).status_code == 403, path

"""#35 — vendor assessments: templates (manual, XLSX/CSV import, copy from an audit template,
starter), tiers, start → send → the public vendor form (save, upload, submit) with its token
rules and rate limits, staff answers and review, scoring, decide (writes the existing
third_party_assessments row, opens findings for failed critical items and tasks for other
failures on PASS_WITH_ACTIONS, files the PDF as evidence), the reassessment job, and two-tenant
isolation across all nine tables and the public routes."""

from __future__ import annotations

import datetime as dt
import io
import threading
import uuid
from pathlib import Path

import pytest
from sqlalchemy import text as sqltext

from tests.test_rbac import _member_with_role, _signup

REPO = Path(__file__).resolve().parent.parent
CSV_FIXTURE = REPO / "webui" / "e2e" / "fixtures" / "mini-bank-checklist.csv"
PDF = b"%PDF-1.4\n% vendor evidence\n1 0 obj << >> endobj\ntrailer << >>\n%%EOF\n"
TABLES = ("vendor_questionnaire_templates", "vendor_questionnaire_template_items", "vendor_profiles",
          "vendor_questionnaires", "vendor_questionnaire_answers", "vendor_questionnaire_files",
          "vendor_questionnaire_findings", "vendor_assessment_tasks", "vendor_reassessment_marks")
VA = "/api/vendor-assessments"
PUB = "/api/vendor-questionnaire"


def _owner():
    from api.core.database import owner_engine
    return owner_engine


@pytest.fixture(autouse=True)
def _fresh_limits():
    from api.routers import vendor_public
    vendor_public.reset_rate_limits()
    yield
    vendor_public.reset_rate_limits()


def _org(client) -> dict:
    org, _ = _signup(client)
    h = {"Authorization": f"Bearer {org['access_token']}"}
    me = client.get("/api/auth/me", headers=h).json()
    return {"tid": org["tenant_id"], "h": h, "uid": me["user_id"]}


@pytest.fixture
def org(app_client):
    return _org(app_client)


def _vendor(c, o, name="Acme Cloud", criticality="HIGH", **kw) -> str:
    r = c.post("/api/third-parties", headers=o["h"], json={"name": name, "criticality": criticality, **kw})
    assert r.status_code == 201, r.text
    return r.json()["id"]


def _starter(c, o) -> str:
    r = c.post(f"{VA}/templates/starter", headers=o["h"])
    assert r.status_code == 200, r.text
    return r.json()["id"]


def _small_template(c, o, items=None) -> str:
    """Three questions: one critical, one ordinary, one weighted 2."""
    r = c.post(f"{VA}/templates", headers=o["h"], json={"name": f"Mini {uuid.uuid4().hex[:6]}"})
    assert r.status_code == 201, r.text
    tid = r.json()["id"]
    for body in items or [
        {"number": "1", "section": "Access", "text": "MFA enforced?", "is_critical": True},
        {"number": "2", "section": "Access", "text": "Quarterly access reviews?"},
        {"number": "3", "section": "Ops", "text": "Patching within 30 days?", "weight": 2},
    ]:
        assert c.post(f"{VA}/templates/{tid}/items", headers=o["h"], json=body).status_code == 201
    assert c.post(f"{VA}/templates/{tid}/activate", headers=o["h"]).status_code == 200
    return tid


def _start(c, o, tp, template_id, send=True, **kw) -> dict:
    r = c.post(f"/api/third-parties/{tp}/questionnaires", headers=o["h"],
               json={"template_id": template_id, "respondent_name": "Vee Vendor",
                     "respondent_email": "vee@vendor.example", "send": send, **kw})
    assert r.status_code == 201, r.text
    return r.json()


def _ref(link: str) -> str:
    return link.rsplit("/vendor/", 1)[1]


def _answer_all(c, ref, values: dict[str, str] | None = None, default="yes"):
    page = c.get(f"{PUB}/{ref}").json()
    answers = []
    for s in page["sections"]:
        for a in s["answers"]:
            answers.append({"answer_id": a["id"], "value": (values or {}).get(a["number"], default),
                            "comment": f"answer to {a['number']}"})
    r = c.put(f"{PUB}/{ref}/answers", json={"answers": answers})
    assert r.status_code == 200, r.text
    return page


def _submit(c, ref):
    return c.post(f"{PUB}/{ref}/submit", json={"submitter_name": "Vee Vendor",
                                              "submitter_email": "vee@vendor.example", "attest": True})


def _flow_to_submitted(c, o, values=None, criticality="HIGH"):
    tp = _vendor(c, o, name=f"Vendor {uuid.uuid4().hex[:6]}", criticality=criticality)
    tpl = _small_template(c, o)
    started = _start(c, o, tp, tpl)
    ref = _ref(started["link"])
    _answer_all(c, ref, values)
    assert _submit(c, ref).status_code == 200
    return tp, started, ref


def _today() -> dt.date:
    return dt.date.today()


# ── pure: scoring and tiers ─────────────────────────────────────────────────────────────

def test_weighted_score_equals_scoring_evaluate_at_weight_one():
    from api.domain import scoring, vendor_scoring
    for values in (["yes", "no", "partial", "na", None], ["yes"] * 7 + ["partial"] * 3,
                   ["no", "no", "partial"], ["na", None], ["yes", "partial"]):
        answers = [{"value": v, "weight": 1, "fail_values": ["no"], "is_critical": False}
                   for v in values]
        assert vendor_scoring.evaluate_weighted(answers)["score_pct"] == \
            scoring.evaluate(values)["score_pct"], values


def test_weights_critical_cap_and_thresholds():
    from api.domain import vendor_scoring as vs
    answers = [{"id": "a", "value": "no", "weight": 1, "fail_values": ["no"], "is_critical": True},
               {"id": "b", "value": "yes", "weight": 9, "fail_values": ["no"], "is_critical": False}]
    r = vs.evaluate_weighted(answers)
    assert r["score_pct"] == 90 and r["verdict"] == "PASS"
    assert r["suggested_outcome"] == "PASS_WITH_ACTIONS"            # failed critical caps it
    assert r["failed_critical_answer_ids"] == ["a"]
    rejected = [{"id": "c", "value": "yes", "weight": 1, "fail_values": ["no"], "is_critical": False,
                 "review_status": "REJECTED"}]
    assert vs.evaluate_weighted(rejected)["failed_answer_ids"] == ["c"]
    low = [{"value": "partial", "weight": 1, "fail_values": [], "is_critical": False}]
    assert vs.evaluate_weighted(low)["verdict"] == "FAIL"           # 50 < 60
    assert vs.validate_config({"verdict_thresholds": [{"verdict": "PASS", "min_pct": 50}]})
    assert vs.validate_config({"verdict_thresholds": [{"verdict": "GOOD", "min_pct": 0}]})
    assert vs.validate_config({"response_weights": {"yes": 2}})
    assert vs.validate_config({"verdict_thresholds": [{"verdict": "PASS", "min_pct": 70},
                                                      {"verdict": "FAIL", "min_pct": 0}]}) is None


def test_tier_computation_and_cadence():
    from api.domain import vendor_assessments as va
    assert va.compute_tier("CRITICAL", None, None) == 1
    assert va.compute_tier("LOW", "HIGH", None) == 1
    assert va.compute_tier("LOW", None, "HIGH") == 1
    assert va.compute_tier("MEDIUM", "LOW", None) == 2
    assert va.compute_tier("LOW", "MEDIUM", None) == 2
    assert va.compute_tier("LOW", "LOW", "LOW") == 3
    assert va.compute_tier(None, None, None) == 3
    assert va.TIER_MONTHS == {1: 12, 2: 24, 3: 36}


def test_ref_parsing_and_upload_sniffing():
    from api.domain import vendor_assessments as va
    tok = va.new_token()
    tid = str(uuid.uuid4())
    assert va.parse_ref(f"{tid}.{tok}") == (tid, tok)
    for bad in ("", tok, f"{tid}{tok}", f"not-a-uuid.{tok}", f"{tid}.short", f"{tid}.{tok}!"):
        assert va.parse_ref(bad) is None, bad
    assert va.sniff(PDF, "a.pdf") == "application/pdf"
    assert va.sniff(b"col1,col2\n1,2\n", "a.csv") == "text/csv"
    for data, name in ((PDF, "a.exe"), (b"MZ\x90\x00", "a.pdf"), (b"PK\x03\x04junk", "a.docx"),
                       (b"\x00\x01binary", "a.txt"), (b"", "a.pdf")):
        with pytest.raises(ValueError):
            va.sniff(data, name)


# ── templates ───────────────────────────────────────────────────────────────────────────

def test_template_manual_crud(app_client, org):
    c, h = app_client, org["h"]
    r = c.post(f"{VA}/templates", headers=h, json={"name": "Cloud vendors", "intro_text": "Hello"})
    assert r.status_code == 201
    tid = r.json()["id"]
    assert c.post(f"{VA}/templates", headers=h, json={"name": "Cloud vendors"}).status_code == 409
    assert c.post(f"{VA}/templates/{tid}/activate", headers=h).status_code == 400   # no items yet
    ids = []
    for n in ("1", "2", "3"):
        r = c.post(f"{VA}/templates/{tid}/items", headers=h, json={"number": n, "text": f"Q{n}"})
        assert r.status_code == 201
        ids.append(r.json()["id"])
    bad = c.post(f"{VA}/templates/{tid}/items", headers=h,
                 json={"text": "x", "response_scale": ["yes", "no"], "fail_values": ["maybe"]})
    assert bad.status_code == 400
    assert c.post(f"{VA}/templates/{tid}/items", headers=h,
                  json={"text": "x", "response_scale": ["Bad Value!"]}).status_code == 400
    assert c.patch(f"{VA}/templates/{tid}/items/{ids[0]}", headers=h,
                   json={"is_critical": True, "weight": 3, "response_scale": ["yes", "no"],
                         "fail_values": ["no"], "evidence_requested": True}).status_code == 200
    assert c.patch(f"{VA}/templates/{tid}", headers=h,
                   json={"scoring_config": {"verdict_thresholds": [{"verdict": "PASS", "min_pct": 90},
                                                                   {"verdict": "FAIL", "min_pct": 0}]}}
                   ).status_code == 200
    assert c.patch(f"{VA}/templates/{tid}", headers=h,
                   json={"scoring_config": {"verdict_thresholds": [{"verdict": "OK", "min_pct": 0}]}}
                   ).status_code == 400
    assert c.put(f"{VA}/templates/{tid}/items/order", headers=h,
                 json={"item_ids": list(reversed(ids))}).status_code == 200
    assert c.put(f"{VA}/templates/{tid}/items/order", headers=h,
                 json={"item_ids": ids[:2]}).status_code == 400
    d = c.get(f"{VA}/templates/{tid}", headers=h).json()
    assert [i["number"] for i in d["items"]] == ["3", "2", "1"]
    first = next(i for i in d["items"] if i["id"] == ids[0])
    assert first["is_critical"] and first["weight"] == 3 and first["response_scale"] == ["yes", "no"]
    assert d["effective_scoring"]["verdict_thresholds"][0]["min_pct"] == 90
    assert c.delete(f"{VA}/templates/{tid}/items/{ids[1]}", headers=h).status_code == 200
    assert c.post(f"{VA}/templates/{tid}/activate", headers=h).json()["status"] == "ACTIVE"
    listed = {t["id"]: t for t in c.get(f"{VA}/templates", headers=h).json()}
    assert listed[tid]["item_count"] == 2 and listed[tid]["critical_count"] == 1
    # used → cannot delete, archive instead
    tp = _vendor(c, org)
    _start(c, org, tp, tid, send=False)
    assert c.delete(f"{VA}/templates/{tid}", headers=h).status_code == 409
    assert c.post(f"{VA}/templates/{tid}/archive", headers=h).json()["status"] == "ARCHIVED"
    assert c.post(f"/api/third-parties/{tp}/questionnaires", headers=h,
                  json={"template_id": tid}).status_code == 400      # archived
    unused = c.post(f"{VA}/templates", headers=h, json={"name": "Throwaway"}).json()["id"]
    assert c.delete(f"{VA}/templates/{unused}", headers=h).status_code == 200


def test_template_import_csv_and_xlsx(app_client, org):
    c, h = app_client, org["h"]
    data = CSV_FIXTURE.read_bytes()
    expected = sum(1 for line in data.decode().splitlines()[1:] if line.strip())
    r = c.post(f"{VA}/templates/import", headers=h, data={"name": "Bank checklist"},
               files={"file": ("mini-bank-checklist.csv", data, "text/csv")})
    assert r.status_code == 201, r.text
    assert r.json()["items"] == expected
    d = c.get(f"{VA}/templates/{r.json()['id']}", headers=h).json()
    assert d["origin"] == "IMPORT" and d["status"] == "DRAFT"
    assert d["items"][0]["section"] == "Governance" and d["items"][0]["number"] == "1"
    assert d["items"][0]["response_scale"] == ["yes", "partial", "no", "na"]
    # the same name again is suffixed, not refused
    again = c.post(f"{VA}/templates/import", headers=h, data={"name": "Bank checklist"},
                   files={"file": ("x.csv", data, "text/csv")})
    assert again.status_code == 201 and again.json()["name"] == "Bank checklist (2)"
    from openpyxl import Workbook
    wb = Workbook()
    ws = wb.active
    ws.append(["Ref", "Section", "Question"])
    ws.append(["A1", "Crypto", "Do you encrypt backups?"])
    ws.append(["A2", "", "Do you rotate keys yearly?"])
    buf = io.BytesIO()
    wb.save(buf)
    x = c.post(f"{VA}/templates/import", headers=h,
               files={"file": ("crypto.xlsx", buf.getvalue(),
                               "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")})
    assert x.status_code == 201, x.text
    items = c.get(f"{VA}/templates/{x.json()['id']}", headers=h).json()["items"]
    assert [(i["number"], i["section"]) for i in items] == [("A1", "Crypto"), ("A2", "Crypto")]
    junk = c.post(f"{VA}/templates/import", headers=h, files={"file": ("x.xlsx", b"not excel", "x")})
    assert junk.status_code == 400


def test_template_copy_from_audit_template_needs_audits_view(app_client, org):
    c, h, tid = app_client, org["h"], org["tid"]
    at, sec = str(uuid.uuid4()), str(uuid.uuid4())
    with _owner().begin() as conn:
        conn.execute(sqltext("INSERT INTO templates (id,tenant_id,bank_name,title,version_label,status) "
                             "VALUES (:i,:t,'HDFC','Vendor review','2026','active')"), {"i": at, "t": tid})
        conn.execute(sqltext("INSERT INTO template_sections (id,tenant_id,template_id,title) "
                             "VALUES (:i,:t,:a,'Network')"), {"i": sec, "t": tid, "a": at})
        for n, (txt, scale, ev) in enumerate([("Firewall reviewed?", '["yes","no","na"]', 1),
                                              ("IDS deployed?", '["Compliant","Non compliant"]', 0)]):
            conn.execute(sqltext(
                "INSERT INTO questions (id,tenant_id,template_id,section_id,number,text,response_scale,"
                "evidence_mandatory,sort_order) VALUES (:i,:t,:a,:s,:n,:x,:r,:e,:o)"),
                {"i": str(uuid.uuid4()), "t": tid, "a": at, "s": sec, "n": str(n + 1), "x": txt,
                 "r": scale, "e": ev, "o": n})
        rid = str(uuid.uuid4())
        conn.execute(sqltext("INSERT INTO roles (id,tenant_id,name) VALUES (:i,:t,'Vendor only')"),
                     {"i": rid, "t": tid})
        for action in ("view", "edit"):
            conn.execute(sqltext("INSERT INTO role_permissions (role_id,module,action) "
                                 "VALUES (:r,'third_parties',:a)"), {"r": rid, "a": action})
    vendor_only, _ = _member_with_role(c, tid, "Vendor only")
    assert c.post(f"{VA}/templates/from-audit/{at}", headers=vendor_only).status_code == 403
    r = c.post(f"{VA}/templates/from-audit/{at}", headers=h)
    assert r.status_code == 201, r.text
    d = c.get(f"{VA}/templates/{r.json()['id']}", headers=h).json()
    assert d["origin"] == "AUDIT_TEMPLATE" and d["source_template_id"] == at
    assert d["name"] == "HDFC — Vendor review"
    assert [(i["section"], i["text"]) for i in d["items"]] == [("Network", "Firewall reviewed?"),
                                                               ("Network", "IDS deployed?")]
    assert d["items"][0]["response_scale"] == ["yes", "no", "na"] and d["items"][0]["evidence_requested"]
    assert d["items"][1]["response_scale"] == ["yes", "partial", "no", "na"]   # unusable scale → default
    assert c.post(f"{VA}/templates/from-audit/{uuid.uuid4()}", headers=h).status_code == 404


def test_starter_template_is_idempotent(app_client, org):
    c, h = app_client, org["h"]
    r1 = c.post(f"{VA}/templates/starter", headers=h).json()
    r2 = c.post(f"{VA}/templates/starter", headers=h).json()
    assert r1["created"] and not r2["created"] and r1["id"] == r2["id"]
    d = c.get(f"{VA}/templates/{r1['id']}", headers=h).json()
    assert d["origin"] == "STARTER" and d["status"] == "ACTIVE" and len(d["items"]) == 25
    assert sum(i["is_critical"] for i in d["items"]) >= 5
    assert len([t for t in c.get(f"{VA}/templates", headers=h).json() if t["origin"] == "STARTER"]) == 1


# ── profiles ────────────────────────────────────────────────────────────────────────────

def test_profile_tier_override_and_default_template(app_client, org):
    c, h = app_client, org["h"]
    tp = _vendor(c, org, criticality="LOW")
    tpl = _starter(c, org)
    p = c.get(f"/api/third-parties/{tp}/vendor-profile", headers=h).json()
    assert p["computed_tier"] == 3 and p["tier"] == 3 and p["reassess_months"] == 36
    assert c.put(f"/api/third-parties/{tp}/vendor-profile", headers=h,
                 json={"tier_override": 1}).status_code == 400            # needs a reason
    assert c.put(f"/api/third-parties/{tp}/vendor-profile", headers=h,
                 json={"tier_override": 1, "override_reason": "Holds card data",
                       "default_template_id": tpl}).status_code == 200
    p = c.get(f"/api/third-parties/{tp}/vendor-profile", headers=h).json()
    assert (p["tier"], p["computed_tier"], p["reassess_months"]) == (1, 3, 12)
    assert p["default_template_id"] == tpl and p["reassessment"] == "never_assessed"
    # the default template is used when none is named
    r = c.post(f"/api/third-parties/{tp}/questionnaires", headers=h, json={})
    assert r.status_code == 201 and r.json()["questions"] == 25
    assert any(x["third_party_id"] == tp and x["tier"] == 1
               for x in c.get(f"{VA}/profiles?tier=1", headers=h).json())
    assert c.put(f"/api/third-parties/{tp}/vendor-profile", headers=h,
                 json={"reassess_months_override": 6}).status_code == 200
    p = c.get(f"/api/third-parties/{tp}/vendor-profile", headers=h).json()
    assert (p["tier"], p["reassess_months"]) == (3, 6)


# ── start, send, rotate, revoke ─────────────────────────────────────────────────────────

def test_send_returns_the_link_once_and_rotation_kills_the_old_one(app_client, org):
    c, h = app_client, org["h"]
    tp, tpl = _vendor(c, org), _small_template(c, org)
    started = _start(c, org, tp, tpl, send=False)
    assert "link" not in started
    qid = started["id"]
    # a new, empty third_party_assessments row backs it
    with _owner().connect() as conn:
        asm = conn.execute(sqltext("SELECT outcome, expires_at, third_party_id FROM third_party_assessments "
                                   "WHERE id=:i"), {"i": started["third_party_assessment_id"]}).one()
    assert asm.outcome is None and asm.expires_at is None and asm.third_party_id == tp
    sent = c.post(f"{VA}/questionnaires/{qid}/send", headers=h, json={"expires_in_days": 30}).json()
    assert sent["delivery"] == "COPY_LINK" and sent["email_enabled"] is False
    assert sent["link"].startswith("http") and f"/vendor/{org['tid']}." in sent["link"]
    ref1 = _ref(sent["link"])
    assert c.get(f"{PUB}/{ref1}").status_code == 200
    detail = c.get(f"{VA}/questionnaires/{qid}", headers=h).json()
    assert "token_hash" not in detail and ref1.split(".")[1] not in str(detail)
    assert detail["link_state"] == "live" and detail["status"] == "SENT"
    for row in c.get(f"{VA}/questionnaires", headers=h).json():
        assert "token_hash" not in row and "link" not in row
    with _owner().connect() as conn:
        stored = conn.execute(sqltext("SELECT token_hash FROM vendor_questionnaires WHERE id=:i"),
                              {"i": qid}).scalar()
    import hashlib
    assert stored == hashlib.sha256(ref1.split(".")[1].encode()).hexdigest()
    rotated = c.post(f"{VA}/questionnaires/{qid}/send", headers=h).json()
    ref2 = _ref(rotated["link"])
    assert ref2 != ref1
    assert c.get(f"{PUB}/{ref1}").status_code == 404          # the old link is gone
    assert c.get(f"{PUB}/{ref2}").status_code == 200
    assert c.post(f"{VA}/questionnaires/{qid}/send", headers=h,
                  json={"expires_in_days": 91}).status_code == 400
    assert c.post(f"{VA}/questionnaires/{qid}/revoke", headers=h).status_code == 200
    gone = c.get(f"{PUB}/{ref2}")
    assert gone.status_code == 410 and "expired or was withdrawn" in gone.json()["detail"]
    assert c.get(f"{VA}/questionnaires/{qid}", headers=h).json()["link_state"] == "revoked"
    assert c.post(f"{VA}/questionnaires/{qid}/revoke", headers=h).status_code == 409
    # a second open questionnaire on the same assessment is refused
    again = c.post(f"/api/third-parties/{tp}/assessments/{started['third_party_assessment_id']}/questionnaire",
                   headers=h, json={"template_id": tpl})
    assert again.status_code == 409
    actions = _actions(org["tid"], qid)
    assert {"vendor_questionnaire.created", "vendor_questionnaire.sent", "vendor_questionnaire.rotated",
            "vendor_questionnaire.revoked"} <= actions


def _actions(tid, entity_id) -> set[str]:
    with _owner().connect() as conn:
        return set(conn.execute(sqltext("SELECT action FROM activity_log WHERE tenant_id=:t AND entity_id=:e"),
                                {"t": tid, "e": entity_id}).scalars())


def test_start_on_an_existing_assessment_row(app_client, org):
    c, h = app_client, org["h"]
    tp, tpl = _vendor(c, org), _small_template(c, org)
    aid = c.post(f"/api/third-parties/{tp}/assessments", headers=h, json={"notes": "annual"}).json()["id"]
    r = c.post(f"/api/third-parties/{tp}/assessments/{aid}/questionnaire", headers=h,
               json={"template_id": tpl, "send": True})
    assert r.status_code == 201 and r.json()["third_party_assessment_id"] == aid and r.json()["link"]
    other = _vendor(c, org, name="Other vendor")
    assert c.post(f"/api/third-parties/{other}/assessments/{aid}/questionnaire", headers=h,
                  json={"template_id": tpl}).status_code == 404     # assessment of another vendor


# ── the public form ─────────────────────────────────────────────────────────────────────

def test_public_view_shows_only_what_the_vendor_should_see(app_client, org):
    c = app_client
    tp, tpl = _vendor(c, org), _small_template(c, org)
    started = _start(c, org, tp, tpl)
    r = c.get(f"{PUB}/{_ref(started['link'])}")
    assert r.status_code == 200
    for k, v in {"Cache-Control": "no-store", "X-Robots-Tag": "noindex",
                 "Referrer-Policy": "no-referrer", "X-Content-Type-Options": "nosniff"}.items():
        assert r.headers[k] == v
    page = r.json()
    assert page["vendor_name"] == "Acme Cloud" and page["status"] == "SENT"
    assert [s["title"] for s in page["sections"]] == ["Access", "Ops"]
    assert page["attestation_text"] and "Acme Cloud" in page["attestation_text"]
    text = str(page)
    for secret in ("weight", "is_critical", "fail_values", "review_status", "reviewer_note", "score",
                   "token", "third_party_id", "template_id", "tenant_id"):
        assert secret not in text, secret
    a = page["sections"][0]["answers"][0]
    assert set(a) == {"id", "number", "text", "guidance", "response_scale", "evidence_requested",
                      "value", "comment", "files"}
    c.get(f"{PUB}/{_ref(started['link'])}")
    opened = [x for x in _actions_list(org["tid"], started["id"]) if x[0] == "vendor_questionnaire.opened"]
    assert len(opened) == 1 and opened[0][1] == "external"
    with _owner().connect() as conn:
        assert conn.execute(sqltext("SELECT first_opened_at FROM vendor_questionnaires WHERE id=:i"),
                            {"i": started["id"]}).scalar()


def _actions_list(tid, entity_id) -> list[tuple[str, str]]:
    with _owner().connect() as conn:
        return [tuple(r) for r in conn.execute(sqltext(
            "SELECT action, actor_kind FROM activity_log WHERE tenant_id=:t AND entity_id=:e"),
            {"t": tid, "e": entity_id})]


def test_public_save_validates_values_and_ownership(app_client, org):
    c = app_client
    tp, tpl = _vendor(c, org), _small_template(c, org)
    ref = _ref(_start(c, org, tp, tpl)["link"])
    page = c.get(f"{PUB}/{ref}").json()
    aid = page["sections"][0]["answers"][0]["id"]
    assert c.put(f"{PUB}/{ref}/answers", json={"answers": [{"answer_id": aid, "value": "maybe"}]}).status_code == 400
    assert c.put(f"{PUB}/{ref}/answers",
                 json={"answers": [{"answer_id": str(uuid.uuid4()), "value": "yes"}]}).status_code == 400
    assert c.put(f"{PUB}/{ref}/answers", json={"answers": [{"answer_id": aid, "value": "yes",
                                                            "comment": "x" * 4001}]}).status_code == 422
    assert c.put(f"{PUB}/{ref}/answers", json={"answers": [{"answer_id": aid, "value": "yes",
                                                            "extra": 1}]}).status_code == 422
    ok = c.put(f"{PUB}/{ref}/answers", json={"answers": [{"answer_id": aid, "value": "partial",
                                                          "comment": "Rolling out"}]})
    assert ok.status_code == 200 and ok.headers["Cache-Control"] == "no-store"
    again = c.get(f"{PUB}/{ref}").json()["sections"][0]["answers"][0]
    assert (again["value"], again["comment"]) == ("partial", "Rolling out")
    with _owner().connect() as conn:
        row = conn.execute(sqltext("SELECT answered_by, answered_by_user_id FROM vendor_questionnaire_answers "
                                   "WHERE id=:i"), {"i": aid}).one()
    assert row.answered_by == "VENDOR" and row.answered_by_user_id is None
    # another questionnaire's answer id is refused too
    ref_b = _ref(_start(c, org, _vendor(c, org, name="B"), tpl)["link"])
    other = c.get(f"{PUB}/{ref_b}").json()["sections"][0]["answers"][0]["id"]
    assert c.put(f"{PUB}/{ref}/answers", json={"answers": [{"answer_id": other, "value": "yes"}]}).status_code == 400


def test_public_uploads_type_size_count_purpose_and_delete(app_client, org):
    c = app_client
    tp, tpl = _vendor(c, org), _small_template(c, org)
    started = _start(c, org, tp, tpl)
    ref = _ref(started["link"])
    aid = c.get(f"{PUB}/{ref}").json()["sections"][0]["answers"][0]["id"]
    assert c.post(f"{PUB}/{ref}/files", files={"file": ("x.exe", b"MZ", "application/pdf")}).status_code == 400
    assert c.post(f"{PUB}/{ref}/files", files={"file": ("x.pdf", b"MZ\x90", "application/pdf")}).status_code == 400
    big = b"%PDF-" + b"0" * (10 * 1024 * 1024)
    assert c.post(f"{PUB}/{ref}/files", files={"file": ("big.pdf", big, "application/pdf")}).status_code == 413
    r = c.post(f"{PUB}/{ref}/files", data={"answer_id": aid},
               files={"file": ("policy.pdf", PDF, "image/png")})       # the browser's claim is ignored
    assert r.status_code == 201, r.text
    fid = r.json()["id"]
    with _owner().connect() as conn:
        f = conn.execute(sqltext("SELECT f.purpose, f.mime_type, f.uploaded_by_member_id, q.uploaded_by "
                                 "FROM vendor_questionnaire_files q JOIN files f ON f.id=q.file_id "
                                 "WHERE q.id=:i"), {"i": fid}).one()
    assert (f.purpose, f.mime_type, f.uploaded_by_member_id, f.uploaded_by) == \
        ("VENDOR_UPLOAD", "application/pdf", None, "VENDOR")
    page = c.get(f"{PUB}/{ref}").json()
    assert page["sections"][0]["answers"][0]["files"][0]["name"] == "policy.pdf"
    # the vendor cannot delete a staff upload, nor reach a GENERIC file by its id
    staff = c.post(f"{VA}/questionnaires/{started['id']}/files", headers=org["h"],
                   files={"file": ("note.txt", b"staff note", "text/plain")})
    assert staff.status_code == 201
    assert c.delete(f"{PUB}/{ref}/files/{staff.json()['id']}").status_code == 404
    ev = c.post("/api/evidence", headers=org["h"], data={"evidence_type": "Policy", "title": "Secret"},
                files={"file": ("secret.pdf", PDF, "application/pdf")})
    assert ev.status_code in (200, 201), ev.text
    assert c.delete(f"{PUB}/{ref}/files/{ev.json()['file_id']}").status_code == 404
    assert c.delete(f"{PUB}/{ref}/files/{fid}").status_code == 200
    assert c.get(f"{PUB}/{ref}").json()["sections"][0]["answers"][0]["files"] == []
    for i in range(19):   # 1 staff file + 19 = the cap of 20
        assert c.post(f"{PUB}/{ref}/files", files={"file": (f"f{i}.txt", b"ok", "text/plain")}).status_code == 201
    over = c.post(f"{PUB}/{ref}/files", files={"file": ("f.txt", b"ok", "text/plain")})
    assert over.status_code == 400 and "at most 20" in over.json()["detail"]


def test_submit_needs_every_answer_and_attestation_then_the_link_is_spent(app_client, org):
    c = app_client
    tp, tpl = _vendor(c, org), _small_template(c, org)
    started = _start(c, org, tp, tpl)
    ref = _ref(started["link"])
    page = c.get(f"{PUB}/{ref}").json()
    first = page["sections"][0]["answers"][0]["id"]
    c.put(f"{PUB}/{ref}/answers", json={"answers": [{"answer_id": first, "value": "na"}]})
    r = _submit(c, ref)
    assert r.status_code == 400 and "2, 3" in r.json()["detail"]
    _answer_all(c, ref)
    assert c.post(f"{PUB}/{ref}/submit", json={"submitter_name": "V", "attest": False}).status_code == 400
    assert c.post(f"{PUB}/{ref}/submit", json={"submitter_name": "  ", "attest": True}).status_code == 400
    ok = _submit(c, ref)
    assert ok.status_code == 200 and ok.json()["status"] == "SUBMITTED"
    for call in (lambda: c.get(f"{PUB}/{ref}"), lambda: _submit(c, ref),
                 lambda: c.put(f"{PUB}/{ref}/answers", json={"answers": []}),
                 lambda: c.post(f"{PUB}/{ref}/files", files={"file": ("a.txt", b"x", "text/plain")})):
        resp = call()
        assert resp.status_code == 410 and "already been submitted" in resp.json()["detail"]
    d = c.get(f"{VA}/questionnaires/{started['id']}", headers=org["h"]).json()
    assert d["status"] == "SUBMITTED" and d["submitter_name"] == "Vee Vendor"
    assert d["link_state"] == "used"     # TestClient's peer "testclient" is not an IP → NULL
    with _owner().connect() as conn:
        bells = conn.execute(sqltext("SELECT user_id, entity_type FROM notifications WHERE entity_id=:i"),
                             {"i": started["id"]}).all()
    assert bells and all(b.entity_type == "vendor_questionnaire" for b in bells)
    assert org["uid"] in {b.user_id for b in bells}
    assert "vendor_questionnaire.submitted" in _actions(org["tid"], started["id"])


def test_double_submit_race_has_exactly_one_winner(app_client, org):
    from api.core.database import engine, tenant_scope
    from api.domain import vendor_assessments as va
    c = app_client
    tp, tpl = _vendor(c, org), _small_template(c, org)
    started = _start(c, org, tp, tpl)
    _answer_all(c, _ref(started["link"]))
    barrier = threading.Barrier(2)
    results: list[bool] = []

    def go():
        with tenant_scope(org["tid"]), engine.begin() as conn:
            barrier.wait()
            results.append(va.submit(conn, org["tid"], started["id"], submitter_name="Racer",
                                     submitter_email=None, ip="10.0.0.1"))
    threads = [threading.Thread(target=go) for _ in range(2)]
    for th in threads:
        th.start()
    for th in threads:
        th.join()
    assert sorted(results) == [False, True]


def test_expired_cancelled_unknown_and_wrong_tenant_links(app_client, org):
    c = app_client
    tp, tpl = _vendor(c, org), _small_template(c, org)
    started = _start(c, org, tp, tpl)
    ref = _ref(started["link"])
    tenant, token = ref.split(".")
    other = _org(c)
    assert c.get(f"{PUB}/{other['tid']}.{token}").status_code == 404           # wrong tenant prefix
    assert c.get(f"{PUB}/{tenant}.{token[:-1]}A" if token[-1] != "A" else f"{PUB}/{tenant}.{token[:-1]}B"
                 ).status_code == 404
    assert c.get(f"{PUB}/{tenant}.{uuid.uuid4().hex}{uuid.uuid4().hex[:11]}").status_code == 404
    assert c.get(f"{PUB}/garbage").status_code == 404
    assert c.get(f"{PUB}/{token}").status_code == 404
    with _owner().begin() as conn:
        conn.execute(sqltext("UPDATE vendor_questionnaires SET expires_at='2020-01-01T00:00:00Z' WHERE id=:i"),
                     {"i": started["id"]})
    r = c.get(f"{PUB}/{ref}")
    assert r.status_code == 410 and "expired" in r.json()["detail"]
    assert c.put(f"{PUB}/{ref}/answers", json={"answers": []}).status_code == 410
    assert c.get(f"{VA}/questionnaires/{started['id']}", headers=org["h"]).json()["link_state"] == "expired"
    fresh = c.post(f"{VA}/questionnaires/{started['id']}/send", headers=org["h"]).json()
    ref2 = _ref(fresh["link"])
    assert c.get(f"{PUB}/{ref2}").status_code == 200
    assert c.post(f"{VA}/questionnaires/{started['id']}/cancel", headers=org["h"]).status_code == 200
    assert c.get(f"{PUB}/{ref2}").status_code == 410
    assert c.post(f"{VA}/questionnaires/{started['id']}/send", headers=org["h"]).status_code == 409


def test_rate_limits_answer_429_with_retry_after(app_client, org):
    from api.routers import vendor_public as vp
    c = app_client
    tp, tpl = _vendor(c, org), _small_template(c, org)
    ref = _ref(_start(c, org, tp, tpl)["link"])
    for _ in range(vp.READ_LIMIT_PER_IP[0]):
        assert c.get(f"{PUB}/{ref}").status_code == 200
    r = c.get(f"{PUB}/{ref}")
    assert r.status_code == 429 and int(r.headers["Retry-After"]) >= 1
    assert c.get(f"{PUB}/garbage").status_code == 429       # guessing is limited too
    vp.reset_rate_limits()
    for _ in range(vp.WRITE_LIMIT_PER_IP[0]):
        assert c.put(f"{PUB}/{ref}/answers", json={"answers": []}).status_code == 200
    assert c.put(f"{PUB}/{ref}/answers", json={"answers": []}).status_code == 429
    assert _submit(c, ref).status_code == 429
    vp.reset_rate_limits()
    # the per-questionnaire backstop holds whatever IP a visitor claims
    qkey = None
    with _owner().connect() as conn:
        qkey = conn.execute(sqltext("SELECT id FROM vendor_questionnaires WHERE token_hash=:h"),
                            {"h": __import__("hashlib").sha256(ref.split(".")[1].encode()).hexdigest()}).scalar()
    for _ in range(vp.WRITE_LIMIT_PER_QUESTIONNAIRE[0]):
        vp._windows.hit(f"wq:{qkey}", *vp.WRITE_LIMIT_PER_QUESTIONNAIRE)
    assert c.put(f"{PUB}/{ref}/answers", json={"answers": []}).status_code == 429


# ── staff side: answers, review, score ──────────────────────────────────────────────────

def test_staff_answer_on_behalf_with_library_entry_and_mark_submitted(app_client, org):
    c, h = app_client, org["h"]
    tp, tpl = _vendor(c, org), _small_template(c, org)
    qid = _start(c, org, tp, tpl, send=False)["id"]
    detail = c.get(f"{VA}/questionnaires/{qid}", headers=h).json()
    ids = [a["id"] for a in detail["answers"]]
    entry = c.post("/api/answer-library", headers=h, json={
        "title": "MFA", "question_text": "MFA enforced?", "response_value": "yes",
        "answer_text": "Yes, everywhere"})
    assert entry.status_code == 201, entry.text
    assert c.post(f"{VA}/questionnaires/{qid}/mark-submitted", headers=h).status_code == 400
    r = c.put(f"{VA}/questionnaires/{qid}/answers", headers=h, json={"answers": [
        {"answer_id": ids[0], "value": "yes", "comment": "per call", "answer_library_entry_id": entry.json()["id"]},
        {"answer_id": ids[1], "value": "no"}, {"answer_id": ids[2], "value": "partial"}]})
    assert r.status_code == 200
    assert c.put(f"{VA}/questionnaires/{qid}/answers", headers=h,
                 json={"answers": [{"answer_id": ids[0], "value": "bogus"}]}).status_code == 400
    assert c.post(f"{VA}/questionnaires/{qid}/mark-submitted", headers=h).status_code == 200
    d = c.get(f"{VA}/questionnaires/{qid}", headers=h).json()
    assert d["status"] == "SUBMITTED" and d["answers"][0]["answered_by"] == "STAFF"
    assert d["answers"][0]["answer_library_entry_id"] == entry.json()["id"]
    assert d["delivery"] is None and d["submitted_at"]


def test_review_and_score_preview(app_client, org):
    c, h = app_client, org["h"]
    tp, started, ref = _flow_to_submitted(c, org, values={"1": "yes", "2": "no", "3": "yes"})
    qid = started["id"]
    s = c.get(f"{VA}/questionnaires/{qid}/score", headers=h).json()
    # weights 1,1,2 with yes/no/yes = 3/4 = 75 → PASS_WITH_ACTIONS
    assert s["score_pct"] == 75 and s["verdict"] == "PASS_WITH_ACTIONS" and s["failed_count"] == 1
    a1 = next(a for a in c.get(f"{VA}/questionnaires/{qid}", headers=h).json()["answers"] if a["number"] == "1")
    assert c.patch(f"{VA}/questionnaires/{qid}/answers/{a1['id']}/review", headers=h,
                   json={"review_status": "WRONG"}).status_code == 400
    assert c.patch(f"{VA}/questionnaires/{qid}/answers/{a1['id']}/review", headers=h,
                   json={"review_status": "REJECTED", "reviewer_note": "No proof"}).status_code == 200
    s = c.get(f"{VA}/questionnaires/{qid}/score", headers=h).json()
    assert s["failed_count"] == 2 and s["failed_critical_count"] == 1
    assert {i["number"] for i in s["failed_items"]} == {"1", "2"}
    assert c.patch(f"{VA}/questionnaires/{qid}/answers/{uuid.uuid4()}/review", headers=h,
                   json={"review_status": "ACCEPTED"}).status_code == 404


# ── decide ──────────────────────────────────────────────────────────────────────────────

def test_decide_writes_the_existing_assessment_row_findings_tasks_and_evidence(app_client, org):
    c, h = app_client, org["h"]
    # 1 = critical → finding, 2 = ordinary failure → task on PASS_WITH_ACTIONS
    tp, started, _ref_ = _flow_to_submitted(c, org, values={"1": "no", "2": "no", "3": "yes"})
    qid, aid = started["id"], started["third_party_assessment_id"]
    with _owner().connect() as conn:
        n_assessments = conn.execute(sqltext("SELECT count(*) FROM third_party_assessments "
                                             "WHERE third_party_id=:t"), {"t": tp}).scalar()
    expires = (_today() + dt.timedelta(days=10)).isoformat()
    assert c.post(f"{VA}/questionnaires/{qid}/decide", headers=h, json={"outcome": "MAYBE"}).status_code == 400
    assert c.post(f"{VA}/questionnaires/{qid}/decide", headers=h,
                  json={"outcome": "PASS", "expires_at": "2020-01-01"}).status_code == 400
    r = c.post(f"{VA}/questionnaires/{qid}/decide", headers=h, json={
        "outcome": "PASS_WITH_ACTIONS", "expires_at": expires, "data_sensitivity": "HIGH",
        "business_impact": "MEDIUM", "notes": "Fix MFA by Q1"})
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["third_party_assessment_id"] == aid and out["expires_at"] == expires
    assert len(out["findings"]) == 1 and out["findings"][0]["reference"].startswith("VND-")
    assert len(out["tasks"]) == 1 and out["evidence_id"] and out["warnings"] == []
    with _owner().connect() as conn:
        row = conn.execute(sqltext("SELECT * FROM third_party_assessments WHERE id=:i"), {"i": aid}).mappings().one()
        assert conn.execute(sqltext("SELECT count(*) FROM third_party_assessments WHERE third_party_id=:t"),
                            {"t": tp}).scalar() == n_assessments          # updated, not added
        queue = conn.execute(sqltext("SELECT kind, due_on FROM v_work_queue WHERE entity_id=:i"),
                             {"i": aid}).all()
        f = conn.execute(sqltext("SELECT * FROM findings WHERE id=:i"),
                         {"i": out["findings"][0]["id"]}).mappings().one()
        task = conn.execute(sqltext("SELECT t.title, r.status FROM tasks t JOIN task_runs r ON r.task_id=t.id "
                                    "WHERE t.id=:i"), {"i": out["tasks"][0]}).one()
        ev = conn.execute(sqltext("SELECT e.evidence_type, f.purpose, f.mime_type FROM evidence e "
                                  "JOIN files f ON f.id=e.file_id WHERE e.id=:i"), {"i": out["evidence_id"]}).one()
        failed = conn.execute(sqltext("SELECT number, is_failed FROM vendor_questionnaire_answers "
                                      "WHERE questionnaire_id=:q ORDER BY sort_order"), {"q": qid}).all()
    assert (row["outcome"], row["expires_at"], row["assessed_at"]) == \
        ("PASS_WITH_ACTIONS", expires, _today().isoformat())
    assert (row["data_sensitivity"], row["business_impact"], row["notes"]) == ("HIGH", "MEDIUM", "Fix MFA by Q1")
    assert row["evidence_id"] == out["evidence_id"]
    assert ("vendor_assessment_expiring", expires) in {(q.kind, q.due_on) for q in queue}
    assert f["kind"] == "OBSERVATION" and f["status"] == "open" and "MFA enforced?" in f["title"]
    assert task.status == "pending" and "Quarterly access reviews?" in task.title
    assert (ev.evidence_type, ev.purpose, ev.mime_type) == ("Report", "GENERIC", "application/pdf")
    assert [(x.number, x.is_failed) for x in failed] == [("1", True), ("2", True), ("3", False)]
    dash = c.get("/api/dashboard", headers=h).json()
    assert any(a["id"] == aid and a["status"] == "expiring" for a in dash["queues"]["expiring_assessments"])
    # Findings register: source = vendor, and the filter finds it
    listed = c.get("/api/findings?source=vendor&status=", headers=h).json()
    assert [x["id"] for x in listed] == [out["findings"][0]["id"]]
    assert listed[0]["source"] == "vendor"
    assert out["findings"][0]["id"] not in {x["id"] for x in c.get("/api/findings?source=manual&status=",
                                                                    headers=h).json()}
    fd = c.get(f"/api/findings/{out['findings'][0]['id']}", headers=h).json()
    assert fd["vendor_questionnaires"][0]["id"] == qid
    d = c.get(f"{VA}/questionnaires/{qid}", headers=h).json()
    assert d["status"] == "REVIEWED" and d["score_pct"] == 50 and d["failed_item_count"] == 2
    assert {x["kind"] for x in d["tasks"]} == {"REMEDIATION"} and len(d["findings"]) == 1
    assert c.post(f"{VA}/questionnaires/{qid}/decide", headers=h,
                  json={"outcome": "PASS"}).status_code == 409
    assert "vendor_questionnaire.decided" in _actions(org["tid"], qid)


def test_decide_defaults_expiry_from_tier_and_skips_tasks_unless_pass_with_actions(app_client, org):
    c, h = app_client, org["h"]
    tp, started, _r = _flow_to_submitted(c, org, values={"2": "no"}, criticality="MEDIUM")   # tier 2
    out = c.post(f"{VA}/questionnaires/{started['id']}/decide", headers=h,
                 json={"outcome": "PASS", "file_pdf_as_evidence": False}).json()
    from api.core.util import add_months
    assert out["expires_at"] == add_months(_today().isoformat(), 24)
    assert out["tasks"] == [] and out["findings"] == [] and out["evidence_id"] is None


def test_redecide_after_reopen_does_not_duplicate_findings_or_tasks(app_client, org):
    c, h = app_client, org["h"]
    tp, started, _r = _flow_to_submitted(c, org, values={"1": "no", "2": "no"})
    qid = started["id"]
    first = c.post(f"{VA}/questionnaires/{qid}/decide", headers=h,
                   json={"outcome": "PASS_WITH_ACTIONS", "file_pdf_as_evidence": False}).json()
    assert len(first["findings"]) == 1 and len(first["tasks"]) == 1
    # REVIEWED cannot be reopened; a submitted one can (decide is final for its own cycle)
    assert c.post(f"{VA}/questionnaires/{qid}/reopen", headers=h).status_code == 409
    with _owner().begin() as conn:     # simulate a re-review of the same answers
        conn.execute(sqltext("UPDATE vendor_questionnaires SET status='SUBMITTED' WHERE id=:i"), {"i": qid})
    reopened = c.post(f"{VA}/questionnaires/{qid}/reopen", headers=h).json()
    ref = _ref(reopened["link"])
    assert c.get(f"{PUB}/{ref}").json()["status"] == "SENT"
    _answer_all(c, ref, {"1": "no", "2": "no"})
    assert _submit(c, ref).status_code == 200
    second = c.post(f"{VA}/questionnaires/{qid}/decide", headers=h,
                    json={"outcome": "PASS_WITH_ACTIONS", "file_pdf_as_evidence": False}).json()
    assert second["findings"] == [] and second["tasks"] == []
    with _owner().connect() as conn:
        assert conn.execute(sqltext("SELECT count(*) FROM vendor_questionnaire_findings WHERE questionnaire_id=:q"),
                            {"q": qid}).scalar() == 1


def test_evidence_needs_evidence_add_and_deleting_it_still_works(app_client, org):
    c, h, tid = app_client, org["h"], org["tid"]
    with _owner().begin() as conn:
        rid = str(uuid.uuid4())
        conn.execute(sqltext("INSERT INTO roles (id,tenant_id,name) VALUES (:i,:t,'TP editor')"), {"i": rid, "t": tid})
        for action in ("view", "edit"):
            conn.execute(sqltext("INSERT INTO role_permissions (role_id,module,action) VALUES (:r,'third_parties',:a)"),
                         {"r": rid, "a": action})
    editor, _ = _member_with_role(c, tid, "TP editor")
    tp, started, ref = _flow_to_submitted(c, org)
    qid = started["id"]
    up = c.post(f"{VA}/questionnaires/{qid}/files", headers=h,
                files={"file": ("soc2.pdf", PDF, "application/pdf")}).json()
    assert c.post(f"{VA}/questionnaires/{qid}/files/{up['id']}/promote", headers=editor).status_code == 403
    dl = c.get(f"{VA}/questionnaires/{qid}/files/{up['id']}", headers=editor)
    assert dl.status_code == 200 and dl.content == PDF and dl.headers["X-Content-Type-Options"] == "nosniff"
    assert "attachment" in dl.headers["Content-Disposition"]
    pr = c.post(f"{VA}/questionnaires/{qid}/files/{up['id']}/promote", headers=h)
    assert pr.status_code == 201
    assert c.post(f"{VA}/questionnaires/{qid}/files/{up['id']}/promote", headers=h).status_code == 409
    # decide as the editor: no evidence.add → decided, PDF not filed, with a warning
    dec = c.post(f"{VA}/questionnaires/{qid}/decide", headers=editor, json={"outcome": "PASS"}).json()
    assert dec["evidence_id"] is None and dec["warnings"]
    # deleting the promoted evidence clears the link instead of failing
    assert c.delete(f"/api/evidence/{pr.json()['evidence_id']}", headers=h).status_code == 204
    files = c.get(f"{VA}/questionnaires/{qid}", headers=h).json()["files"]
    assert next(f for f in files if f["id"] == up["id"])["evidence_id"] is None
    # and the decision PDF filed as the assessment's evidence can be deleted too
    tp2, st2, _ = _flow_to_submitted(c, org)
    ev = c.post(f"{VA}/questionnaires/{st2['id']}/decide", headers=h, json={"outcome": "PASS"}).json()["evidence_id"]
    assert c.delete(f"/api/evidence/{ev}", headers=h).status_code == 204
    with _owner().connect() as conn:
        assert conn.execute(sqltext("SELECT evidence_id FROM third_party_assessments WHERE id=:i"),
                            {"i": st2["third_party_assessment_id"]}).scalar() is None


def test_viewer_can_read_but_not_act(app_client, org):
    c, h, tid = app_client, org["h"], org["tid"]
    viewer, _ = _member_with_role(c, tid, "Viewer")
    tp, tpl = _vendor(c, org), _small_template(c, org)
    qid = _start(c, org, tp, tpl, send=False)["id"]
    assert c.get(f"{VA}/questionnaires/{qid}", headers=viewer).status_code == 200
    assert c.get(f"{VA}/templates", headers=viewer).status_code == 200
    assert c.post(f"{VA}/questionnaires/{qid}/send", headers=viewer).status_code == 403
    assert c.post(f"{VA}/templates/starter", headers=viewer).status_code == 403
    assert c.delete(f"{VA}/questionnaires/{qid}", headers=viewer).status_code == 403


def test_exports_cancel_delete_and_summary(app_client, org):
    c, h = app_client, org["h"]
    tp, started, ref = _flow_to_submitted(c, org)
    qid = started["id"]
    pdf = c.get(f"{VA}/questionnaires/{qid}/export.pdf", headers=h)
    assert pdf.status_code == 200 and pdf.content[:4] == b"%PDF"
    x = c.get(f"{VA}/questionnaires/{qid}/export.xlsx", headers=h)
    assert x.status_code == 200 and x.content[:2] == b"PK"
    assert c.delete(f"{VA}/questionnaires/{qid}", headers=h).status_code == 409     # submitted
    tpl = _small_template(c, org)
    draft = _start(c, org, tp, tpl, send=False)
    c.post(f"{VA}/questionnaires/{draft['id']}/files", headers=h, files={"file": ("a.txt", b"hi", "text/plain")})
    assert c.delete(f"{VA}/questionnaires/{draft['id']}", headers=h).status_code == 200
    assert c.get(f"{VA}/questionnaires/{draft['id']}", headers=h).status_code == 404
    with _owner().connect() as conn:
        assert conn.execute(sqltext("SELECT count(*) FROM third_party_assessments WHERE id=:i"),
                            {"i": draft["third_party_assessment_id"]}).scalar() == 0
    s = c.get(f"{VA}/summary", headers=h).json()
    assert s["questionnaires"]["SUBMITTED"] >= 1 and len(s["tiers"]) == 3
    assert c.get(f"{VA}/questionnaires?status=open", headers=h).json()[0]["status"] == "SUBMITTED"
    assert c.get(f"{VA}/questionnaires?status=nope", headers=h).status_code == 400
    assert c.get(f"{VA}/questionnaires?third_party_id={tp}&tier=1", headers=h).json()[0]["tier"] == 1
    assert c.get(f"{VA}/questionnaires.csv", headers=h).status_code == 200
    assert c.get(f"/api/third-parties/{tp}", headers=h).status_code == 200    # not captured by #35


# ── reassessment job ────────────────────────────────────────────────────────────────────

def _decided(c, o, expires_in_days: int) -> tuple[str, str]:
    tp = _vendor(c, o, name=f"Reassess {uuid.uuid4().hex[:6]}")
    aid = c.post(f"/api/third-parties/{tp}/assessments", headers=o["h"], json={
        "outcome": "PASS", "assessed_at": (_today() - dt.timedelta(days=300)).isoformat(),
        "expires_at": (_today() + dt.timedelta(days=expires_in_days)).isoformat()}).json()["id"]
    return tp, aid


def _run_job(tid, today=None):
    from api.core.database import engine, tenant_scope
    from api.jobs import vendor_reassessment
    with tenant_scope(tid), engine.begin() as conn:
        return vendor_reassessment.run_for_tenant(conn, tid, today)


def test_reassessment_job_thresholds_dedupe_and_task(app_client, org):
    c, tid = app_client, org["tid"]
    tp, aid = _decided(c, org, 25)
    far_tp, _far = _decided(c, org, 200)
    assert _run_job(tid) == {"notified": 1, "tasks_created": 1}
    assert _run_job(tid) == {"notified": 0, "tasks_created": 0}          # marks dedupe
    with _owner().connect() as conn:
        marks = sorted(conn.execute(sqltext("SELECT threshold_days FROM vendor_reassessment_marks "
                                            "WHERE third_party_assessment_id=:a"), {"a": aid}).scalars())
        bells = conn.execute(sqltext("SELECT user_id, type, entity_type FROM notifications WHERE entity_id=:t"),
                             {"t": tp}).all()
        task = conn.execute(sqltext("SELECT t.title, t.next_due_at, v.kind FROM vendor_assessment_tasks v "
                                    "JOIN tasks t ON t.id=v.task_id WHERE v.third_party_assessment_id=:a"),
                            {"a": aid}).all()
        assert conn.execute(sqltext("SELECT count(*) FROM notifications WHERE entity_id=:t"),
                            {"t": far_tp}).scalar() == 0
        assert conn.execute(sqltext("SELECT count(*) FROM email_deliveries WHERE tenant_id=:t"),
                            {"t": tid}).scalar() == 0                   # SMTP is off
    assert marks == [30, 60]
    assert [(b.user_id, b.type, b.entity_type) for b in bells] == [(org["uid"], "vendor_reassessment_due", "third_party")]
    assert len(task) == 1 and task[0].kind == "REASSESSMENT" and task[0].title.startswith("Reassess ")
    assert task[0].next_due_at == (_today() + dt.timedelta(days=25)).isoformat()
    later = (_today() + dt.timedelta(days=26)).isoformat()                # the expiry day
    assert _run_job(tid, later) == {"notified": 1, "tasks_created": 0}
    with _owner().connect() as conn:
        assert sorted(conn.execute(sqltext("SELECT threshold_days FROM vendor_reassessment_marks "
                                           "WHERE third_party_assessment_id=:a"), {"a": aid}).scalars()) == [0, 30, 60]


def test_reassessment_job_60_day_reminder_only_and_skips_vendors_being_reassessed(app_client, org):
    c, tid = app_client, org["tid"]
    tp, aid = _decided(c, org, 45)
    busy_tp, busy_aid = _decided(c, org, 10)
    _start(c, org, busy_tp, _small_template(c, org), send=False)
    assert _run_job(tid) == {"notified": 1, "tasks_created": 0}
    with _owner().connect() as conn:
        assert conn.execute(sqltext("SELECT count(*) FROM vendor_reassessment_marks WHERE third_party_assessment_id=:a"),
                            {"a": busy_aid}).scalar() == 0
    from api.jobs import vendor_reassessment
    assert vendor_reassessment.JOBS[0][1]["trigger"] == "cron"


# ── two-tenant isolation ────────────────────────────────────────────────────────────────

@pytest.fixture
def two_tenants(app_client):
    """Tenant A with a row in every #35 table; tenant B with its own login and data."""
    c = app_client
    a, b = _org(c), _org(c)
    tp, started, ref = _flow_to_submitted(c, a, values={"1": "no", "2": "no"})
    qid = started["id"]
    c.post(f"/api/third-parties/{tp}/vendor-profile", headers=a["h"])
    assert c.put(f"/api/third-parties/{tp}/vendor-profile", headers=a["h"],
                 json={"reassess_months_override": 12}).status_code == 200
    up = c.post(f"{VA}/questionnaires/{qid}/files", headers=a["h"],
                files={"file": ("a.txt", b"tenant a", "text/plain")}).json()
    dec = c.post(f"{VA}/questionnaires/{qid}/decide", headers=a["h"], json={
        "outcome": "PASS_WITH_ACTIONS", "file_pdf_as_evidence": False,
        "expires_at": (_today() + dt.timedelta(days=20)).isoformat()}).json()
    assert dec["findings"] and dec["tasks"]
    assert _run_job(a["tid"])["notified"] == 1
    tpl = c.get(f"{VA}/templates", headers=a["h"]).json()[0]["id"]
    tp_b, st_b, ref_b = _flow_to_submitted(c, b)
    return {"a": a, "b": b, "tp": tp, "qid": qid, "ref": ref, "tpl": tpl, "file": up["id"],
            "answer": c.get(f"{VA}/questionnaires/{qid}", headers=a["h"]).json()["answers"][0]["id"],
            "assessment": started["third_party_assessment_id"], "ref_b": ref_b, "qid_b": st_b["id"]}


def test_rls_every_table_is_invisible_and_unwritable_across_tenants(two_tenants):
    from api.core.database import engine, tenant_scope
    a, b = two_tenants["a"]["tid"], two_tenants["b"]["tid"]
    with _owner().connect() as conn:
        samples = {tbl: dict(conn.execute(sqltext(f"SELECT * FROM {tbl} WHERE tenant_id=:t LIMIT 1"),
                                          {"t": a}).mappings().one()) for tbl in TABLES}
    for tbl in TABLES:
        with tenant_scope(a), engine.connect() as conn:
            assert conn.execute(sqltext(f"SELECT count(*) FROM {tbl} WHERE tenant_id=:t"), {"t": a}).scalar() > 0, tbl
        with tenant_scope(b), engine.connect() as conn:
            assert conn.execute(sqltext(f"SELECT count(*) FROM {tbl} WHERE tenant_id=:t"), {"t": a}).scalar() == 0, tbl
        with tenant_scope(None), engine.connect() as conn:
            assert conn.execute(sqltext(f"SELECT count(*) FROM {tbl}")).scalar() == 0, tbl
        with tenant_scope(b), engine.begin() as conn:
            res = conn.execute(sqltext(f"UPDATE {tbl} SET tenant_id = tenant_id WHERE tenant_id=:t"), {"t": a})
            assert res.rowcount == 0, tbl
            res = conn.execute(sqltext(f"DELETE FROM {tbl} WHERE tenant_id=:t"), {"t": a})
            assert res.rowcount == 0, tbl
        row = dict(samples[tbl])
        if "id" in row:
            row["id"] = str(uuid.uuid4())
        cols = ", ".join(row)
        vals = ", ".join(f":{k}" for k in row)
        import json as _json
        params = {k: (_json.dumps(v) if isinstance(v, dict) else v) for k, v in row.items()}
        with tenant_scope(b), engine.connect() as conn, pytest.raises(Exception, match="row-level security"):
            conn.execute(sqltext(f"INSERT INTO {tbl} ({cols}) VALUES ({vals})"), params)


def test_staff_api_answers_404_across_tenants(app_client, two_tenants):
    c, x = app_client, two_tenants
    hb = x["b"]["h"]
    q, tpl, tp = x["qid"], x["tpl"], x["tp"]
    for method, path, kw in [
        ("get", f"{VA}/questionnaires/{q}", {}),
        ("get", f"{VA}/questionnaires/{q}/score", {}),
        ("get", f"{VA}/questionnaires/{q}/export.pdf", {}),
        ("get", f"{VA}/questionnaires/{q}/files/{x['file']}", {}),
        ("post", f"{VA}/questionnaires/{q}/send", {}),
        ("post", f"{VA}/questionnaires/{q}/revoke", {}),
        ("post", f"{VA}/questionnaires/{q}/reopen", {}),
        ("post", f"{VA}/questionnaires/{q}/cancel", {}),
        ("post", f"{VA}/questionnaires/{q}/mark-submitted", {}),
        ("post", f"{VA}/questionnaires/{q}/decide", {"json": {"outcome": "PASS"}}),
        ("put", f"{VA}/questionnaires/{q}/answers", {"json": {"answers": []}}),
        ("patch", f"{VA}/questionnaires/{q}/answers/{x['answer']}/review", {"json": {"review_status": "ACCEPTED"}}),
        ("post", f"{VA}/questionnaires/{q}/files/{x['file']}/promote", {}),
        ("delete", f"{VA}/questionnaires/{q}", {}),
        ("get", f"{VA}/templates/{tpl}", {}),
        ("patch", f"{VA}/templates/{tpl}", {"json": {"name": "stolen"}}),
        ("post", f"{VA}/templates/{tpl}/items", {"json": {"text": "x"}}),
        ("post", f"{VA}/templates/{tpl}/activate", {}),
        ("delete", f"{VA}/templates/{tpl}", {}),
        ("get", f"/api/third-parties/{tp}/vendor-profile", {}),
        ("put", f"/api/third-parties/{tp}/vendor-profile", {"json": {}}),
        ("post", f"/api/third-parties/{tp}/questionnaires", {"json": {"template_id": tpl}}),
        ("post", f"/api/third-parties/{tp}/assessments/{x['assessment']}/questionnaire", {"json": {"template_id": tpl}}),
    ]:
        r = getattr(c, method)(path, headers=hb, **kw)
        assert r.status_code == 404, (method, path, r.status_code, r.text)
    b_lists = [c.get(f"{VA}/questionnaires", headers=hb).json(), c.get(f"{VA}/templates", headers=hb).json(),
               c.get(f"{VA}/profiles", headers=hb).json()]
    assert q not in str(b_lists) and tpl not in str(b_lists) and tp not in str(b_lists)
    assert all(f["source"] != "vendor" or f["id"] for f in c.get("/api/findings?status=", headers=hb).json())
    assert x["qid_b"] in str(b_lists[0])
    # B's own template id cannot start a questionnaire on A's vendor, nor A's template on B's vendor
    b_tpl = c.get(f"{VA}/templates", headers=hb).json()[0]["id"]
    b_vendor = c.get(f"{VA}/profiles", headers=hb).json()[0]["third_party_id"]
    assert c.post(f"/api/third-parties/{b_vendor}/questionnaires", headers=hb,
                  json={"template_id": tpl}).status_code == 404
    assert c.post(f"/api/third-parties/{tp}/questionnaires", headers=x["a"]["h"],
                  json={"template_id": b_tpl}).status_code == 404


def test_public_routes_never_cross_tenants(app_client, two_tenants):
    c, x = app_client, two_tenants
    a_tid, b_tid = x["a"]["tid"], x["b"]["tid"]
    tok_a = x["ref"].split(".")[1]
    tok_b = x["ref_b"].split(".")[1]
    for ref in (f"{b_tid}.{tok_a}", f"{a_tid}.{tok_b}"):
        assert c.get(f"{PUB}/{ref}").status_code == 404
        assert c.put(f"{PUB}/{ref}/answers", json={"answers": []}).status_code == 404
        assert c.post(f"{PUB}/{ref}/files", files={"file": ("a.txt", b"x", "text/plain")}).status_code == 404
        assert c.post(f"{PUB}/{ref}/submit", json={"submitter_name": "x", "attest": True}).status_code == 404
        assert c.delete(f"{PUB}/{ref}/files/{x['file']}").status_code == 404
    # the right tenant prefix with its own token is recognised (410: already submitted)
    assert c.get(f"{PUB}/{a_tid}.{tok_a}").status_code == 410
    assert c.get(f"{PUB}/{b_tid}.{tok_b}").status_code == 410

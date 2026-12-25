"""1.4.0 #67 — the annual cybersecurity calendar inside Tasks.

Covers recurrence expansion (quarterly, half-yearly, one-off, a 29 Feb anchor, end_date),
year isolation, recurrence edits that keep DONE/SKIPPED, every filter alone and combined
(derived overdue, include_tasks), the CSV/ICS/PDF exports, create-task, RBAC (`tasks` module,
plus `evidence.add` for an upload), tenant isolation (API 404s and raw RLS), the hand
migration, and the daily job.

"Today" is frozen at 2031-06-15 for the API tests, so every date below is fixed and no test
depends on when it runs. Every email address is a placeholder on example.com.
"""

import csv
import io
import re
import uuid
from pathlib import Path

import pytest
from sqlalchemy import text as sqltext

from api.core import mailer
from api.domain import compliance_calendar as cal
from tests.test_rbac import _member_with_role, _signup

MIG = Path(__file__).resolve().parent.parent / "db" / "migrations" / "67-cyber-calendar.sql"
TODAY = "2031-06-15"
BASE = "/api/compliance-calendar"


@pytest.fixture
def frozen(monkeypatch):
    monkeypatch.setattr("api.domain.compliance_calendar.today_iso", lambda: TODAY)
    monkeypatch.setattr("api.routers.compliance_calendar.today_iso", lambda: TODAY)


@pytest.fixture
def recorder():
    rec = mailer.RecordingAdapter()
    mailer.set_adapter(rec)
    yield rec
    mailer.set_adapter(None)


def _owner():
    from api.core.database import owner_engine
    return owner_engine


def _h(client, email, pw="Passw0rdOne"):
    r = client.post("/api/auth/login", json={"email": email, "password": pw})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def _org(client):
    org, email = _signup(client)
    return org["tenant_id"], _h(client, email)


def _person(tid, name="Owner Placeholder", email=None):
    pid = str(uuid.uuid4())
    email = email or f"cal-{uuid.uuid4().hex[:8]}@example.com"
    with _owner().begin() as c:
        c.execute(sqltext("INSERT INTO people (id,tenant_id,full_name,email) VALUES (:i,:t,:n,:e)"),
                  {"i": pid, "t": tid, "n": name, "e": email})
    return pid


def _act(client, h, **over):
    body = {"title": f"Activity {uuid.uuid4().hex[:6]}", "activity_type": "VAPT",
            "start_date": "2031-01-15"}
    body.update(over)
    r = client.post(f"{BASE}/activities", json=body, headers=h)
    assert r.status_code == 201, r.text
    return r.json()["id"]


def _occ(client, h, year=2031, **params):
    r = client.get(f"{BASE}/occurrences", headers=h, params={"year": year, **params})
    assert r.status_code == 200, r.text
    return r.json()["occurrences"]


def _of(rows, aid):
    return [r for r in rows if r.get("activity_id") == aid]


def _all_occ(client, h, aid):
    r = client.get(f"{BASE}/activities/{aid}", headers=h)
    assert r.status_code == 200, r.text
    return r.json()["occurrences"]


def _set_status(client, h, oid, status):
    r = client.patch(f"{BASE}/occurrences/{oid}", headers=h, json={"status": status})
    assert r.status_code == 200, r.text


# ── recurrence expansion: pure ──────────────────────────────────────────────────────────

def _a(start, freq=None, n=None, end=None):
    return {"id": "x", "start_date": start, "end_date": end, "frequency": freq,
            "interval_count": n, "status": "ACTIVE"}


def test_quarterly_expands_to_four_in_2027():
    assert cal.series_dates(_a("2027-01-15", "QUARTERLY", 1), 2027) == \
        ["2027-01-15", "2027-04-15", "2027-07-15", "2027-10-15"]
    # a series started earlier lands on the same quarter days in later years
    assert cal.series_dates(_a("2025-02-10", "QUARTERLY", 1), 2027) == \
        ["2027-02-10", "2027-05-10", "2027-08-10", "2027-11-10"]


def test_half_yearly_is_monthly_times_six():
    assert cal.series_dates(_a("2027-03-01", "MONTHLY", 6), 2027) == ["2027-03-01", "2027-09-01"]
    assert cal.recurrence_label("MONTHLY", 6) == "Half-yearly"


def test_one_off_lands_once():
    a = _a("2027-05-01")
    assert cal.series_dates(a, 2027) == ["2027-05-01"]
    assert cal.series_dates(a, 2026) == [] and cal.series_dates(a, 2028) == []
    assert cal.recurrence_label(None, None) == "One-off"


def test_29_feb_anchor_falls_back_and_returns_without_drift():
    a = _a("2028-02-29", "YEARLY", 1)
    assert cal.series_dates(a, 2028) == ["2028-02-29"]
    assert cal.series_dates(a, 2029) == ["2029-02-28"]
    assert cal.series_dates(a, 2032) == ["2032-02-29"]
    # a month-end monthly series is not dragged to the 28th by February
    m = cal.series_dates(_a("2027-01-31", "MONTHLY", 1), 2027)
    assert m[:4] == ["2027-01-31", "2027-02-28", "2027-03-31", "2027-04-30"] and len(m) == 12


def test_end_date_cuts_the_series_off():
    a = _a("2027-01-10", "MONTHLY", 1, end="2027-06-30")
    assert len(cal.series_dates(a, 2027)) == 6 and cal.series_dates(a, 2028) == []
    assert cal.series_dates(_a("2027-01-10", "MONTHLY", 1, end="2027-06-10"), 2027)[-1] == "2027-06-10"


def test_daily_and_weekly_from_an_old_anchor():
    assert len(cal.series_dates(_a("2015-03-04", "DAILY", 1), 2027)) == 365
    assert len(cal.series_dates(_a("2016-01-01", "DAILY", 1), 2028)) == 366
    weeks = cal.series_dates(_a("2027-01-04", "WEEKLY", 2), 2027)
    assert weeks[:2] == ["2027-01-04", "2027-01-18"] and len(weeks) == 26


# ── expansion through the API, and year isolation ───────────────────────────────────────

def test_create_materialises_start_year_and_the_next(app_client, frozen):
    _tid, h = _org(app_client)
    aid = _act(app_client, h, frequency="QUARTERLY", interval_count=1, start_date="2032-01-15")
    assert [o["due_date"] for o in _of(_occ(app_client, h, 2032), aid)] == \
        ["2032-01-15", "2032-04-15", "2032-07-15", "2032-10-15"]
    assert len(_of(_occ(app_client, h, 2033), aid)) == 4
    assert _of(_occ(app_client, h, 2031), aid) == []          # before it starts
    assert _of(_occ(app_client, h, 2034), aid) == []          # not materialised yet
    years = app_client.get(f"{BASE}/years", headers=h).json()
    assert years["current"] == 2031 and {2031, 2032, 2033} <= set(years["years"])


def test_year_isolation_and_a_new_year_fills_every_activity(app_client, frozen):
    _tid, h = _org(app_client)
    a = _act(app_client, h, frequency="YEARLY", interval_count=1, start_date="2031-03-10")
    b = _act(app_client, h, frequency="MONTHLY", interval_count=6, start_date="2031-02-01")
    assert {o["activity_id"] for o in _occ(app_client, h, 2031)} == {a, b}
    assert [o["due_date"] for o in _of(_occ(app_client, h, 2031), a)] == ["2031-03-10"]
    assert [o["due_date"] for o in _of(_occ(app_client, h, 2032), a)] == ["2032-03-10"]
    # an activity starting in 2035 brings 2035 and 2036 into being: the older ones fill them too
    c = _act(app_client, h, start_date="2035-05-05")
    rows35 = _occ(app_client, h, 2035)
    assert {o["activity_id"] for o in rows35} == {a, b, c}
    assert all(o["due_date"].startswith("2035-") for o in rows35)
    assert {o["activity_id"] for o in _occ(app_client, h, 2036)} == {a, b}


def test_29_feb_and_end_date_through_the_api(app_client, frozen):
    _tid, h = _org(app_client)
    leap = _act(app_client, h, frequency="YEARLY", interval_count=1, start_date="2032-02-29")
    assert [o["due_date"] for o in _of(_occ(app_client, h, 2033), leap)] == ["2033-02-28"]
    capped = _act(app_client, h, frequency="MONTHLY", interval_count=1, start_date="2031-01-10",
                  end_date="2031-04-30")
    assert len(_of(_occ(app_client, h, 2031), capped)) == 4
    assert _of(_occ(app_client, h, 2032), capped) == []


def test_validation(app_client, frozen):
    _tid, h = _org(app_client)
    post = lambda **b: app_client.post(f"{BASE}/activities", headers=h,  # noqa: E731
                                       json={"title": "x", "activity_type": "VAPT",
                                             "start_date": "2031-01-01", **b})
    assert post(frequency="MONTHLY").status_code == 400
    assert post(frequency="FORTNIGHTLY", interval_count=1).status_code == 400
    assert post(frequency="MONTHLY", interval_count=0).status_code == 400
    assert post(end_date="2030-12-31").status_code == 400
    assert post(title="  ").status_code == 400
    assert post(start_date="").status_code == 400
    assert post(start_date="15/01/2031").status_code == 422
    assert post(bogus=1).status_code == 422
    other_tid, _ = _org(app_client)
    assert post(owner_person_id=_person(other_tid)).status_code == 400
    assert post(create_task=True, task_id=str(uuid.uuid4())).status_code == 400
    r = app_client.get(f"{BASE}/occurrences", headers=h, params={"status": "late"})
    assert r.status_code == 422


# ── recurrence edits ────────────────────────────────────────────────────────────────────

def test_recurrence_edit_keeps_done_and_regenerates_future(app_client, frozen):
    _tid, h = _org(app_client)
    aid = _act(app_client, h, frequency="MONTHLY", interval_count=1, start_date="2031-01-05")
    occs = {o["due_date"]: o for o in _all_occ(app_client, h, aid)}
    assert len(occs) == 24                                       # 2031 and 2032
    past_done, future_done, future_skip = occs["2031-02-05"], occs["2031-08-05"], occs["2031-09-05"]
    _set_status(app_client, h, past_done["id"], "DONE")
    _set_status(app_client, h, future_done["id"], "DONE")
    _set_status(app_client, h, future_skip["id"], "SKIPPED")
    past_open_ids = {o["id"] for d, o in occs.items()
                     if d < TODAY and o["id"] != past_done["id"]}

    r = app_client.patch(f"{BASE}/activities/{aid}", headers=h, params={"scope": "future"},
                         json={"frequency": "QUARTERLY", "interval_count": 1})
    assert r.status_code == 200, r.text
    after = _all_occ(app_client, h, aid)
    by_id = {o["id"]: o for o in after}
    assert by_id[past_done["id"]]["status"] == "DONE"
    assert by_id[future_done["id"]]["status"] == "DONE"
    assert by_id[future_skip["id"]]["status"] == "SKIPPED"
    assert past_open_ids <= set(by_id)                          # scope=future leaves the past alone
    new = cal.series_dates({**_a("2031-01-05", "QUARTERLY", 1)}, 2031) + \
        cal.series_dates(_a("2031-01-05", "QUARTERLY", 1), 2032)
    future_open = {o["due_date"] for o in after
                   if o["due_date"] >= TODAY and o["status"] == "PLANNED"}
    assert future_open == {d for d in new if d >= TODAY}
    assert by_id[past_done["id"]]["recurrence"] == "Quarterly"

    r = app_client.patch(f"{BASE}/activities/{aid}", headers=h, params={"scope": "all"},
                         json={"frequency": "MONTHLY", "interval_count": 2, "title": "Renamed"})
    assert r.status_code == 200, r.text
    after = _all_occ(app_client, h, aid)
    by_id = {o["id"]: o for o in after}
    assert {by_id[i]["status"] for i in (past_done["id"], future_done["id"])} == {"DONE"}
    assert by_id[future_skip["id"]]["status"] == "SKIPPED"
    assert not (past_open_ids & set(by_id))                     # scope=all rebuilt the past too
    bimonthly = set(cal.series_dates(_a("2031-01-05", "MONTHLY", 2), 2031)
                    + cal.series_dates(_a("2031-01-05", "MONTHLY", 2), 2032))
    open_dates = {o["due_date"] for o in after if o["status"] == "PLANNED"}
    assert open_dates == bimonthly - {past_done["due_date"], future_done["due_date"],
                                      future_skip["due_date"]}
    assert {o["title"] for o in after} == {"Renamed"}


def test_metadata_only_edit_does_not_touch_occurrences(app_client, frozen):
    _tid, h = _org(app_client)
    aid = _act(app_client, h, frequency="QUARTERLY", interval_count=1)
    before = {o["id"] for o in _all_occ(app_client, h, aid)}
    oid = sorted(before)[0]
    app_client.patch(f"{BASE}/occurrences/{oid}", headers=h, json={"notes": "keep me"})
    r = app_client.patch(f"{BASE}/activities/{aid}", headers=h, params={"scope": "all"},
                         json={"department": "IT", "description": "new"})
    assert r.json() == {"ok": True, "removed": 0, "created": 0}
    after = {o["id"]: o for o in _all_occ(app_client, h, aid)}
    assert set(after) == before and after[oid]["notes"] == "keep me"


def test_reschedule_survives_regeneration_and_archive(app_client, frozen):
    _tid, h = _org(app_client)
    aid = _act(app_client, h, frequency="QUARTERLY", interval_count=1, start_date="2031-01-15")
    occ = {o["due_date"]: o for o in _of(_occ(app_client, h), aid)}["2031-07-15"]
    r = app_client.patch(f"{BASE}/occurrences/{occ['id']}", headers=h, json={"due_date": "2031-07-22"})
    assert r.status_code == 200, r.text
    taken = app_client.patch(f"{BASE}/occurrences/{occ['id']}", headers=h,
                             json={"due_date": "2031-10-15"})
    assert taken.status_code == 409
    from api.core.database import engine, tenant_scope
    with tenant_scope(_tid), engine.begin() as c:
        assert cal.ensure_year(c, _tid, 2031) == 0          # does not recreate 07-15
    dates = [o["due_date"] for o in _of(_occ(app_client, h), aid)]
    assert dates == ["2031-01-15", "2031-04-15", "2031-07-22", "2031-10-15"]
    row = app_client.get(f"{BASE}/occurrences/{occ['id']}", headers=h).json()
    assert row["rescheduled_from"] == "2031-07-15"

    # archiving drops the open future occurrences and keeps the rest
    _set_status(app_client, h, {o["due_date"]: o for o in _of(_occ(app_client, h), aid)}["2031-10-15"]["id"], "DONE")
    r = app_client.patch(f"{BASE}/activities/{aid}", headers=h, json={"status": "ARCHIVED"})
    assert r.status_code == 200, r.text
    left = {o["due_date"]: o["effective_status"] for o in _all_occ(app_client, h, aid)}
    assert left == {"2031-01-15": "OVERDUE", "2031-04-15": "OVERDUE", "2031-10-15": "DONE"}


# ── filters ─────────────────────────────────────────────────────────────────────────────

@pytest.fixture
def filter_org(app_client, frozen):
    tid, h = _org(app_client)
    pa, pb = _person(tid, "Person A"), _person(tid, "Person B")
    ids = {
        "overdue": _act(app_client, h, activity_type="VAPT", department="IT", owner_person_id=pa,
                        start_date="2031-06-05"),
        "planned": _act(app_client, h, activity_type="DR drill", department="Finance",
                        owner_person_id=pb, start_date="2031-06-25"),
        "in_progress": _act(app_client, h, activity_type="VAPT", department="Finance",
                            owner_person_id=pb, start_date="2031-07-05"),
        "done": _act(app_client, h, activity_type="Access review", department="IT",
                     owner_person_id=pa, start_date="2031-07-15"),
        "skipped": _act(app_client, h, activity_type="Policy review", department="IT",
                        start_date="2031-08-01"),
    }
    occ = {r["activity_id"]: r["id"] for r in _occ(app_client, h)}
    _set_status(app_client, h, occ[ids["in_progress"]], "IN_PROGRESS")
    _set_status(app_client, h, occ[ids["skipped"]], "SKIPPED")
    r = app_client.post(f"{BASE}/occurrences/{occ[ids['done']]}/complete", headers=h,
                        data={"notes": "finished"})
    assert r.status_code == 200, r.text
    return {"h": h, "ids": ids, "pa": pa, "pb": pb, "tid": tid}


def _ids(rows):
    return {r["activity_id"] for r in rows}


def test_every_filter_alone(app_client, filter_org):
    h, ids, pa, pb = filter_org["h"], filter_org["ids"], filter_org["pa"], filter_org["pb"]
    rows = _occ(app_client, h)
    assert _ids(rows) == set(ids.values())
    assert {r["activity_id"]: r["effective_status"] for r in rows} == {
        ids["overdue"]: "OVERDUE", ids["planned"]: "PLANNED", ids["in_progress"]: "IN_PROGRESS",
        ids["done"]: "DONE", ids["skipped"]: "SKIPPED"}
    overdue_row = next(r for r in rows if r["activity_id"] == ids["overdue"])
    assert overdue_row["status"] == "PLANNED"                    # derived, not stored
    assert _ids(_occ(app_client, h, activity_type="VAPT")) == {ids["overdue"], ids["in_progress"]}
    assert _ids(_occ(app_client, h, department="Finance")) == {ids["planned"], ids["in_progress"]}
    assert _ids(_occ(app_client, h, owner_person_id=pa)) == {ids["overdue"], ids["done"]}
    assert _ids(_occ(app_client, h, owner_person_id=pb)) == {ids["planned"], ids["in_progress"]}
    for status in cal.STATUS_FILTERS:
        assert _ids(_occ(app_client, h, status=status)) == {ids[status]}, status
    assert _occ(app_client, h, 2030) == []
    # empty query values mean "no filter", as a cleared <select> sends them
    assert len(_occ(app_client, h, activity_type="", department="", status="")) == 5


def test_filters_combined(app_client, filter_org):
    h, ids, pa, pb = filter_org["h"], filter_org["ids"], filter_org["pa"], filter_org["pb"]
    assert _ids(_occ(app_client, h, activity_type="VAPT", department="Finance")) == {ids["in_progress"]}
    assert _ids(_occ(app_client, h, activity_type="VAPT", status="overdue")) == {ids["overdue"]}
    assert _ids(_occ(app_client, h, owner_person_id=pb, status="planned")) == {ids["planned"]}
    assert _ids(_occ(app_client, h, department="IT", owner_person_id=pa, status="done")) == {ids["done"]}
    assert _occ(app_client, h, activity_type="VAPT", department="IT", status="planned") == []
    acts = app_client.get(f"{BASE}/activities", headers=h,
                          params={"year": 2031, "status": "overdue"}).json()
    assert [a["id"] for a in acts] == [ids["overdue"]] and acts[0]["counts"]["OVERDUE"] == 1
    acts = app_client.get(f"{BASE}/activities", headers=h,
                          params={"activity_type": "VAPT", "department": "Finance"}).json()
    assert [a["id"] for a in acts] == [ids["in_progress"]]
    assert app_client.get(f"{BASE}/activities", headers=h, params={"year": 2029}).json() == []


def test_include_tasks_overlays_read_only_task_runs(app_client, filter_org):
    h, pa, pb = filter_org["h"], filter_org["pa"], filter_org["pb"]
    t1 = app_client.post("/api/tasks", headers=h, json={
        "title": "Patch servers", "next_due_at": "2031-07-01", "assignee_person_id": pa}).json()["id"]
    app_client.post("/api/tasks", headers=h, json={"title": "Next year", "next_due_at": "2032-01-10"})
    assert all(not r["read_only"] for r in _occ(app_client, h))
    rows = _occ(app_client, h, include_tasks="true")
    tasks = [r for r in rows if r["read_only"]]
    assert [(r["kind"], r["task_id"], r["due_date"], r["effective_status"], r["owner_name"])
            for r in tasks] == [("task_run", t1, "2031-07-01", "PLANNED", "Person A")]
    assert len(rows) == 6
    assert [r["task_id"] for r in _occ(app_client, h, include_tasks="true", owner_person_id=pa)
            if r["read_only"]] == [t1]
    assert not [r for r in _occ(app_client, h, include_tasks="true", owner_person_id=pb) if r["read_only"]]
    assert [r for r in _occ(app_client, h, include_tasks="true", status="planned") if r["read_only"]]
    assert not [r for r in _occ(app_client, h, include_tasks="true", status="done") if r["read_only"]]
    # tasks have no type or department, so those filters leave them out
    assert not [r for r in _occ(app_client, h, include_tasks="true", activity_type="VAPT") if r["read_only"]]
    assert not [r for r in _occ(app_client, h, include_tasks="true", department="IT") if r["read_only"]]


# ── exports ─────────────────────────────────────────────────────────────────────────────

def test_csv_header_rows_and_filters(app_client, filter_org):
    h = filter_org["h"]
    r = app_client.get(f"{BASE}/export.csv", headers=h, params={"year": 2031})
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/csv")
    assert "compliance-calendar-2031.csv" in r.headers["content-disposition"]
    rows = list(csv.reader(io.StringIO(r.content.decode("utf-8-sig"))))
    assert rows[0] == cal.CSV_COLUMNS
    assert len(rows) == 6
    done = next(x for x in rows[1:] if x[6] == "Done")
    assert done[0] == "2031-07-15" and done[2] == "Access review" and done[3] == "IT"
    assert done[4] == "Person A" and done[5] == "One-off" and len(done[8]) == 10 and done[9] == "finished"
    assert {x[6] for x in rows[1:]} == {"Overdue", "Planned", "In progress", "Done", "Skipped"}
    only = list(csv.reader(io.StringIO(app_client.get(
        f"{BASE}/export.csv", headers=h, params={"year": 2031, "status": "overdue"}).content.decode("utf-8-sig"))))
    assert len(only) == 2 and only[1][6] == "Overdue"


def test_csv_neutralises_formulas(app_client, frozen):
    _tid, h = _org(app_client)
    _act(app_client, h, title="=HYPERLINK(\"http://x\")", start_date="2031-03-01")
    rows = list(csv.reader(io.StringIO(app_client.get(
        f"{BASE}/export.csv", headers=h, params={"year": 2031}).content.decode("utf-8-sig"))))
    assert rows[1][1] == "'=HYPERLINK(\"http://x\")"


def _unfold(ics: str) -> list[str]:
    return ics.replace("\r\n ", "").split("\r\n")


def test_ics_parses_back(app_client, frozen):
    _tid, h = _org(app_client)
    title = "Review, VAPT; phase\\1 — " + " ".join(["परीक्षण"] * 12)          # commas, semicolons, a backslash, long + multibyte
    aid = _act(app_client, h, title=title, frequency="QUARTERLY", interval_count=1,
               start_date="2031-01-15", department="Info, Sec")
    r = app_client.get(f"{BASE}/export.ics", headers=h, params={"year": 2031})
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/calendar")
    raw = r.content.decode("utf-8")
    assert raw.endswith("\r\n") and "\n" not in raw.replace("\r\n", "")   # CRLF only
    assert all(len(line.encode("utf-8")) <= 75 for line in raw.split("\r\n"))
    assert "\r\n " in raw                                        # the long SUMMARY really folded
    lines = _unfold(raw)
    assert lines[0] == "BEGIN:VCALENDAR" and lines[-2] == "END:VCALENDAR"
    assert "PRODID:-//AuditRail//Compliance Calendar//EN" in lines and "VERSION:2.0" in lines
    occs = _of(_occ(app_client, h), aid)
    assert lines.count("BEGIN:VEVENT") == lines.count("END:VEVENT") == len(occs) == 4
    starts = [l for l in lines if l.startswith("DTSTART")]
    assert starts == ["DTSTART;VALUE=DATE:20310115", "DTSTART;VALUE=DATE:20310415",
                      "DTSTART;VALUE=DATE:20310715", "DTSTART;VALUE=DATE:20311015"]
    uids = [l for l in lines if l.startswith("UID:")]
    assert uids == [f"UID:{o['id']}@auditrail" for o in occs]
    again = _unfold(app_client.get(f"{BASE}/export.ics", headers=h, params={"year": 2031}).content.decode())
    assert [l for l in again if l.startswith("UID:")] == uids            # stable
    summary = next(l for l in lines if l.startswith("SUMMARY:"))
    assert summary == "SUMMARY:" + title.replace("\\", "\\\\").replace(",", "\\,").replace(";", "\\;")
    desc = next(l for l in lines if l.startswith("DESCRIPTION:"))
    assert "Type: VAPT\\nDepartment: Info\\, Sec\\n" in desc and "Status: Overdue" in desc


def test_ics_helpers():
    assert cal.ics_escape("a\\b,c;d\ne\r\nf") == "a\\\\b\\,c\\;d\\ne\\nf"
    assert cal.fold_line("x" * 75) == "x" * 75
    folded = cal.fold_line("x" * 200)
    parts = folded.split("\r\n")
    assert [len(p) for p in parts] == [75, 75, 52] and all(p.startswith(" ") for p in parts[1:])
    multi = cal.fold_line("é" * 80)
    assert all(len(p.encode()) <= 75 for p in multi.split("\r\n"))
    assert multi.replace("\r\n ", "") == "é" * 80


def test_ics_honours_filters_and_tasks(app_client, filter_org):
    h = filter_org["h"]
    count = lambda **p: _unfold(app_client.get(  # noqa: E731
        f"{BASE}/export.ics", headers=h, params={"year": 2031, **p}).content.decode()).count("BEGIN:VEVENT")
    app_client.post("/api/tasks", headers=h, json={"title": "Overlay", "next_due_at": "2031-09-01"})
    assert count() == 5
    assert count(activity_type="VAPT") == 2
    assert count(status="skipped") == 1
    assert count(include_tasks="true") == 6


def test_pdf_is_non_empty_and_names_the_year(app_client, filter_org):
    from pypdf import PdfReader
    r = app_client.get(f"{BASE}/export.pdf", headers=filter_org["h"],
                       params={"year": 2031, "department": "IT"})
    assert r.status_code == 200 and r.headers["content-type"] == "application/pdf"
    assert r.content[:4] == b"%PDF" and len(r.content) > 1000
    text = re.sub(r"\s+", " ", " ".join(p.extract_text() or "" for p in PdfReader(io.BytesIO(r.content)).pages))
    assert "2031" in text and "Annual compliance calendar" in text
    assert "June 2031" in text and "Department: IT" in text


def test_pdf_body_escapes_and_lists_every_month():
    from api.domain import calendar_reports
    row = {"due_date": "2031-02-03", "title": "<script>x</script>", "activity_type": "VAPT",
           "department": None, "owner_name": None, "recurrence": "One-off",
           "effective_status": "OVERDUE", "read_only": False}
    html = calendar_reports.calendar_html(2031, [row], {}, TODAY)
    assert "<script>" not in html and "&lt;script&gt;" in html
    assert html.count("<h2>") == 13 and "February 2031" in html and html.count("Nothing scheduled") == 11


# ── create-task ─────────────────────────────────────────────────────────────────────────

def _task_row(task_id):
    with _owner().connect() as c:
        return c.execute(sqltext("SELECT * FROM tasks WHERE id=:i"), {"i": task_id}).mappings().first()


def test_create_task_produces_a_valid_tasks_row(app_client, frozen):
    tid, h = _org(app_client)
    pid = _person(tid, "Task Owner")
    aid = _act(app_client, h, frequency="MONTHLY", interval_count=6, start_date="2031-03-01",
               owner_person_id=pid)
    r = app_client.post(f"{BASE}/activities/{aid}/create-task", headers=h)
    assert r.status_code == 201, r.text
    out = r.json()
    task = _task_row(out["task_id"])
    assert (task["frequency"], task["interval_count"], task["cadence_months"]) == ("MONTHLY", 6, None)
    assert task["assignee_person_id"] == pid and task["status"] == "active"
    assert task["next_due_at"] == "2031-09-01" == out["next_due_at"]       # the next open one
    assert app_client.get(f"/api/tasks/{out['task_id']}", headers=h).status_code == 200
    linked = {o["due_date"]: o for o in _of(_occ(app_client, h), aid)}["2031-09-01"]
    assert linked["task_run_id"] == out["task_run_id"] and linked["task_run_status"] == "pending"
    assert linked["task_title"] == task["title"]
    assert app_client.post(f"{BASE}/activities/{aid}/create-task", headers=h).status_code == 409

    # a one-off activity gives a one-off task: frequency and interval both NULL
    one = _act(app_client, h, start_date="2031-11-11", create_task=True)
    t_id = app_client.get(f"{BASE}/activities/{one}", headers=h).json()["task_id"]
    task = _task_row(t_id)
    assert task["frequency"] is None and task["interval_count"] is None
    assert task["next_due_at"] == "2031-11-11"


def test_link_existing_task_and_control(app_client, frozen):
    tid, h = _org(app_client)
    task_id = app_client.post("/api/tasks", headers=h, json={"title": "Existing"}).json()["id"]
    with _owner().connect() as c:
        control = c.execute(sqltext("SELECT id FROM controls WHERE tenant_id=:t LIMIT 1"),
                            {"t": tid}).scalar()
    aid = _act(app_client, h, task_id=task_id, control_id=control)
    d = app_client.get(f"{BASE}/activities/{aid}", headers=h).json()
    assert d["task_title"] == "Existing" and d["control_id"] == control and d["control_code"]
    other_tid, oh = _org(app_client)
    foreign = app_client.post("/api/tasks", headers=oh, json={"title": "Foreign"}).json()["id"]
    r = app_client.patch(f"{BASE}/activities/{aid}", headers=h, json={"task_id": foreign})
    assert r.status_code == 400


# ── RBAC ────────────────────────────────────────────────────────────────────────────────

def test_viewer_reads_and_exports_but_cannot_write(app_client, frozen):
    tid, h = _org(app_client)
    aid = _act(app_client, h)
    oid = _of(_occ(app_client, h), aid)[0]["id"]
    v, _ = _member_with_role(app_client, tid, "Viewer")
    for path in ("/years", "/occurrences?year=2031", "/activities", f"/activities/{aid}",
                 f"/occurrences/{oid}", "/export.csv?year=2031", "/export.ics?year=2031",
                 "/export.pdf?year=2031"):
        assert app_client.get(BASE + path, headers=v).status_code == 200, path
    assert app_client.post(f"{BASE}/activities", headers=v, json={
        "title": "x", "activity_type": "VAPT", "start_date": "2031-01-01"}).status_code == 403
    assert app_client.patch(f"{BASE}/activities/{aid}", headers=v, json={"title": "y"}).status_code == 403
    assert app_client.patch(f"{BASE}/occurrences/{oid}", headers=v, json={"notes": "y"}).status_code == 403
    assert app_client.post(f"{BASE}/occurrences/{oid}/complete", headers=v).status_code == 403
    assert app_client.post(f"{BASE}/activities/{aid}/create-task", headers=v).status_code == 403
    assert app_client.delete(f"{BASE}/activities/{aid}", headers=v).status_code == 403


def test_editor_adds_and_edits_but_cannot_delete(app_client, frozen):
    tid, admin = _org(app_client)
    e, _ = _member_with_role(app_client, tid, "Editor")
    aid = _act(app_client, e, frequency="QUARTERLY", interval_count=1)
    assert app_client.patch(f"{BASE}/activities/{aid}", headers=e, json={"title": "Edited"}).status_code == 200
    oid = _of(_occ(app_client, e), aid)[0]["id"]
    assert app_client.patch(f"{BASE}/occurrences/{oid}", headers=e, json={"notes": "n"}).status_code == 200
    assert app_client.post(f"{BASE}/activities/{aid}/create-task", headers=e).status_code == 201
    assert app_client.delete(f"{BASE}/activities/{aid}", headers=e).status_code == 403
    assert app_client.delete(f"{BASE}/activities/{aid}", headers=admin).status_code == 200
    assert app_client.get(f"{BASE}/activities/{aid}", headers=admin).status_code == 404


def test_delete_refuses_a_series_with_done_occurrences(app_client, frozen):
    _tid, h = _org(app_client)
    aid = _act(app_client, h)
    oid = _of(_occ(app_client, h), aid)[0]["id"]
    _set_status(app_client, h, oid, "DONE")
    r = app_client.delete(f"{BASE}/activities/{aid}", headers=h)
    assert r.status_code == 409 and "archive" in r.json()["detail"]


def _custom_role(tid, name, perms):
    rid = str(uuid.uuid4())
    with _owner().begin() as c:
        c.execute(sqltext("INSERT INTO roles (id,tenant_id,name) VALUES (:i,:t,:n)"),
                  {"i": rid, "t": tid, "n": name})
        for m, a in perms:
            c.execute(sqltext("INSERT INTO role_permissions (role_id,module,action) VALUES (:r,:m,:a)"),
                      {"r": rid, "m": m, "a": a})


def test_complete_with_upload_needs_evidence_add(app_client, frozen):
    tid, h = _org(app_client)
    aid = _act(app_client, h, frequency="QUARTERLY", interval_count=1)
    o1, o2, o3 = [o["id"] for o in _of(_occ(app_client, h), aid)][:3]
    _custom_role(tid, "Calendar only", [("tasks", "view"), ("tasks", "edit")])
    ch, _ = _member_with_role(app_client, tid, "Calendar only")
    upload = lambda hh, oid: app_client.post(  # noqa: E731
        f"{BASE}/occurrences/{oid}/complete", headers=hh, data={"notes": "with proof"},
        files={"file": ("vapt-report.pdf", io.BytesIO(b"%PDF-1.4 report"), "application/pdf")})
    r = upload(ch, o1)
    assert r.status_code == 403 and "Evidence" in r.json()["detail"]
    with _owner().connect() as c:
        assert c.execute(sqltext("SELECT status FROM calendar_occurrences WHERE id=:i"),
                         {"i": o1}).scalar() == "PLANNED"
    # without a file, tasks.edit is enough
    assert app_client.post(f"{BASE}/occurrences/{o2}/complete", headers=ch,
                           data={"notes": "no file"}).status_code == 200
    e, _ = _member_with_role(app_client, tid, "Editor")
    r = upload(e, o3)
    assert r.status_code == 200, r.text
    row = app_client.get(f"{BASE}/occurrences/{o3}", headers=h).json()
    assert row["effective_status"] == "DONE" and row["completed_at"] and row["notes"] == "with proof"
    assert row["evidence_id"] == r.json()["evidence_id"] and row["evidence_title"] == "vapt-report"
    assert app_client.get(f"/api/evidence/{row['evidence_id']}", headers=h).status_code == 200


def test_complete_with_picked_evidence_and_status_round_trip(app_client, frozen):
    tid, h = _org(app_client)
    aid = _act(app_client, h)
    oid = _of(_occ(app_client, h), aid)[0]["id"]
    ev = app_client.post("/api/evidence", headers=h, data={"evidence_type": "Report"},
                         files={"file": ("cert.pdf", io.BytesIO(b"%PDF-1.4"), "application/pdf")}).json()["id"]
    other_tid, oh = _org(app_client)
    foreign = app_client.post("/api/evidence", headers=oh, data={"evidence_type": "Report"},
                              files={"file": ("x.pdf", io.BytesIO(b"%PDF-1.4"), "application/pdf")}).json()["id"]
    assert app_client.post(f"{BASE}/occurrences/{oid}/complete", headers=h,
                           data={"evidence_id": foreign}).status_code == 400
    assert app_client.post(f"{BASE}/occurrences/{oid}/complete", headers=h,
                           data={"evidence_id": ev}).status_code == 200
    row = app_client.get(f"{BASE}/occurrences/{oid}", headers=h).json()
    assert row["status"] == "DONE" and row["evidence_id"] == ev
    _set_status(app_client, h, oid, "PLANNED")
    row = app_client.get(f"{BASE}/occurrences/{oid}", headers=h).json()
    assert row["status"] == "PLANNED" and row["completed_at"] is None
    assert app_client.patch(f"{BASE}/occurrences/{oid}", headers=h,
                            json={"status": "LATE"}).status_code == 400
    assert app_client.patch(f"{BASE}/occurrences/{oid}", headers=h,
                            json={"due_date": None}).status_code == 400


# ── tenant isolation ────────────────────────────────────────────────────────────────────

def test_tenant_b_gets_404_on_tenant_a(app_client, frozen):
    tid_a, ha = _org(app_client)
    aid = _act(app_client, ha, frequency="QUARTERLY", interval_count=1)
    oid = _of(_occ(app_client, ha), aid)[0]["id"]
    tid_b, hb = _org(app_client)
    assert app_client.get(f"{BASE}/activities/{aid}", headers=hb).status_code == 404
    assert app_client.get(f"{BASE}/occurrences/{oid}", headers=hb).status_code == 404
    assert app_client.patch(f"{BASE}/activities/{aid}", headers=hb, json={"title": "x"}).status_code == 404
    assert app_client.delete(f"{BASE}/activities/{aid}", headers=hb).status_code == 404
    assert app_client.post(f"{BASE}/activities/{aid}/create-task", headers=hb).status_code == 404
    assert app_client.patch(f"{BASE}/occurrences/{oid}", headers=hb, json={"notes": "x"}).status_code == 404
    assert app_client.post(f"{BASE}/occurrences/{oid}/complete", headers=hb).status_code == 404
    assert _occ(app_client, hb) == [] and app_client.get(f"{BASE}/activities", headers=hb).json() == []
    assert app_client.get(f"{BASE}/activities/{aid}", headers=ha).status_code == 200

    # and the database itself: app_rw sees only the scoped tenant's rows, with no WHERE at all
    from api.core.database import engine, tenant_scope
    for scope, expected in ((tid_b, 0), (tid_a, 8), (None, 0)):
        with tenant_scope(scope), engine.connect() as c:
            n = c.execute(sqltext("SELECT count(*) FROM calendar_occurrences WHERE activity_id=:a"),
                          {"a": aid}).scalar()
            m = c.execute(sqltext("SELECT count(*) FROM calendar_activities WHERE id=:a"),
                          {"a": aid}).scalar()
        assert (n, m) == (expected, 1 if expected else 0), scope
    with tenant_scope(tid_b), engine.begin() as c, pytest.raises(Exception, match="row-level security"):
        c.execute(sqltext("INSERT INTO calendar_activities (tenant_id,title,activity_type,start_date) "
                          "VALUES (:t,'x','VAPT','2031-01-01')"), {"t": tid_a})


def test_rls_is_enabled_on_both_tables(app_client):
    with _owner().connect() as c:
        rows = c.execute(sqltext(
            "SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity, "
            "(SELECT count(*) FROM pg_policies p WHERE p.tablename = c.relname "
            " AND p.policyname = 'tenant_isolation') AS policies "
            "FROM pg_class c WHERE c.relname IN ('calendar_activities','calendar_occurrences') "
            "ORDER BY 1")).all()
    assert [tuple(r) for r in rows] == [("calendar_activities", True, False, 1),
                                        ("calendar_occurrences", True, False, 1)]


# ── vocabulary and the hand migration ───────────────────────────────────────────────────

DEFAULT_TYPES = ["Access review", "VAPT", "DR drill", "BCP test", "Backup restore test",
                 "Policy review", "ISO internal audit", "Risk assessment", "Management review",
                 "Security awareness training", "Vendor review", "Other"]


def test_new_org_gets_the_twelve_activity_types(app_client):
    _tid, h = _org(app_client)
    vals = app_client.get("/api/lookups", headers=h,
                          params={"kind": "calendar_activity_type"}).json()["kinds"]
    assert [v["value"] for v in vals["calendar_activity_type"]["values"]] == DEFAULT_TYPES


def _apply_migration(conn):
    from _db import split_sql
    for stmt in split_sql(MIG.read_text()):
        conn.execute(sqltext(stmt))


_SHAPE_SQL = """
SELECT 'col:' || table_name || '.' || column_name || ':' || data_type || ':' ||
       coalesce(domain_name, '') || ':' || is_nullable || ':' || coalesce(column_default, '')
  FROM information_schema.columns WHERE table_name IN ('calendar_activities','calendar_occurrences')
UNION ALL
SELECT 'con:' || conrelid::regclass || ':' || pg_get_constraintdef(oid)
  FROM pg_constraint WHERE conrelid::regclass::text IN ('calendar_activities','calendar_occurrences')
UNION ALL
SELECT 'idx:' || indexdef FROM pg_indexes WHERE tablename IN ('calendar_activities','calendar_occurrences')
UNION ALL
SELECT 'trg:' || tgname FROM pg_trigger
 WHERE tgrelid::regclass::text IN ('calendar_activities','calendar_occurrences') AND NOT tgisinternal
UNION ALL
SELECT 'pol:' || tablename || ':' || policyname || ':' || qual || ':' || with_check
  FROM pg_policies WHERE tablename IN ('calendar_activities','calendar_occurrences')
"""


def test_migration_creates_what_schema_sql_has_and_is_idempotent(app_client):
    """Drop the #67 tables and vocabulary (what a 1.3.0 database has), run the file twice, check it
    matches db/schema.sql exactly, then roll everything back."""
    tid, _ = _org(app_client)
    with _owner().connect() as c:
        tx = c.begin()
        try:
            from_schema = set(c.execute(sqltext(_SHAPE_SQL)).scalars())
            c.execute(sqltext("DROP TABLE calendar_occurrences, calendar_activities"))
            c.execute(sqltext("DELETE FROM lookup_values WHERE kind='calendar_activity_type'"))
            # an admin's own value survives, and is not duplicated
            c.execute(sqltext("INSERT INTO lookup_values (tenant_id,kind,value,sort_order) "
                              "VALUES (:t,'calendar_activity_type','VAPT',99)"), {"t": tid})
            _apply_migration(c)
            _apply_migration(c)
            assert set(c.execute(sqltext(_SHAPE_SQL)).scalars()) == from_schema
            for tbl in ("calendar_activities", "calendar_occurrences"):
                assert c.execute(sqltext("SELECT relrowsecurity FROM pg_class WHERE relname=:t"),
                                 {"t": tbl}).scalar() is True
                for priv in ("SELECT", "INSERT", "UPDATE", "DELETE"):
                    assert c.execute(sqltext("SELECT has_table_privilege('app_rw', :t, :p)"),
                                     {"t": tbl, "p": priv}).scalar(), (tbl, priv)
            per_tenant = c.execute(sqltext(
                "SELECT t.id, count(lv.id), count(DISTINCT lv.value) FROM tenants t "
                "LEFT JOIN lookup_values lv ON lv.tenant_id=t.id AND lv.kind='calendar_activity_type' "
                "GROUP BY t.id")).all()
            assert per_tenant and all(n == 12 and d == 12 for _t, n, d in per_tenant)
            assert c.execute(sqltext(
                "SELECT sort_order FROM lookup_values WHERE tenant_id=:t "
                "AND kind='calendar_activity_type' AND value='VAPT'"), {"t": tid}).scalar() == 99
        finally:
            tx.rollback()


def test_migration_rerun_on_a_current_database_changes_nothing(app_client):
    with _owner().connect() as c:
        tx = c.begin()
        try:
            before = set(c.execute(sqltext(_SHAPE_SQL)).scalars())
            # the first run may still seed an organisation that never had the vocabulary (the
            # conftest tenant is inserted by hand); the second must add nothing at all
            _apply_migration(c)
            n = c.execute(sqltext("SELECT count(*) FROM lookup_values")).scalar()
            _apply_migration(c)
            assert set(c.execute(sqltext(_SHAPE_SQL)).scalars()) == before
            assert c.execute(sqltext("SELECT count(*) FROM lookup_values")).scalar() == n
        finally:
            tx.rollback()


def test_migration_refuses_to_run_as_the_app_role(app_client):
    from api.core.database import engine
    from _db import split_sql
    guard = split_sql(MIG.read_text())[0]
    with engine.connect() as c, pytest.raises(Exception, match="schema owner"):
        c.execute(sqltext(guard))


def test_migration_seeds_the_same_types_as_kinds():
    from api.domain.vocabularies import KINDS
    assert list(KINDS["calendar_activity_type"][1]) == DEFAULT_TYPES
    sql = MIG.read_text()
    assert all(f"('{v}', {i})" in sql for i, v in enumerate(DEFAULT_TYPES))


def test_boot_guard_names_the_migration(app_client):
    from api.main import _REQUIRED_COLUMNS
    hints = {(tb, col): h for tb, col, h in _REQUIRED_COLUMNS}
    for key in [("calendar_activities", "activity_type"),
                ("calendar_occurrences", "rescheduled_from"),
                ("calendar_occurrences", "overdue_notified_at")]:
        assert "67-cyber-calendar.sql" in hints[key]


# ── the daily job ───────────────────────────────────────────────────────────────────────

def _run_job(tid, today):
    from api.core.database import engine, tenant_scope
    from api.jobs import compliance_calendar as job
    with tenant_scope(tid), engine.begin() as c:
        return job.run_for_tenant(c, tid, today)


def test_job_materialises_next_year_from_1_december(app_client, frozen):
    tid, h = _org(app_client)
    aid = _act(app_client, h, frequency="YEARLY", interval_count=1, start_date="2031-03-10")
    assert _of(_occ(app_client, h, 2033), aid) == []
    assert _run_job(tid, "2032-11-30")["occurrences_created"] == 0
    assert _of(_occ(app_client, h, 2033), aid) == []
    assert _run_job(tid, "2032-12-01")["occurrences_created"] == 1
    assert [o["due_date"] for o in _of(_occ(app_client, h, 2033), aid)] == ["2033-03-10"]
    assert _run_job(tid, "2032-12-02")["occurrences_created"] == 0          # idempotent
    assert _run_job(tid, "2033-12-31")["occurrences_created"] == 1          # 2034
    assert 2034 in app_client.get(f"{BASE}/years", headers=h).json()["years"]


def test_job_due_soon_and_overdue_mail_once(app_client, frozen, recorder):
    tid, h = _org(app_client)
    email = f"cal-owner-{uuid.uuid4().hex[:8]}@example.com"
    pid = _person(tid, "Mail Owner", email)
    soon = _act(app_client, h, title="Soon drill", activity_type="DR drill", owner_person_id=pid,
                start_date="2031-06-20")
    _act(app_client, h, title="Late VAPT", owner_person_id=pid, start_date="2031-06-10")
    _act(app_client, h, title="Far review", owner_person_id=pid, start_date="2031-07-30")
    _act(app_client, h, title="Unowned", start_date="2031-06-16")
    done = _act(app_client, h, title="Done one", owner_person_id=pid, start_date="2031-06-01")
    _set_status(app_client, h, _of(_occ(app_client, h), done)[0]["id"], "DONE")

    from api.domain import email_outbox
    r = _run_job(tid, TODAY)
    assert (r["due_soon_notified"], r["overdue_notified"]) == (1, 1)
    email_outbox.dispatch_pending()
    mine = sorted(m.subject for m in recorder.sent if m.to == email)
    assert mine == ["Due 2031-06-20: Soon drill", "Overdue: Late VAPT"]
    assert "/tasks?tab=annual&year=2031" in next(m.body for m in recorder.sent if m.to == email)

    r = _run_job(tid, TODAY)
    assert (r["due_soon_notified"], r["overdue_notified"]) == (0, 0)
    email_outbox.dispatch_pending()
    assert len([m for m in recorder.sent if m.to == email]) == 2

    # rescheduling re-arms the reminder for the new date
    oid = _of(_occ(app_client, h), soon)[0]["id"]
    assert app_client.patch(f"{BASE}/occurrences/{oid}", headers=h,
                            json={"due_date": "2031-06-18"}).status_code == 200
    assert _run_job(tid, TODAY)["due_soon_notified"] == 1
    email_outbox.dispatch_pending()
    assert "Due 2031-06-18: Soon drill" in [m.subject for m in recorder.sent if m.to == email]
    # the due-soon item, once its date passes, gets its one overdue mail too
    assert _run_job(tid, "2031-06-19")["overdue_notified"] == 1
    assert _run_job(tid, "2031-06-20")["overdue_notified"] == 0


def test_job_marks_reminders_even_with_mail_off(app_client, frozen, monkeypatch):
    monkeypatch.setattr("api.core.config.settings.smtp_host", "")
    tid, h = _org(app_client)
    aid = _act(app_client, h, owner_person_id=_person(tid), start_date="2031-06-01")
    assert _run_job(tid, TODAY)["overdue_notified"] == 1
    with _owner().connect() as c:
        assert c.execute(sqltext("SELECT count(*) FROM email_deliveries WHERE tenant_id=:t"),
                         {"t": tid}).scalar() == 0
        assert c.execute(sqltext("SELECT overdue_notified_at FROM calendar_occurrences "
                                 "WHERE activity_id=:a"), {"a": aid}).scalar()


def test_jobs_register_with_the_scheduler():
    from api.jobs import compliance_calendar as job, register_all

    class FakeScheduler:
        def __init__(self):
            self.jobs = []

        def add_job(self, func, **kw):
            self.jobs.append((func, kw))

    s = FakeScheduler()
    assert register_all(s) >= 1
    func, kw = next((f, k) for f, k in s.jobs if f is job.run_daily)
    assert kw["trigger"] == "cron" and kw["id"] == "compliance_calendar.run_daily"


def test_run_daily_walks_every_tenant(app_client, frozen):
    from api.jobs import compliance_calendar as job
    tid, h = _org(app_client)
    aid = _act(app_client, h, frequency="YEARLY", interval_count=1, start_date="2031-03-10")
    job.run_daily("2032-12-05")
    assert [o["due_date"] for o in _of(_occ(app_client, h, 2033), aid)] == ["2033-03-10"]

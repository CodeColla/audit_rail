"""#26 — email delivery for task reminders and approval requests.

Needs the app_client fixture (a test database). Each test installs a RecordingAdapter, so
nothing leaves the process, and asserts on the messages addressed to its own unique recipient,
because other tests in the session share the database and may queue mail of their own.
"""

import datetime as dt
import uuid

import pytest
from sqlalchemy import text as sqltext

from api.core import mailer
from api.domain import email_outbox, tasks_engine
from tests.conftest import token


@pytest.fixture
def recorder():
    rec = mailer.RecordingAdapter()
    mailer.set_adapter(rec)
    yield rec
    mailer.set_adapter(None)


def _engine():
    from api.core.database import owner_engine as engine
    return engine


def _tid():
    with _engine().connect() as c:
        return c.execute(sqltext("SELECT id FROM tenants WHERE slug='kiam'")).scalar()


def _unique_email(prefix):
    return f"{prefix}-{uuid.uuid4().hex[:8]}@kiam.example"


def _person_with_email(email):
    pid = str(uuid.uuid4())
    with _engine().begin() as c:
        c.execute(sqltext("INSERT INTO people (id,tenant_id,full_name,email) VALUES (:i,:t,:n,:e)"),
                  {"i": pid, "t": _tid(), "n": "Assignee", "e": email})
    return pid


def _task_with_run(*, assignee_person_id=None, assignee_member_id=None, due_offset_days,
                   status="active"):
    """A task with one pending run due `due_offset_days` from today (negative = past)."""
    tid = _tid()
    task_id, run_id = str(uuid.uuid4()), str(uuid.uuid4())
    due = (dt.date.today() + dt.timedelta(days=due_offset_days)).isoformat() + "T00:00:00Z"
    with _engine().begin() as c:
        c.execute(sqltext(
            "INSERT INTO tasks (id,tenant_id,title,status,assignee_person_id,assignee_member_id,"
            "created_at) VALUES (:i,:t,:ti,:s,:p,:m,'2026-07-16T00:00:00Z')"),
            {"i": task_id, "t": tid, "ti": f"Review {task_id[:6]}", "s": status,
             "p": assignee_person_id, "m": assignee_member_id})
        c.execute(sqltext(
            "INSERT INTO task_runs (id,tenant_id,task_id,due_at,status) "
            "VALUES (:i,:t,:k,:d,'pending')"),
            {"i": run_id, "t": tid, "k": task_id, "d": due})
    return task_id, run_id


def _sent_to(recorder, address):
    return [m for m in recorder.sent if m.to == address]


def _run_status(run_id):
    with _engine().connect() as c:
        return c.execute(sqltext("SELECT status FROM task_runs WHERE id=:i"),
                         {"i": run_id}).scalar()


def test_overdue_task_emails_assignee_and_keeps_in_app_notification(app_client, recorder):
    email = _unique_email("overdue")
    pid = _person_with_email(email)
    task_id, run_id = _task_with_run(assignee_person_id=pid, due_offset_days=-2)

    with _engine().begin() as c:
        tasks_engine.mark_overdue(c)
    email_outbox.dispatch_pending()

    assert _run_status(run_id) == "overdue"
    mails = _sent_to(recorder, email)
    assert len(mails) == 1
    assert mails[0].subject.startswith("Overdue:")


def test_assignee_member_email_comes_from_the_login(app_client, recorder):
    """A member-assigned task mails the member's login address and writes the in-app row."""
    with _engine().connect() as c:
        member_id, user_email = c.execute(sqltext(
            "SELECT m.id, u.email FROM tenant_members m JOIN users u ON u.id = m.user_id "
            "WHERE u.email = 'member@kiam.example'")).first()
    task_id, run_id = _task_with_run(assignee_member_id=member_id, due_offset_days=-1)

    with _engine().begin() as c:
        tasks_engine.mark_overdue(c)
    email_outbox.dispatch_pending()

    assert len(_sent_to(recorder, user_email)) >= 1
    with _engine().connect() as c:
        n = c.execute(sqltext("SELECT count(*) FROM notifications WHERE entity_id=:e "
                              "AND type='task_overdue'"), {"e": task_id}).scalar()
    assert n == 1


def test_due_soon_reminder_is_sent_once_across_passes(app_client, recorder):
    email = _unique_email("soon")
    pid = _person_with_email(email)
    _task_with_run(assignee_person_id=pid, due_offset_days=2)

    with _engine().begin() as c:
        tasks_engine.queue_due_soon(c)
    email_outbox.dispatch_pending()
    with _engine().begin() as c:          # a second scheduler tick inside the window
        tasks_engine.queue_due_soon(c)
    email_outbox.dispatch_pending()

    mails = _sent_to(recorder, email)
    assert len(mails) == 1
    assert mails[0].subject.startswith("Due ")


def test_run_outside_the_window_gets_no_reminder(app_client, recorder):
    email = _unique_email("far")
    pid = _person_with_email(email)
    _task_with_run(assignee_person_id=pid, due_offset_days=10)

    with _engine().begin() as c:
        tasks_engine.queue_due_soon(c)
    email_outbox.dispatch_pending()

    assert _sent_to(recorder, email) == []


def test_paused_task_gets_no_reminder(app_client, recorder):
    email = _unique_email("paused")
    pid = _person_with_email(email)
    _task_with_run(assignee_person_id=pid, due_offset_days=1, status="paused")

    with _engine().begin() as c:
        tasks_engine.queue_due_soon(c)
    email_outbox.dispatch_pending()

    assert _sent_to(recorder, email) == []


def test_mail_disabled_writes_no_rows_and_the_engine_still_works(app_client, monkeypatch):
    mailer.set_adapter(None)
    monkeypatch.setattr("api.core.config.settings.smtp_host", "")
    email = _unique_email("off")
    pid = _person_with_email(email)
    task_id, run_id = _task_with_run(assignee_person_id=pid, due_offset_days=-1)

    with _engine().begin() as c:
        flipped = tasks_engine.mark_overdue(c)
    assert flipped >= 1
    assert _run_status(run_id) == "overdue"
    with _engine().connect() as c:
        rows = c.execute(sqltext("SELECT count(*) FROM email_deliveries WHERE recipient=:r"),
                         {"r": email}).scalar()
    assert rows == 0


def test_provider_error_is_recorded_and_does_not_fail_the_engine(app_client):
    failing = mailer.RecordingAdapter(fail_with=RuntimeError("smtp unreachable"))
    mailer.set_adapter(failing)
    try:
        email = _unique_email("down")
        pid = _person_with_email(email)
        task_id, run_id = _task_with_run(assignee_person_id=pid, due_offset_days=-1)

        with _engine().begin() as c:
            assert tasks_engine.mark_overdue(c) >= 1   # the action itself succeeds
        assert email_outbox.dispatch_pending() == 0
        assert _run_status(run_id) == "overdue"
        with _engine().connect() as c:
            status, error = c.execute(sqltext(
                "SELECT status, error FROM email_deliveries WHERE recipient=:r"),
                {"r": email}).first()
        assert status == "failed"
        assert "smtp unreachable" in error
    finally:
        mailer.set_adapter(None)


def test_approval_submit_emails_each_approver_once(app_client, recorder):
    from tests.test_documents import _new_doc

    h = {"Authorization": f"Bearer {token(app_client, 'admin@kiam.example', 'secret1')}"}
    approver_emails = [_unique_email("appr") for _ in range(2)]
    approvers = [_person_with_email(e) for e in approver_emails]
    owner = _person_with_email(_unique_email("owner"))
    doc_id, ver_id = _new_doc(app_client, h, owner)

    r = app_client.post(f"/api/documents/{doc_id}/versions/{ver_id}/submit", headers=h,
                        json={"threshold_required": 1, "approver_person_ids": approvers})
    assert r.status_code == 201, r.text

    for e in approver_emails:
        mails = _sent_to(recorder, e)
        assert len(mails) == 1, e
        assert f"/documents/{doc_id}" in mails[0].body
        assert "Information Security Policy" in mails[0].subject


def test_approval_mail_skipped_when_mail_disabled(app_client, monkeypatch):
    from tests.test_documents import _new_doc

    mailer.set_adapter(None)
    monkeypatch.setattr("api.core.config.settings.smtp_host", "")
    h = {"Authorization": f"Bearer {token(app_client, 'admin@kiam.example', 'secret1')}"}
    email = _unique_email("nomail")
    approver = _person_with_email(email)
    owner = _person_with_email(_unique_email("owner2"))
    doc_id, ver_id = _new_doc(app_client, h, owner)

    r = app_client.post(f"/api/documents/{doc_id}/versions/{ver_id}/submit", headers=h,
                        json={"threshold_required": 1, "approver_person_ids": [approver]})
    assert r.status_code == 201, r.text
    with _engine().connect() as c:
        rows = c.execute(sqltext("SELECT count(*) FROM email_deliveries WHERE recipient=:r"),
                         {"r": email}).scalar()
    assert rows == 0

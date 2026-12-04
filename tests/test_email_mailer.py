"""#26 — mail transport and message templates. No database: these run without Postgres.

The DB-backed behaviour (outbox rows, dedupe, reminders, approval mail) lives in
tests/test_email_reminders.py.
"""

import smtplib

import pytest

from api.core import mailer
from api.core.config import settings
from api.domain import email_templates


@pytest.fixture
def no_adapter():
    mailer.set_adapter(None)
    yield
    mailer.set_adapter(None)


def test_mail_is_disabled_without_smtp_host_or_adapter(no_adapter, monkeypatch):
    monkeypatch.setattr(settings, "smtp_host", "")
    assert mailer.is_configured() is False


def test_installed_adapter_counts_as_configured(no_adapter, monkeypatch):
    monkeypatch.setattr(settings, "smtp_host", "")
    mailer.set_adapter(mailer.RecordingAdapter())
    assert mailer.is_configured() is True


def test_smtp_host_alone_counts_as_configured(no_adapter, monkeypatch):
    monkeypatch.setattr(settings, "smtp_host", "smtp.example.test")
    assert mailer.is_configured() is True


def test_default_sender_is_the_shared_hello_address():
    assert settings.mail_from == "hello@srassociates.co"


def test_smtp_adapter_builds_the_message_and_uses_starttls_and_login(monkeypatch):
    calls = {}

    class FakeSMTP:
        def __init__(self, host, port, timeout):
            calls["conn"] = (host, port, timeout)

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def starttls(self, context):
            calls["starttls"] = True

        def login(self, user, pw):
            calls["login"] = (user, pw)

        def send_message(self, msg):
            calls["msg"] = msg

    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    adapter = mailer.SmtpAdapter(host="smtp.example.test", port=587, username="u",
                                 password="p", starttls=True, timeout=5,
                                 sender="hello@srassociates.co")
    adapter.send(mailer.OutgoingMail(to="a@kiam.example", subject="Hi", body="Body text"))

    assert calls["conn"] == ("smtp.example.test", 587, 5)
    assert calls["starttls"] is True
    assert calls["login"] == ("u", "p")
    msg = calls["msg"]
    assert msg["From"] == "hello@srassociates.co"
    assert msg["To"] == "a@kiam.example"
    assert msg["Subject"] == "Hi"
    assert "Body text" in msg.get_content()


def test_templates_name_the_thing_and_link_back(monkeypatch):
    monkeypatch.setattr(settings, "public_base_url", "https://audit.example.test/")

    subj, body = email_templates.task_overdue("Quarterly access review", "2026-11-01")
    assert subj == "Overdue: Quarterly access review"
    assert "2026-11-01" in body and "https://audit.example.test/tasks" in body

    subj, body = email_templates.task_due_soon("Quarterly access review", "2026-11-03")
    assert subj == "Due 2026-11-03: Quarterly access review"

    subj, body = email_templates.approval_request("ISMS Policy", "2.1", "doc-123")
    assert subj == "Approval requested: ISMS Policy v2.1"
    assert "https://audit.example.test/documents/doc-123" in body

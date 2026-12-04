"""Outbound mail transport (#26).

Only this module knows how a message leaves the process. Callers never import smtplib:
they enqueue through api/domain/email_outbox.py, and the dispatcher hands each message to
`get_adapter().send()`. Tests swap the transport with `set_adapter(RecordingAdapter())`, so
pytest never needs a mail server.
"""

from __future__ import annotations

import smtplib
import ssl
from dataclasses import dataclass, field
from email.message import EmailMessage
from typing import Protocol

from api.core.config import settings


@dataclass(frozen=True)
class OutgoingMail:
    to: str
    subject: str
    body: str


class MailAdapter(Protocol):
    def send(self, mail: OutgoingMail) -> None: ...


class SmtpAdapter:
    """Plain SMTP with optional STARTTLS. Raises on any failure; the dispatcher records it."""

    def __init__(self, host: str, port: int, username: str, password: str,
                 starttls: bool, timeout: float, sender: str) -> None:
        self._host, self._port = host, port
        self._username, self._password = username, password
        self._starttls, self._timeout = starttls, timeout
        self._sender = sender

    def send(self, mail: OutgoingMail) -> None:
        msg = EmailMessage()
        msg["From"] = self._sender
        msg["To"] = mail.to
        msg["Subject"] = mail.subject
        msg.set_content(mail.body)
        with smtplib.SMTP(self._host, self._port, timeout=self._timeout) as smtp:
            if self._starttls:
                smtp.starttls(context=ssl.create_default_context())
            if self._username:
                smtp.login(self._username, self._password)
            smtp.send_message(msg)


@dataclass
class RecordingAdapter:
    """In-memory transport for tests. `sent` is the outbox a test asserts against."""

    sent: list[OutgoingMail] = field(default_factory=list)
    fail_with: Exception | None = None

    def send(self, mail: OutgoingMail) -> None:
        if self.fail_with is not None:
            raise self.fail_with
        self.sent.append(mail)


_override: MailAdapter | None = None


def set_adapter(adapter: MailAdapter | None) -> None:
    """Install a transport for the rest of the process; None restores the SMTP default."""
    global _override
    _override = adapter


def is_configured() -> bool:
    # An installed adapter counts as configured: that is how tests exercise the enabled path
    # without an SMTP host in the environment.
    return _override is not None or bool(settings.smtp_host)


def get_adapter() -> MailAdapter:
    if _override is not None:
        return _override
    return SmtpAdapter(
        host=settings.smtp_host, port=settings.smtp_port,
        username=settings.smtp_username, password=settings.smtp_password,
        starttls=settings.smtp_starttls, timeout=settings.smtp_timeout_seconds,
        sender=settings.mail_from,
    )

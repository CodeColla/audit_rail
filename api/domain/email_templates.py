"""Plain-text bodies for the mail the app sends (#26). Short on purpose: each one names the
thing, says what to do, and links back into the web UI."""

from __future__ import annotations

from api.core.config import settings


def _link(path: str) -> str:
    return f"{settings.public_base_url.rstrip('/')}{path}"


def task_due_soon(task_title: str, due_on: str) -> tuple[str, str]:
    subject = f"Due {due_on}: {task_title}"
    body = (
        f"A task assigned to you is due on {due_on}:\n\n"
        f"  {task_title}\n\n"
        f"Open it here: {_link('/tasks')}\n"
    )
    return subject, body


def task_overdue(task_title: str, due_on: str) -> tuple[str, str]:
    subject = f"Overdue: {task_title}"
    body = (
        f"A task assigned to you was due on {due_on} and is now overdue:\n\n"
        f"  {task_title}\n\n"
        f"Open it here: {_link('/tasks')}\n"
    )
    return subject, body


def approval_request(document_title: str, version_label: str, document_id: str) -> tuple[str, str]:
    subject = f"Approval requested: {document_title} v{version_label}"
    body = (
        f"You have been asked to approve version {version_label} of:\n\n"
        f"  {document_title}\n\n"
        f"Review and decide here: {_link(f'/documents/{document_id}')}\n"
    )
    return subject, body


# #31 — training reminders. Mail stays off while SMTP_HOST is empty; these only render text.

def training_assigned(training_title: str, due_on: str | None) -> tuple[str, str]:
    subject = f"Training assigned: {training_title}"
    due = f" by {due_on}" if due_on else ""
    body = (
        f"You have been asked to complete this training{due}:\n\n"
        f"  {training_title}\n\n"
        f"Open it and mark it complete here: {_link('/training?tab=mine')}\n"
    )
    return subject, body


def training_due_soon(training_title: str, due_on: str) -> tuple[str, str]:
    subject = f"Training due {due_on}: {training_title}"
    body = (
        f"A training assigned to you is due on {due_on}:\n\n"
        f"  {training_title}\n\n"
        f"Open it here: {_link('/training?tab=mine')}\n"
    )
    return subject, body


def training_overdue(training_title: str, due_on: str) -> tuple[str, str]:
    subject = f"Training overdue: {training_title}"
    body = (
        f"A training assigned to you was due on {due_on} and is now overdue:\n\n"
        f"  {training_title}\n\n"
        f"Open it here: {_link('/training?tab=mine')}\n"
    )
    return subject, body


def access_review_started(campaign_name: str, due_on: str | None, campaign_id: str,
                          entry_count: int) -> tuple[str, str]:
    subject = f"Access review started: {campaign_name}"
    due = f" It is due on {due_on}." if due_on else ""
    body = (
        f"An access review you can decide has started:\n\n"
        f"  {campaign_name}\n\n"
        f"{entry_count} account(s) are waiting for a keep or revoke decision.{due}\n\n"
        f"Review them here: {_link(f'/access-reviews/{campaign_id}')}\n"
    )
    return subject, body


def access_review_reminder(campaign_name: str, due_on: str, campaign_id: str,
                           pending: int) -> tuple[str, str]:
    subject = f"Reminder: {pending} account(s) to review in {campaign_name}"
    body = (
        f"The access review below is due on {due_on} and still has {pending} account(s) "
        f"without a decision:\n\n"
        f"  {campaign_name}\n\n"
        f"Decide them here: {_link(f'/access-reviews/{campaign_id}')}\n"
    )
    return subject, body

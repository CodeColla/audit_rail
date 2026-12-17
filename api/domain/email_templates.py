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


def trust_nda_link(org_name: str, document_title: str, sign_path: str) -> tuple[str, str]:
    """#33: the requester's NDA signing link. Sent to the address they typed on the trust page,
    which is the only identity check a login-less request has."""
    subject = f"{org_name}: sign the NDA to request {document_title}"
    body = (
        f"You asked {org_name} for access to:\n\n"
        f"  {document_title}\n\n"
        f"{org_name} asks you to sign its NDA first. Read and sign it here:\n"
        f"  {_link(sign_path)}\n\n"
        f"After you sign, the team reviews your request. If you did not ask for this, ignore "
        f"this message.\n"
    )
    return subject, body


def trust_access_granted(org_name: str, document_title: str, access_path: str,
                         expires_on: str | None) -> tuple[str, str]:
    """#33: the private access link, sent once staff grant the request."""
    subject = f"{org_name}: access granted to {document_title}"
    until = f"until {expires_on}" if expires_on else "until the team withdraws it"
    body = (
        f"{org_name} has granted you access to:\n\n"
        f"  {document_title}\n\n"
        f"Download it here ({until}):\n"
        f"  {_link(access_path)}\n\n"
        f"This link is personal to you. Please do not forward it.\n"
    )
    return subject, body

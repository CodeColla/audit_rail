"""#35 — vendor assessments: tiering, the vendor link, snapshots, uploads, submit and decide.

Shared by the staff router (api/routers/vendor_assessments.py), the public vendor router
(api/routers/vendor_public.py) and the reassessment job. Every function takes the caller's
connection and tenant id and filters on tenant_id itself, on top of RLS.

The outcome of a review is written into the EXISTING third_party_assessments row (decide), so
the dashboard's expiring-assessments list and v_work_queue's vendor_assessment_expiring branch
see questionnaire-backed reviews exactly like hand-recorded ones.
"""

from __future__ import annotations

import hashlib
import io
import ipaddress
import re
import secrets
import uuid
import zipfile

from sqlalchemy import func, insert, select, update
from sqlalchemy.exc import IntegrityError

from api.core import storage, webhooks
from api.core.config import settings
from api.core.database import t
from api.core.util import add_days, add_months, now_iso, now_plus_days, today_iso
from api.domain import vendor_scoring

# ── tiers ───────────────────────────────────────────────────────────────────────────────

TIER_MONTHS = {1: 12, 2: 24, 3: 36}
_HIGH = {"HIGH", "CRITICAL"}


def compute_tier(criticality: str | None, data_sensitivity: str | None,
                 business_impact: str | None) -> int:
    """Tier 1 = high or critical criticality / impact, or high data sensitivity; Tier 2 = any
    of them medium; Tier 3 = the rest (decision §8-4)."""
    if criticality in _HIGH or business_impact in _HIGH or data_sensitivity == "HIGH":
        return 1
    if "MEDIUM" in (criticality, business_impact, data_sensitivity):
        return 2
    return 3


def latest_ratings(conn, tenant_id: str, tp_id: str) -> dict:
    """The most recent assessment's sensitivity / impact, whichever rows carry them."""
    asm = t("third_party_assessments")
    row = conn.execute(select(asm.c.data_sensitivity, asm.c.business_impact).where(
        asm.c.tenant_id == tenant_id, asm.c.third_party_id == tp_id,
        (asm.c.data_sensitivity.isnot(None)) | (asm.c.business_impact.isnot(None)))
        .order_by(asm.c.assessed_at.desc().nullslast(), asm.c.created_at.desc())
        .limit(1)).mappings().first()
    return dict(row) if row else {"data_sensitivity": None, "business_impact": None}


def profile_for(conn, tenant_id: str, tp: dict, ratings: dict | None = None,
                profile: dict | None | bool = False) -> dict:
    """Computed tier, any override, and the effective tier, cadence and default template."""
    if ratings is None:
        ratings = latest_ratings(conn, tenant_id, tp["id"])
    if profile is False:
        vp = t("vendor_profiles")
        row = conn.execute(select(vp).where(vp.c.tenant_id == tenant_id,
                                            vp.c.third_party_id == tp["id"])).mappings().first()
        profile = dict(row) if row else None
    computed = compute_tier(tp.get("criticality"), ratings.get("data_sensitivity"),
                            ratings.get("business_impact"))
    override = (profile or {}).get("tier_override")
    tier = override or computed
    months = (profile or {}).get("reassess_months_override") or TIER_MONTHS[tier]
    return {"computed_tier": computed, "tier_override": override,
            "override_reason": (profile or {}).get("override_reason"), "tier": tier,
            "reassess_months": months,
            "reassess_months_override": (profile or {}).get("reassess_months_override"),
            "default_template_id": (profile or {}).get("default_template_id"),
            "data_sensitivity": ratings.get("data_sensitivity"),
            "business_impact": ratings.get("business_impact")}


# ── the vendor link ─────────────────────────────────────────────────────────────────────

_TENANT_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")
DEFAULT_LINK_DAYS = 30
MAX_LINK_DAYS = 90


def new_token() -> str:
    return secrets.token_urlsafe(32)


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def parse_ref(ref: str) -> tuple[str, str] | None:
    """`<tenant uuid>.<43-char token>` → its parts, or None for anything malformed."""
    tenant_id, sep, token = (ref or "").partition(".")
    if not sep or not _TENANT_RE.match(tenant_id) or not _TOKEN_RE.match(token):
        return None
    return tenant_id, token


def vendor_link(tenant_id: str, token: str) -> str:
    return f"{(settings.public_base_url or '').strip().rstrip('/')}/vendor/{tenant_id}.{token}"


def link_state(q: dict, now: str | None = None) -> str:
    """none | live | expired | revoked | used — never the token itself."""
    now = now or now_iso()
    if not q.get("token_hash"):
        return "none"
    if q["status"] in ("SUBMITTED", "REVIEWED"):
        return "used"
    if q.get("token_revoked_at") or q["status"] == "CANCELLED":
        return "revoked"
    if q.get("expires_at") and q["expires_at"] <= now:
        return "expired"
    return "live" if q["status"] == "SENT" else "none"


def attestation_text(vendor_name: str, org_name: str) -> str:
    return (f"I confirm that I am authorised to answer for {vendor_name}, and that these answers "
            f"are accurate and complete to the best of my knowledge. I understand that "
            f"{org_name} will rely on them to assess {vendor_name}.")


def issue_token(conn, tenant_id: str, q: dict, days: int, *, vendor_name: str,
                org_name: str, email_on: bool) -> tuple[str, str, str]:
    """Issue (or rotate) the link: the old one dies at once. Returns (token, expires, delivery)."""
    vq = t("vendor_questionnaires")
    token = new_token()
    now = now_iso()
    expires = now_plus_days(days)
    delivery = "EMAIL" if (email_on and q.get("respondent_email")) else "COPY_LINK"
    conn.execute(update(vq).where(vq.c.id == q["id"], vq.c.tenant_id == tenant_id).values(
        status="SENT", token_hash=token_hash(token), token_issued_at=now, expires_at=expires,
        token_revoked_at=None, send_count=vq.c.send_count + 1, delivery=delivery,
        attestation_text=q.get("attestation_text") or attestation_text(vendor_name, org_name),
        submitted_at=None, submitted_ip=None))
    return token, expires, delivery


# ── snapshot ────────────────────────────────────────────────────────────────────────────

SNAPSHOT_COLS = ("section", "number", "text", "guidance", "response_scale", "fail_values",
                 "weight", "is_critical", "evidence_requested", "control_id", "sort_order")


def snapshot_answers(conn, tenant_id: str, questionnaire_id: str, template_id: str) -> int:
    ti, ans = t("vendor_questionnaire_template_items"), t("vendor_questionnaire_answers")
    items = conn.execute(select(ti).where(ti.c.tenant_id == tenant_id, ti.c.template_id == template_id)
                         .order_by(ti.c.sort_order, ti.c.number, ti.c.id)).mappings().all()
    for i, it in enumerate(items):
        conn.execute(insert(ans).values(
            id=str(uuid.uuid4()), tenant_id=tenant_id, questionnaire_id=questionnaire_id,
            template_item_id=it["id"], **{c: it[c] for c in SNAPSHOT_COLS if c != "sort_order"},
            sort_order=i))
    return len(items)


# ── uploads ─────────────────────────────────────────────────────────────────────────────

MAX_FILE_BYTES = 10 * 1024 * 1024
MAX_FILES_PER_QUESTIONNAIRE = 20
ALLOWED = {
    "pdf": "application/pdf", "png": "image/png", "jpg": "image/jpeg", "jpeg": "image/jpeg",
    "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "csv": "text/csv", "txt": "text/plain",
}


def sniff(data: bytes, filename: str) -> str:
    """The canonical MIME type for an allowed upload whose bytes match its extension, else a
    ValueError saying why. The browser's Content-Type is never trusted."""
    name = (filename or "").strip()
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    if ext not in ALLOWED:
        raise ValueError("only PDF, PNG, JPG, DOCX, XLSX, CSV and TXT files can be attached")
    if not data:
        raise ValueError("the file is empty")
    if len(data) > MAX_FILE_BYTES:
        raise ValueError("a file can be at most 10 MB")
    ok = False
    if ext == "pdf":
        ok = data.startswith(b"%PDF-")
    elif ext == "png":
        ok = data.startswith(b"\x89PNG\r\n\x1a\n")
    elif ext in ("jpg", "jpeg"):
        ok = data.startswith(b"\xff\xd8\xff")
    elif ext in ("docx", "xlsx"):
        marker = "word/document.xml" if ext == "docx" else "xl/workbook.xml"
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                ok = marker in z.namelist()
        except zipfile.BadZipFile:
            ok = False
    else:
        if b"\x00" not in data:
            try:
                data.decode("utf-8-sig")
                ok = True
            except UnicodeDecodeError:
                ok = False
    if not ok:
        raise ValueError(f"the file's contents do not match its .{ext} extension")
    return ALLOWED[ext]


def safe_name(filename: str) -> str:
    name = re.sub(r"[\x00-\x1f\"\\/]", "_", (filename or "upload").strip())[-200:]
    return name or "upload"


def store_file(conn, tenant_id: str, questionnaire_id: str, data: bytes, filename: str, *,
               uploaded_by: str, answer_id: str | None = None,
               member_id: str | None = None) -> dict:
    """Validate, save to the vault as a VENDOR_UPLOAD files row, and link it."""
    mime = sniff(data, filename)
    vqf, ans = t("vendor_questionnaire_files"), t("vendor_questionnaire_answers")
    count = conn.execute(select(func.count()).select_from(vqf).where(
        vqf.c.tenant_id == tenant_id, vqf.c.questionnaire_id == questionnaire_id)).scalar()
    if count >= MAX_FILES_PER_QUESTIONNAIRE:
        raise ValueError(f"at most {MAX_FILES_PER_QUESTIONNAIRE} files can be attached")
    if answer_id and conn.execute(select(ans.c.id).where(
            ans.c.id == answer_id, ans.c.tenant_id == tenant_id,
            ans.c.questionnaire_id == questionnaire_id)).first() is None:
        raise LookupError("that question is not part of this questionnaire")
    name = safe_name(filename)
    key, sha, size = storage.save(tenant_id, data, name)
    file_id, link_id, now = str(uuid.uuid4()), str(uuid.uuid4()), now_iso()
    conn.execute(insert(t("files")).values(
        id=file_id, tenant_id=tenant_id, storage_key=key, original_name=name, mime_type=mime,
        size_bytes=size, sha256=sha, purpose="VENDOR_UPLOAD", uploaded_by_member_id=member_id,
        created_at=now))
    conn.execute(insert(vqf).values(id=link_id, tenant_id=tenant_id,
                                    questionnaire_id=questionnaire_id, answer_id=answer_id,
                                    file_id=file_id, uploaded_by=uploaded_by, created_at=now))
    return {"id": link_id, "file_id": file_id, "name": name, "size": size, "sha256": sha,
            "mime_type": mime}


def list_files(conn, tenant_id: str, questionnaire_id: str) -> list[dict]:
    vqf, files = t("vendor_questionnaire_files"), t("files")
    return [dict(r) for r in conn.execute(
        select(vqf.c.id, vqf.c.answer_id, vqf.c.uploaded_by, vqf.c.evidence_id, vqf.c.created_at,
               files.c.original_name.label("name"), files.c.size_bytes.label("size"),
               files.c.mime_type)
        .join(files, (files.c.id == vqf.c.file_id) & (files.c.tenant_id == vqf.c.tenant_id))
        .where(vqf.c.tenant_id == tenant_id, vqf.c.questionnaire_id == questionnaire_id,
               files.c.purpose == "VENDOR_UPLOAD")
        .order_by(vqf.c.created_at, vqf.c.id)).mappings()]


def safe_ip(ip: str | None) -> str | None:
    try:
        return str(ipaddress.ip_address(ip)) if ip else None
    except ValueError:
        return None


# ── people to tell ──────────────────────────────────────────────────────────────────────

def recipient(conn, tenant_id: str, person_id: str | None) -> tuple[str | None, str | None]:
    """(user id for the bell, email for the outbox): the person's own login, else the Super
    Admin, because notifications.user_id is NOT NULL and an alert nobody sees is worthless."""
    ppl, users = t("people"), t("users")
    person = None
    if person_id:
        person = conn.execute(select(ppl.c.user_id, ppl.c.email).where(
            ppl.c.id == person_id, ppl.c.tenant_id == tenant_id)).mappings().first()
    user_id = person["user_id"] if person else None
    if not user_id:
        user_id = conn.execute(select(t("tenants").c.super_admin_user_id).where(
            t("tenants").c.id == tenant_id)).scalar()
    email = person["email"] if person else None
    if not email and user_id:
        email = conn.execute(select(users.c.email).where(users.c.id == user_id)).scalar()
    return user_id, email


def notify(conn, tenant_id: str, user_ids: list[str | None], *, type_: str, title: str,
           body: str, entity_type: str, entity_id: str) -> int:
    sent = 0
    now = now_iso()
    for uid in dict.fromkeys(u for u in user_ids if u):
        conn.execute(insert(t("notifications")).values(
            id=str(uuid.uuid4()), tenant_id=tenant_id, user_id=uid, type=type_,
            title=title[:300], body=body, entity_type=entity_type, entity_id=entity_id,
            created_at=now))
        sent += 1
    return sent


# ── submit ──────────────────────────────────────────────────────────────────────────────

def unanswered_numbers(conn, tenant_id: str, questionnaire_id: str) -> list[str]:
    ans = t("vendor_questionnaire_answers")
    rows = conn.execute(select(ans.c.number, ans.c.sort_order).where(
        ans.c.tenant_id == tenant_id, ans.c.questionnaire_id == questionnaire_id,
        ans.c.value.is_(None)).order_by(ans.c.sort_order)).all()
    return [r.number or f"#{r.sort_order + 1}" for r in rows]


def submit(conn, tenant_id: str, questionnaire_id: str, *, submitter_name: str,
           submitter_email: str | None, ip: str | None) -> bool:
    """SENT → SUBMITTED in one guarded UPDATE, so of two concurrent submits exactly one wins:
    the second waits on the row lock, then re-checks the WHERE and matches nothing."""
    vq = t("vendor_questionnaires")
    now = now_iso()
    won = conn.execute(update(vq).where(
        vq.c.id == questionnaire_id, vq.c.tenant_id == tenant_id, vq.c.status == "SENT",
        vq.c.token_revoked_at.is_(None), vq.c.expires_at > now,
    ).values(status="SUBMITTED", submitted_at=now, submitted_ip=safe_ip(ip),
             submitter_name=submitter_name[:200], submitter_email=(submitter_email or None))
        .returning(vq.c.id)).scalar()
    return won is not None


def after_submit(conn, tenant_id: str, q: dict, vendor: dict) -> None:
    """The bell for the questionnaire's creator and the vendor's security owner, and the webhook."""
    owner_uid, _email = recipient(conn, tenant_id, vendor.get("security_owner_person_id"))
    notify(conn, tenant_id, [q.get("created_by_user_id"), owner_uid],
           type_="vendor_questionnaire_submitted",
           title=f"Questionnaire submitted: {vendor['name']}",
           body=f"{vendor['name']} submitted \"{q['template_name']}\". Review the answers and "
                "record a decision.",
           entity_type="vendor_questionnaire", entity_id=q["id"])
    webhooks.emit(conn, tenant_id=tenant_id, event_type="vendor_questionnaire.submitted", data={
        "questionnaire_id": q["id"], "third_party_id": q["third_party_id"],
        "third_party_assessment_id": q["third_party_assessment_id"]})


# ── decide ──────────────────────────────────────────────────────────────────────────────

FINDING_PREFIX = "VND-"


def _next_finding_ref(conn, tenant_id: str) -> str:
    f = t("findings")
    refs = conn.execute(select(f.c.reference).where(
        f.c.tenant_id == tenant_id, f.c.reference.like(f"{FINDING_PREFIX}%"))).scalars().all()
    nums = [int(r[len(FINDING_PREFIX):]) for r in refs if r and r[len(FINDING_PREFIX):].isdigit()]
    return f"{FINDING_PREFIX}{(max(nums) + 1 if nums else 1):04d}"


def answers_of(conn, tenant_id: str, questionnaire_id: str) -> list[dict]:
    ans = t("vendor_questionnaire_answers")
    rows = conn.execute(select(ans).where(ans.c.tenant_id == tenant_id,
                                          ans.c.questionnaire_id == questionnaire_id)
                        .order_by(ans.c.sort_order, ans.c.id)).mappings().all()
    return [{**dict(r), "weight": float(r["weight"])} for r in rows]


def _label(a: dict) -> str:
    return f"{a['number']}. " if a.get("number") else ""


def open_findings(conn, tenant_id: str, q: dict, vendor: dict, failed_critical: list[dict],
                  due_days: int) -> list[dict]:
    """One org-level finding per failed critical answer; an answer that already has one
    (a reopened, re-decided questionnaire) keeps it."""
    f, link, ctl = t("findings"), t("vendor_questionnaire_findings"), t("controls")
    have = set(conn.execute(select(link.c.answer_id).where(
        link.c.tenant_id == tenant_id, link.c.questionnaire_id == q["id"])).scalars())
    out, now = [], now_iso()
    for a in failed_critical:
        if a["id"] in have:
            continue
        control_id = a.get("control_id")
        if control_id and conn.execute(select(ctl.c.id).where(
                ctl.c.id == control_id, ctl.c.tenant_id == tenant_id)).first() is None:
            control_id = None
        fid = str(uuid.uuid4())
        for attempt in range(3):
            ref = _next_finding_ref(conn, tenant_id)
            try:
                with conn.begin_nested():
                    conn.execute(insert(f).values(
                        id=fid, tenant_id=tenant_id, reference=ref,
                        title=f"Vendor {vendor['name']}: {_label(a)}{a['text']}"[:300],
                        description=(f"Critical item failed in the vendor questionnaire "
                                     f"\"{q['template_name']}\". Answer: {a.get('value') or '—'}."
                                     + (f"\nVendor comment: {a['comment']}" if a.get("comment") else "")
                                     + (f"\nReviewer note: {a['reviewer_note']}" if a.get("reviewer_note") else "")),
                        recommendation=("Agree a remediation plan and date with the vendor, track it "
                                        "here, and close the finding once the fix is verified."),
                        kind="OBSERVATION", control_id=control_id,
                        owner_person_id=vendor.get("security_owner_person_id"),
                        due_at=add_days(now[:10], due_days), status="open",
                        created_at=now, updated_at=now))
                    conn.execute(insert(link).values(tenant_id=tenant_id, questionnaire_id=q["id"],
                                                     answer_id=a["id"], finding_id=fid, created_at=now))
                out.append({"id": fid, "reference": ref, "answer_id": a["id"]})
                break
            except IntegrityError:
                if attempt == 2:
                    raise
    return out


def create_task(conn, tenant_id: str, *, title: str, description: str, assignee: str | None,
                due: str | None, tp_id: str, assessment_id: str | None, answer_id: str | None,
                kind: str) -> str:
    """A task plus its first run, as vulnerabilities.create_task does, and its vendor link."""
    tk, tr, vat = t("tasks"), t("task_runs"), t("vendor_assessment_tasks")
    task_id = str(uuid.uuid4())
    conn.execute(insert(tk).values(id=task_id, tenant_id=tenant_id, title=title[:300],
                                   description=description, assignee_person_id=assignee,
                                   next_due_at=due, status="active", created_at=now_iso()))
    if due:
        conn.execute(insert(tr).values(id=str(uuid.uuid4()), tenant_id=tenant_id, task_id=task_id,
                                       due_at=due, status="pending"))
    conn.execute(insert(vat).values(tenant_id=tenant_id, task_id=task_id, third_party_id=tp_id,
                                    third_party_assessment_id=assessment_id, answer_id=answer_id,
                                    kind=kind, created_at=now_iso()))
    return task_id


def remediation_tasks(conn, tenant_id: str, q: dict, vendor: dict, failed: list[dict],
                      due_days: int) -> list[str]:
    vat = t("vendor_assessment_tasks")
    have = set(conn.execute(select(vat.c.answer_id).where(
        vat.c.tenant_id == tenant_id, vat.c.kind == "REMEDIATION",
        vat.c.answer_id.in_([a["id"] for a in failed] or [""]))).scalars())
    due = add_days(today_iso(), due_days)
    out = []
    for a in failed:
        if a["id"] in have:
            continue
        out.append(create_task(
            conn, tenant_id, title=f"Vendor action ({vendor['name']}): {_label(a)}{a['text']}",
            description=(f"Follow up with {vendor['name']} on an item that failed their "
                         f"\"{q['template_name']}\" questionnaire (answer: {a.get('value') or '—'})."
                         + (f"\nReviewer note: {a['reviewer_note']}" if a.get("reviewer_note") else "")),
            assignee=vendor.get("security_owner_person_id"), due=due, tp_id=vendor["id"],
            assessment_id=q["third_party_assessment_id"], answer_id=a["id"], kind="REMEDIATION"))
    return out


def questionnaire_markdown(q: dict, vendor: dict, answers: list[dict], files: list[dict],
                           score: dict) -> str:
    def md(v) -> str:
        return (str(v) if v is not None else "").replace("\\", "\\\\").replace("|", "\\|") \
            .replace("\n", " ") or "—"
    lines = [f"**Vendor:** {md(vendor['name'])}  ", f"**Questionnaire:** {md(q['template_name'])}  ",
             f"**Status:** {md(q['status'])}  ",
             f"**Submitted:** {md((q.get('submitted_at') or '')[:10])} by {md(q.get('submitter_name'))}  ",
             f"**Score:** {score['score_pct']}% · suggested {md(score['suggested_outcome'])} · "
             f"{score['failed_count']} failed item(s), {score['failed_critical_count']} critical", ""]
    if q.get("attestation_text") and q.get("submitted_at"):
        lines += [f"> {md(q['attestation_text'])}", ""]
    section = object()
    for a in answers:
        if a.get("section") != section:
            section = a.get("section")
            lines += ["", f"## {md(section or 'Questions')}", "",
                      "| # | Question | Answer | Comment | Review |", "|---|---|---|---|---|"]
        flag = " (critical)" if a.get("is_critical") else ""
        lines.append(f"| {md(a.get('number'))} | {md(a['text'])}{flag} | {md(a.get('value'))} | "
                     f"{md(a.get('comment'))} | {md(a.get('review_status'))} |")
    if files:
        lines += ["", "## Attachments", ""] + [f"- {md(f['name'])} ({f['size'] or 0} bytes)" for f in files]
    return "\n".join(lines)


def file_pdf_as_evidence(conn, tenant_id: str, q: dict, vendor: dict, answers: list[dict],
                         member_id: str | None, score: dict) -> str:
    from api.rendering import branding, render
    files = list_files(conn, tenant_id, q["id"])
    lh = branding.letterhead(conn, tenant_id)
    pdf, _engine = render.render_pdf(
        title=f"Vendor questionnaire — {vendor['name']}",
        body_md=questionnaire_markdown(q, vendor, answers, files, score),
        classification="CONFIDENTIAL", version_label=today_iso(), status="FINAL",
        org=lh["org"], logo_data_uri=lh["logo_data_uri"], logo_w=lh["width"], logo_h=lh["height"])
    name = safe_name(f"vendor-questionnaire-{vendor['name']}-{today_iso()}.pdf")
    return file_as_evidence(conn, tenant_id, pdf, name, "application/pdf",
                            title=f"Vendor questionnaire — {vendor['name']} ({today_iso()})",
                            member_id=member_id)


def file_as_evidence(conn, tenant_id: str, data: bytes, name: str, mime: str | None, *,
                     title: str, member_id: str | None) -> str:
    """New GENERIC files row + FULFILLED evidence row for these bytes; returns the evidence id."""
    key, sha, size = storage.save(tenant_id, data, name)
    file_id, ev_id, now = str(uuid.uuid4()), str(uuid.uuid4()), now_iso()
    conn.execute(insert(t("files")).values(
        id=file_id, tenant_id=tenant_id, storage_key=key, original_name=name, mime_type=mime,
        size_bytes=size, sha256=sha, purpose="GENERIC", uploaded_by_member_id=member_id,
        created_at=now))
    conn.execute(insert(t("evidence")).values(
        id=ev_id, tenant_id=tenant_id, title=title[:300], evidence_type="Report", file_id=file_id,
        issued_at=today_iso(), created_by_member_id=member_id, created_at=now))
    return ev_id


def default_expiry(months: int, today: str | None = None) -> str:
    return add_months(today or today_iso(), months)

"""#30 — outbound webhooks: signature, event filter, retry, failure isolation.

The pure tests need no database. The rest use `app_client` and a real local HTTP receiver, so the
signature is checked over the wire, not just against our own helper.
"""

import datetime as _dt
import hashlib
import hmac
import json
import threading
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
from sqlalchemy import text as sqltext

from api.core import webhooks as wh
from api.core.util import now_iso
from tests.conftest import token
from tests.test_documents import _publish_v1, _setup
from tests.test_evidence import _upload
from tests.test_registers import _h, _tid
from tests.test_tasks_s9 import _task


# ───────────────────────────────────────────────────────────── pure (no database)

def test_event_catalogue_is_the_issue_scope():
    assert set(wh.EVENT_TYPES) == {
        "task.overdue", "task.completed",
        "document.submitted_for_approval", "document.approved",
        "document.published", "document.signed",
        "evidence.uploaded", "evidence.expired",
        "answer_library.approved",          # #28
        "trust_access.requested", "trust_access.granted", "trust_access.revoked",  # #33
        "soa.exported",                     # #29
        "scope_profile.updated", "soa_proposal.applied",                # 1.6.0 #86
        "training.completed", "training.overdue",   # #31
        "access_review.completed",          # #32
        "certificate.expiring",             # #68
        "vulnerability.sla_breached", "vulnerability.scan_completed",   # #69
        "control_test.failed", "control_test.drifted",                   # #37
        "rights_request.overdue", "dpia.approved",                       # #34
        "vendor_questionnaire.submitted", "vendor_assessment.reviewed",  # #35
        "access_grant.revoked",                                          # [1.6.0 #85]
    }


def test_signature_is_hmac_sha256_over_the_exact_bytes():
    body = b'{"a":1}'
    expected = "sha256=" + hmac.new(b"s3cret", body, hashlib.sha256).hexdigest()
    assert wh.sign("s3cret", body) == expected


def test_verify_rejects_a_tampered_body_or_the_wrong_secret():
    body = b'{"type":"document.published"}'
    sig = wh.sign("k", body)
    assert wh.verify("k", body, sig)
    assert not wh.verify("k", body + b" ", sig)
    assert not wh.verify("other", body, sig)
    assert not wh.verify("k", body, "")


def test_body_is_canonical_so_the_signed_bytes_are_reproducible():
    a = wh.build_body(event_id="e1", event_type="task.overdue", tenant_id="t",
                      created_at="2026-01-01T00:00:00Z", data={"b": 2, "a": 1})
    b = wh.build_body(event_id="e1", event_type="task.overdue", tenant_id="t",
                      created_at="2026-01-01T00:00:00Z", data={"a": 1, "b": 2})
    assert a == b
    assert " " not in a
    assert json.loads(a)["data"] == {"a": 1, "b": 2}


def test_retry_plan_is_three_tries_with_documented_backoff():
    assert wh.MAX_ATTEMPTS == 3
    assert wh.RETRY_DELAYS_SECONDS == (60, 300)
    assert wh.plan_after_attempt(1, ok=False) == ("RETRY", 60)
    assert wh.plan_after_attempt(2, ok=False) == ("RETRY", 300)
    assert wh.plan_after_attempt(3, ok=False) == ("FAILED", 0)


def test_success_on_any_try_is_delivered():
    assert wh.plan_after_attempt(1, ok=True) == ("DELIVERED", 0)
    assert wh.plan_after_attempt(3, ok=True) == ("DELIVERED", 0)


def test_endpoint_disables_at_five_consecutive_failed_deliveries():
    assert not wh.should_disable(4)
    assert wh.should_disable(5)


def test_add_seconds_crosses_minute_and_day_boundaries():
    assert wh._add_seconds("2026-01-01T23:59:30Z", 60) == "2026-01-02T00:00:30Z"


# ───────────────────────────────────────────────────────────── local receiver

def _hdr(headers: dict, name: str) -> str:
    """urllib re-cases outgoing header names on the wire; compare case-insensitively."""
    return {k.lower(): v for k, v in headers.items()}[name.lower()]


class _Receiver:
    """A real HTTP server on 127.0.0.1. Records each request; replies with the next queued status."""

    def __init__(self):
        self.requests: list[dict] = []
        self.replies: list[tuple[int, dict]] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802
                n = int(self.headers.get("Content-Length", 0))
                body = self.rfile.read(n)
                outer.requests.append({"headers": dict(self.headers), "body": body})
                status, extra = outer.replies.pop(0) if outer.replies else (200, {})
                self.send_response(status)
                for k, v in extra.items():
                    self.send_header(k, v)
                self.end_headers()

            def log_message(self, *args):  # keep test output quiet
                pass

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/hook"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()


@pytest.fixture
def receiver():
    r = _Receiver()
    yield r
    r.close()


# ───────────────────────────────────────────────────────────── API + DB

def _task_with_run(app_client, h):
    """A task with one open run, so there is something to complete."""
    return _task(app_client, h, next_due_at=_dt.date.today().isoformat())


def _create(app_client, h, url, events, description="test"):
    r = app_client.post("/api/webhooks", headers=h,
                        json={"url": url, "description": description, "event_types": events})
    assert r.status_code == 201, r.text
    return r.json()


def _deliveries(engine, endpoint_id):
    with engine.connect() as c:
        return [dict(r) for r in c.execute(sqltext(
            "SELECT id, event_type, status, attempts, last_error, payload "
            "FROM webhook_deliveries WHERE endpoint_id=:e ORDER BY created_at, id"),
            {"e": endpoint_id}).mappings()]


def _endpoint_row(engine, endpoint_id):
    with engine.connect() as c:
        return dict(c.execute(sqltext(
            "SELECT status, disabled_reason, consecutive_failures, signing_secret "
            "FROM webhook_endpoints WHERE id=:e"), {"e": endpoint_id}).mappings().one())


def test_secret_is_shown_once_and_never_on_later_reads(app_client):
    from api.core.database import owner_engine as engine
    h = _h(app_client)
    created = _create(app_client, h, "https://example.invalid/hook", ["task.completed"])
    secret = created["signing_secret"]
    assert len(secret) >= 32
    assert _endpoint_row(engine, created["id"])["signing_secret"] == secret

    listed = app_client.get("/api/webhooks", headers=h).json()["endpoints"]
    mine = next(e for e in listed if e["id"] == created["id"])
    assert "signing_secret" not in mine
    assert secret not in json.dumps(listed)


def test_bad_event_type_bad_url_and_empty_list_are_refused(app_client):
    h = _h(app_client)
    r = app_client.post("/api/webhooks", headers=h,
                        json={"url": "https://x.invalid/h", "event_types": ["task.nope"]})
    assert r.status_code == 400 and "task.nope" in r.json()["detail"]
    r = app_client.post("/api/webhooks", headers=h,
                        json={"url": "ftp://x.invalid/h", "event_types": ["task.completed"]})
    assert r.status_code == 400
    r = app_client.post("/api/webhooks", headers=h,
                        json={"url": "https://x.invalid/h", "event_types": []})
    assert r.status_code == 400


def test_members_without_org_rights_cannot_manage_webhooks(app_client):
    member = {"Authorization": f"Bearer {token(app_client, 'member@kiam.example', 'secret2')}"}
    r = app_client.post("/api/webhooks", headers=member,
                        json={"url": "https://x.invalid/h", "event_types": ["task.completed"]})
    assert r.status_code == 403
    assert app_client.get("/api/webhooks", headers=member).status_code == 403


def test_only_subscribed_endpoints_are_queued(app_client):
    from api.core.database import owner_engine as engine
    h = _h(app_client)
    tasks_only = _create(app_client, h, "https://a.invalid/h", ["task.completed"])
    docs_only = _create(app_client, h, "https://b.invalid/h", ["document.published"])
    with engine.begin() as conn:
        queued = wh.emit(conn, tenant_id=_tid(engine), event_type="task.completed",
                         data={"task_id": "t1"})
    assert queued >= 1
    assert [d["event_type"] for d in _deliveries(engine, tasks_only["id"])] == ["task.completed"]
    assert _deliveries(engine, docs_only["id"]) == []


def test_emit_rolls_back_with_the_caller_and_never_raises(app_client):
    """The event belongs to the change: if the change rolls back, so does its delivery row."""
    from api.core.database import owner_engine as engine
    h = _h(app_client)
    ep = _create(app_client, h, "https://c.invalid/h", ["task.completed"])
    tid = _tid(engine)
    with pytest.raises(RuntimeError):
        with engine.begin() as conn:
            wh.emit(conn, tenant_id=tid, event_type="task.completed", data={})
            raise RuntimeError("caller failed after the event was queued")
    assert _deliveries(engine, ep["id"]) == []


def test_unknown_event_type_is_logged_not_queued(app_client):
    from api.core.database import owner_engine as engine
    with engine.begin() as conn:
        assert wh.emit(conn, tenant_id=_tid(engine), event_type="not.an.event", data={}) == 0


def test_delivery_is_signed_and_the_receiver_can_verify_it(app_client, receiver):
    from api.core.database import owner_engine as engine
    h = _h(app_client)
    ep = _create(app_client, h, receiver.url, ["task.completed"])
    with engine.begin() as conn:
        wh.emit(conn, tenant_id=_tid(engine), event_type="task.completed",
                data={"task_id": "t-sig"})
    wh.flush_due_deliveries()
    got = receiver.requests[-1]
    secret = _endpoint_row(engine, ep["id"])["signing_secret"]
    assert wh.verify(secret, got["body"], _hdr(got["headers"], "X-AuditRail-Signature"))
    assert _hdr(got["headers"], "X-AuditRail-Event") == "task.completed"
    payload = json.loads(got["body"])
    assert payload["type"] == "task.completed" and payload["data"]["task_id"] == "t-sig"
    assert _hdr(got["headers"], "X-AuditRail-Delivery") == payload["id"]
    assert _deliveries(engine, ep["id"])[-1]["status"] == "DELIVERED"


def test_redirects_are_failures_not_followed(app_client, receiver):
    from api.core.database import owner_engine as engine
    h = _h(app_client)
    ep = _create(app_client, h, receiver.url, ["task.completed"])
    receiver.replies.append((302, {"Location": "https://elsewhere.invalid/"}))
    with engine.begin() as conn:
        wh.emit(conn, tenant_id=_tid(engine), event_type="task.completed", data={})
    wh.flush_due_deliveries()
    row = _deliveries(engine, ep["id"])[-1]
    assert row["status"] == "PENDING" and row["attempts"] == 1
    assert "302" in (row["last_error"] or "")


def test_retries_then_fails_and_every_attempt_is_recorded(app_client):
    from api.core.database import owner_engine as engine
    h = _h(app_client)
    ep = _create(app_client, h, "https://fail.invalid/h", ["task.completed"])
    with engine.begin() as conn:
        wh.emit(conn, tenant_id=_tid(engine), event_type="task.completed", data={})
    calls = []

    def always_500(url, body, headers):
        # the DB is shared, so the worker also sees older test deliveries; only ours are counted
        if url != "https://fail.invalid/h":
            return 200, None
        calls.append(url)
        return 500, "HTTP 500"

    base = now_iso()
    wh.flush_due_deliveries(now=base, post=always_500)            # attempt 1
    assert len(calls) == 1
    wh.flush_due_deliveries(now=wh._add_seconds(base, 59), post=always_500)
    assert len(calls) == 1, "must not retry before the 60 s backoff"
    wh.flush_due_deliveries(now=wh._add_seconds(base, 60), post=always_500)   # attempt 2
    wh.flush_due_deliveries(now=wh._add_seconds(base, 60 + 300), post=always_500)  # attempt 3
    wh.flush_due_deliveries(now=wh._add_seconds(base, 10_000), post=always_500)
    assert len(calls) == 3
    row = _deliveries(engine, ep["id"])[-1]
    assert row["status"] == "FAILED" and row["attempts"] == 3
    with engine.connect() as c:
        attempts = c.execute(sqltext(
            "SELECT attempt, response_status FROM webhook_delivery_attempts a "
            "JOIN webhook_deliveries d ON d.id=a.delivery_id WHERE d.endpoint_id=:e "
            "ORDER BY attempt"), {"e": ep["id"]}).all()
    assert [(a.attempt, a.response_status) for a in attempts] == [(1, 500), (2, 500), (3, 500)]


def test_endpoint_is_disabled_after_five_failed_deliveries_and_says_why(app_client):
    from api.core.database import owner_engine as engine
    h = _h(app_client)
    ep = _create(app_client, h, "https://dead.invalid/h", ["task.completed"])
    tid = _tid(engine)
    for _ in range(wh.DISABLE_AFTER_CONSECUTIVE_FAILURES):
        with engine.begin() as conn:
            wh.emit(conn, tenant_id=tid, event_type="task.completed", data={})
    base = now_iso()
    # limit is large because the shared queue can hold older test deliveries ahead of these
    refused = lambda *a: (None, "ConnectionError: refused")  # noqa: E731
    wh.flush_due_deliveries(now=base, post=refused, limit=1000)
    for later in (60, 360):
        wh.flush_due_deliveries(now=wh._add_seconds(base, later), post=refused, limit=1000)
    row = _endpoint_row(engine, ep["id"])
    assert row["status"] == "DISABLED"
    assert "5 failed deliveries" in row["disabled_reason"]
    shown = app_client.get("/api/webhooks", headers=h).json()["endpoints"]
    assert next(e for e in shown if e["id"] == ep["id"])["status"] == "DISABLED"


def test_a_failing_delivery_never_fails_the_action_that_caused_it(app_client):
    """Completing a task still succeeds when the customer URL is dead; the event is just queued."""
    from api.core.database import owner_engine as engine
    h = _h(app_client)
    ep = _create(app_client, h, "http://127.0.0.1:1/unreachable", ["task.completed"])
    task = _task_with_run(app_client, h)
    run_id = app_client.get(f"/api/tasks/{task}", headers=h).json()["runs"][0]["id"]
    r = app_client.post(f"/api/tasks/{task}/runs/{run_id}/complete", headers=h, json={})
    assert r.status_code == 200, r.text
    assert r.json()["completed"] is True
    queued = [d for d in _deliveries(engine, ep["id"]) if d["event_type"] == "task.completed"]
    assert len(queued) == 1 and queued[0]["status"] == "PENDING"
    wh.flush_due_deliveries()  # the dead URL fails in the worker, not in the request
    assert _deliveries(engine, ep["id"])[-1]["attempts"] == 1


def test_task_completion_emits_task_completed_with_ids(app_client, receiver):
    from api.core.database import owner_engine as engine
    h = _h(app_client)
    ep = _create(app_client, h, receiver.url, ["task.completed"])
    task = _task_with_run(app_client, h)
    run_id = app_client.get(f"/api/tasks/{task}", headers=h).json()["runs"][0]["id"]
    app_client.post(f"/api/tasks/{task}/runs/{run_id}/complete", headers=h, json={})
    wh.flush_due_deliveries()
    payload = json.loads(receiver.requests[-1]["body"])
    assert payload["type"] == "task.completed"
    assert payload["data"]["task_id"] == task and payload["data"]["run_id"] == run_id
    assert _deliveries(engine, ep["id"])[-1]["event_type"] == "task.completed"


def test_task_overdue_emits_once_per_run(app_client):
    from api.core.database import owner_engine as engine
    from api.domain import tasks_engine
    h = _h(app_client)
    ep = _create(app_client, h, "https://od.invalid/h", ["task.overdue"])
    _task(app_client, h, next_due_at="2020-01-01")
    with engine.begin() as conn:
        assert tasks_engine.mark_overdue(conn, today="2026-06-01") >= 1
    overdue = [d for d in _deliveries(engine, ep["id"]) if d["event_type"] == "task.overdue"]
    assert len(overdue) >= 1
    with engine.begin() as conn:  # a second pass finds nothing new (runs are already overdue)
        tasks_engine.mark_overdue(conn, today="2026-06-01")
    assert len([d for d in _deliveries(engine, ep["id"])
                if d["event_type"] == "task.overdue"]) == len(overdue)


def test_document_publish_emits_published(app_client, receiver):
    from api.core.database import owner_engine as engine
    h, owner, approvers = _setup(app_client)
    ep = _create(app_client, h, receiver.url, ["document.published"])
    doc_id = _publish_v1(app_client, h, owner, approvers)
    wh.flush_due_deliveries()
    payload = json.loads(receiver.requests[-1]["body"])
    assert payload["type"] == "document.published"
    assert payload["data"]["document_id"] == doc_id
    assert _deliveries(engine, ep["id"])[-1]["event_type"] == "document.published"


def test_evidence_upload_emits_uploaded(app_client, receiver):
    from api.core.database import owner_engine as engine
    h = _h(app_client)
    ep = _create(app_client, h, receiver.url, ["evidence.uploaded"])
    tok = token(app_client, "admin@kiam.example", "secret1")
    title = f"hook-{uuid.uuid4().hex[:6]}"
    r = _upload(app_client, tok, title, "2099-01-01")
    assert r.status_code == 201, r.text
    wh.flush_due_deliveries()
    payload = json.loads(receiver.requests[-1]["body"])
    assert payload["type"] == "evidence.uploaded"
    assert payload["data"]["evidence_id"] == r.json()["id"]


def test_evidence_expiry_fires_once_per_expiry_date(app_client):
    from api.core.database import owner_engine as engine
    h = _h(app_client)
    ep = _create(app_client, h, "https://ex.invalid/h", ["evidence.expired"])
    tok = token(app_client, "admin@kiam.example", "secret1")
    ev = _upload(app_client, tok, f"old-{uuid.uuid4().hex[:6]}", "2020-01-01").json()["id"]
    with engine.begin() as conn:
        wh.fire_expired_evidence(conn, "2026-06-01")
    with engine.begin() as conn:
        wh.fire_expired_evidence(conn, "2026-06-01")  # second sweep: nothing new
    fired = [d for d in _deliveries(engine, ep["id"]) if d["event_type"] == "evidence.expired"]
    assert len([d for d in fired if f'"evidence_id":"{ev}"' in d["payload"]]) == 1


def test_test_ping_reports_the_result_and_does_not_count_toward_disable(app_client, receiver):
    from api.core.database import owner_engine as engine
    h = _h(app_client)
    ep = _create(app_client, h, receiver.url, ["task.completed"])
    r = app_client.post(f"/api/webhooks/{ep['id']}/test", headers=h)
    assert r.status_code == 200 and r.json()["ok"] is True
    got = receiver.requests[-1]
    assert json.loads(got["body"])["type"] == "webhook.test"
    assert wh.verify(_endpoint_row(engine, ep["id"])["signing_secret"], got["body"],
                     _hdr(got["headers"], "X-AuditRail-Signature"))
    assert _endpoint_row(engine, ep["id"])["consecutive_failures"] == 0


def test_deliveries_endpoint_shows_attempts(app_client):
    h = _h(app_client)
    ep = _create(app_client, h, "http://127.0.0.1:1/x", ["task.completed"])
    app_client.post(f"/api/webhooks/{ep['id']}/test", headers=h)
    listing = app_client.get(f"/api/webhooks/{ep['id']}/deliveries", headers=h).json()
    assert listing["deliveries"][0]["attempt_log"][0]["error"]


def test_patch_reenables_and_clears_failures(app_client):
    from api.core.database import owner_engine as engine
    h = _h(app_client)
    ep = _create(app_client, h, "https://p.invalid/h", ["task.completed"])
    with engine.begin() as conn:
        conn.execute(sqltext("UPDATE webhook_endpoints SET status='DISABLED', "
                             "disabled_reason='x', consecutive_failures=5 WHERE id=:i"),
                     {"i": ep["id"]})
    r = app_client.patch(f"/api/webhooks/{ep['id']}", headers=h, json={"status": "ACTIVE"})
    assert r.status_code == 200
    row = _endpoint_row(engine, ep["id"])
    assert row["status"] == "ACTIVE" and row["disabled_reason"] is None
    assert row["consecutive_failures"] == 0


def test_delete_removes_endpoint_and_its_queue(app_client):
    from api.core.database import owner_engine as engine
    h = _h(app_client)
    ep = _create(app_client, h, "https://d.invalid/h", ["task.completed"])
    with engine.begin() as conn:
        wh.emit(conn, tenant_id=_tid(engine), event_type="task.completed", data={})
    assert app_client.delete(f"/api/webhooks/{ep['id']}", headers=h).status_code == 204
    assert _deliveries(engine, ep["id"]) == []

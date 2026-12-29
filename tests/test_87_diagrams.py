"""#87 — network diagrams as a Documents type: the DIAGRAM scene is validated and stored like any
other version content; the browser-exported snapshot is pinned to the scene it was drawn from, so
submit and publish refuse a missing or stale one; the published PDF embeds the PNG; content,
label and snapshot are frozen by the database once published; a new version copies the canvas and
label but not the snapshot; diagrams diff by element; the SVG is only ever an attachment; and
documents can be linked to assets and SoA clauses."""

from __future__ import annotations

import base64
import io
import json
import uuid

import pytest
from sqlalchemy import text as sqltext

from tests.test_34_privacy import _ok, _org, _person


def _png(w=240, h=120, color=(30, 90, 200)) -> bytes:
    from PIL import Image
    buf = io.BytesIO()
    Image.new("RGB", (w, h), color).save(buf, format="PNG")
    return buf.getvalue()


SVG = (b'<svg xmlns="http://www.w3.org/2000/svg" width="240" height="120">'
       b'<rect width="240" height="120" fill="#1e5ac8"/></svg>')


def _el(eid, kind="rectangle", x=0, y=0, **extra):
    return {"id": eid, "type": kind, "x": x, "y": y, "width": 100, "height": 60, "angle": 0,
            "isDeleted": False, **extra}


def _scene(*elements, files=None, **app):
    return json.dumps({"type": "excalidraw", "version": 2, "source": "https://browser.example",
                       "elements": list(elements), "files": files or {},
                       "appState": {"viewBackgroundColor": "#ffffff", **app}})


def _labelled(eid, label, x=0, y=0):
    """A shape with its label bound to it, the way Excalidraw stores a labelled rectangle."""
    return [_el(eid, x=x, y=y, boundElements=[{"type": "text", "id": f"{eid}-t"}]),
            _el(f"{eid}-t", "text", x=x + 10, y=y + 10, text=label, containerId=eid)]


LAN = [*_labelled("fw", "Firewall"), *_labelled("sw", "Core switch", x=200),
       _el("ar", "arrow", x=100, y=30)]


def _world(client):
    o = _org(client)
    o["owner"] = _person(client, o["h"], "Net Owner")
    o["approver"] = _person(client, o["h"], "CISO")
    return o


def _diagram(client, o, content=None, title="Production LAN"):
    body = {"title": title, "owner_person_id": o["owner"], "document_type": "DIAGRAM",
            "content_format": "DIAGRAM"}
    if content is not None:
        body["content"] = content
    r = _ok(client.post("/api/documents", headers=o["h"], json=body), 201)
    return r["id"], r["version_id"]


def _save(client, o, doc_id, vid, content):
    return client.patch(f"/api/documents/{doc_id}/versions/{vid}", headers=o["h"],
                        json={"content": content})


def _export(client, o, doc_id, vid, png=None, svg=SVG):
    return client.put(f"/api/documents/{doc_id}/versions/{vid}/snapshot", headers=o["h"],
                      files={"png": ("d.png", png or _png(), "image/png"),
                             "svg": ("d.svg", svg, "image/svg+xml")})


def _submit(client, o, doc_id, vid):
    return client.post(f"/api/documents/{doc_id}/versions/{vid}/submit", headers=o["h"],
                       json={"threshold_required": 1, "approver_person_ids": [o["approver"]]})


def _approve_and_publish(client, o, doc_id, vid):
    sub = _ok(_submit(client, o, doc_id, vid), 201)
    _ok(client.post(f"/api/documents/approvals/{sub['approval_id']}/decide", headers=o["h"],
                    json={"approver_person_id": o["approver"], "state": "APPROVED"}))
    return client.post(f"/api/documents/{doc_id}/versions/{vid}/publish", headers=o["h"])


def _published(client, o, label="Production LAN 2026"):
    doc_id, vid = _diagram(client, o, _scene(*LAN))
    _ok(client.put(f"/api/documents/{doc_id}/versions/{vid}/label", headers=o["h"],
                   json={"label": label}))
    _ok(_export(client, o, doc_id, vid))
    _ok(_approve_and_publish(client, o, doc_id, vid))
    return doc_id, vid


def _owner():
    from api.core.database import owner_engine
    return owner_engine


# ────────────────────────────────────────────── create and save

def test_create_a_diagram_and_save_its_scene(app_client):
    o = _world(app_client)
    doc_id, vid = _diagram(app_client, o)
    d = _ok(app_client.get(f"/api/documents/{doc_id}", headers=o["h"]))
    assert d["document_type"] == "DIAGRAM"
    v = d["open_version"]
    assert v["content_format"] == "DIAGRAM" and v["editor_html"] is None
    start = json.loads(v["content"])
    assert start["type"] == "excalidraw" and start["elements"] == []
    assert start["appState"]["currentItemRoughness"] == 0     # formal, not hand-drawn
    _ok(_save(app_client, o, doc_id, vid, _scene(*LAN, collaborators={"x": 1})))
    stored = json.loads(_ok(app_client.get(f"/api/documents/{doc_id}", headers=o["h"]))
                        ["open_version"]["content"])
    assert [e["id"] for e in stored["elements"]] == [e["id"] for e in LAN]
    # nothing about the exporting browser or session is frozen into the record
    assert stored["source"] == "audit-rail" and "collaborators" not in stored["appState"]
    assert "Diagram" in {t["label"] for t in _ok(app_client.get("/api/documents/types", headers=o["h"]))}
    listed = _ok(app_client.get("/api/documents?document_type=DIAGRAM", headers=o["h"]))
    assert [x["id"] for x in listed] == [doc_id]


def test_type_and_format_go_together(app_client):
    o = _world(app_client)
    for body in ({"document_type": "DIAGRAM", "content_format": "HTML"},
                 {"document_type": "POLICY", "content_format": "DIAGRAM"}):
        r = app_client.post("/api/documents", headers=o["h"],
                            json={"title": "x", "owner_person_id": o["owner"], **body})
        assert r.status_code == 400, r.text
    doc_id, vid = _diagram(app_client, o)
    r = app_client.patch(f"/api/documents/{doc_id}/versions/{vid}", headers=o["h"],
                         json={"content": "<p>x</p>", "content_format": "HTML"})
    assert r.status_code == 400 and "format" in r.json()["detail"]


def test_saving_the_same_scene_twice_keeps_its_hash(app_client):
    o = _world(app_client)
    doc_id, vid = _diagram(app_client, o)
    sha = []
    for _ in range(2):
        _ok(_save(app_client, o, doc_id, vid, _scene(*LAN)))
        with _owner().connect() as c:
            sha.append(c.execute(sqltext("SELECT content_sha256 FROM document_versions WHERE id=:v"),
                                 {"v": vid}).scalar())
    assert sha[0] == sha[1]


@pytest.mark.parametrize("content, code, words", [
    ("not json", 400, "JSON"),
    (json.dumps({"type": "drawio", "elements": []}), 400, "excalidraw"),
    (json.dumps({"type": "excalidraw", "elements": [{"type": "rectangle"}]}), 400, "id"),
    (json.dumps({"type": "excalidraw", "elements": [_el(f"e{i}") for i in range(10_001)]}),
     400, "10,000"),
    (json.dumps({"type": "excalidraw", "elements": [], "pad": "x" * (5 * 1024 * 1024)}), 413, "5 MB"),
    (_scene(_el("img", "image", fileId="f1"), files={"f1": {
        "id": "f1", "mimeType": "image/png", "dataURL": "https://cdn.example.com/x.png"}}),
     400, "data: URI"),
    (_scene(_el("img", "image", fileId="f1"), files={"f1": {
        "id": "f1", "mimeType": "image/svg+xml",
        "dataURL": "data:image/svg+xml;base64," + base64.b64encode(SVG).decode()}}),
     400, "data: URI"),
    (_scene(_el("img", "image", fileId="f1"), files={"f1": {
        "id": "f1", "mimeType": "image/png",
        "dataURL": "data:image/png;base64," + base64.b64encode(b"GIF89a....").decode()}}),
     400, "image/png"),
    (_scene(_el("img", "image", fileId="f1"), files={"f1": {
        "id": "f1", "mimeType": "image/png",
        "dataURL": "data:image/png;base64," + base64.b64encode(
            b"\x89PNG\r\n\x1a\n" + b"0" * (1024 * 1024)).decode()}}),
     400, "1 MB"),
])
def test_the_validator_rejects_what_it_must(app_client, content, code, words):
    o = _world(app_client)
    doc_id, vid = _diagram(app_client, o)
    r = _save(app_client, o, doc_id, vid, content)
    assert r.status_code == code, r.text
    assert words in r.json()["detail"]


def test_links_and_embeds_are_stripped_and_a_local_picture_is_kept(app_client):
    o = _world(app_client)
    doc_id, vid = _diagram(app_client, o)
    pic = "data:image/png;base64," + base64.b64encode(_png(4, 4)).decode()
    _ok(_save(app_client, o, doc_id, vid, _scene(
        _el("a", link="https://evil.example.com/"), _el("b", link="/documents/x"),
        _el("c", link="//evil.example.com"), _el("d", "embeddable", link="https://youtube.com/x"),
        _el("e", "iframe"), _el("img", "image", fileId="f1"),
        files={"f1": {"id": "f1", "mimeType": "image/png", "dataURL": pic, "secret": "x"}})))
    stored = json.loads(_ok(app_client.get(f"/api/documents/{doc_id}", headers=o["h"]))
                        ["open_version"]["content"])
    links = {e["id"]: e.get("link") for e in stored["elements"]}
    assert links == {"a": None, "b": "/documents/x", "c": None, "img": None}
    assert stored["files"]["f1"] == {"id": "f1", "mimeType": "image/png", "dataURL": pic}


# ────────────────────────────────────────────── snapshot gates submit and publish

def test_submit_without_a_snapshot_or_with_a_stale_one_is_409(app_client):
    o = _world(app_client)
    doc_id, vid = _diagram(app_client, o, _scene(*LAN))
    r = _submit(app_client, o, doc_id, vid)
    assert r.status_code == 409 and "export a snapshot" in r.json()["detail"]
    _ok(_export(app_client, o, doc_id, vid))
    snap = _ok(app_client.get(f"/api/documents/{doc_id}", headers=o["h"]))["open_version"]["snapshot"]
    assert snap["current"] and snap["has_svg"] and (snap["width"], snap["height"]) == (240, 120)
    _ok(_save(app_client, o, doc_id, vid, _scene(*LAN, _el("new", x=400))))
    snap = _ok(app_client.get(f"/api/documents/{doc_id}", headers=o["h"]))["open_version"]["snapshot"]
    assert snap["current"] is False
    r = _submit(app_client, o, doc_id, vid)
    assert r.status_code == 409 and "re-export" in r.json()["detail"]
    _ok(_export(app_client, o, doc_id, vid))
    _ok(_submit(app_client, o, doc_id, vid), 201)
    # out for approval: the snapshot can no longer be replaced
    assert _export(app_client, o, doc_id, vid).status_code == 409


def test_publish_refuses_a_snapshot_that_no_longer_matches(app_client):
    """Defence in depth: even if the content moved after submit, publish re-checks."""
    o = _world(app_client)
    doc_id, vid = _diagram(app_client, o, _scene(*LAN))
    _ok(_export(app_client, o, doc_id, vid))
    sub = _ok(_submit(app_client, o, doc_id, vid), 201)
    _ok(app_client.post(f"/api/documents/approvals/{sub['approval_id']}/decide", headers=o["h"],
                        json={"approver_person_id": o["approver"], "state": "APPROVED"}))
    with _owner().begin() as c:
        c.execute(sqltext("UPDATE document_version_snapshots SET content_sha256='0' "
                          "WHERE document_version_id=:v"), {"v": vid})
    r = app_client.post(f"/api/documents/{doc_id}/versions/{vid}/publish", headers=o["h"])
    assert r.status_code == 409 and "re-export" in r.json()["detail"]


def test_snapshot_upload_is_checked(app_client):
    o = _world(app_client)
    doc_id, vid = _diagram(app_client, o)
    assert _export(app_client, o, doc_id, vid, png=SVG).status_code == 400
    assert _export(app_client, o, doc_id, vid, svg=b"\x89PNG not svg").status_code == 400
    big = b"\x89PNG\r\n\x1a\n" + b"0" * (10 * 1024 * 1024)
    assert _export(app_client, o, doc_id, vid, png=big).status_code == 413
    policy = _ok(app_client.post("/api/documents", headers=o["h"], json={
        "title": "p", "owner_person_id": o["owner"], "content": "<p>x</p>",
        "content_format": "HTML"}), 201)
    assert _export(app_client, o, policy["id"], policy["version_id"]).status_code == 400
    with _owner().connect() as c:
        purposes = c.execute(sqltext(
            "SELECT s.format, f.purpose, f.mime_type FROM document_version_snapshots s "
            "JOIN files f ON f.id = s.file_id WHERE s.document_version_id=:v"), {"v": vid}).all()
    assert purposes == []


# ────────────────────────────────────────────── publish, PDF, freeze

def test_approve_publish_and_the_pdf_contains_the_picture(app_client):
    from pypdf import PdfReader
    o = _world(app_client)
    doc_id, vid = _published(app_client, o)
    d = _ok(app_client.get(f"/api/documents/{doc_id}", headers=o["h"]))
    assert d["current_published_version_id"] == vid
    v = next(x for x in d["versions"] if x["id"] == vid)
    assert v["status"] == "PUBLISHED" and v["label"] == "Production LAN 2026" and v["snapshot"]["current"]
    pdf = app_client.get(f"/api/documents/{doc_id}/versions/{vid}/render.pdf", headers=o["h"])
    assert pdf.status_code == 200 and pdf.content[:4] == b"%PDF"
    reader = PdfReader(io.BytesIO(pdf.content))
    assert sum(len(p.images) for p in reader.pages) >= 1
    assert "Production LAN 2026" in " ".join(p.extract_text() or "" for p in reader.pages)
    docx = app_client.get(f"/api/documents/{doc_id}/versions/{vid}/render.docx", headers=o["h"])
    import docx as _docx
    assert len(_docx.Document(io.BytesIO(docx.content)).inline_shapes) >= 1


def test_published_content_label_and_snapshot_are_frozen_in_the_database(app_client):
    o = _world(app_client)
    doc_id, vid = _published(app_client, o)
    for sql in ("UPDATE document_versions SET content = '{}' WHERE id = :v",
                "UPDATE document_version_labels SET label = 'Changed' WHERE document_version_id = :v",
                "DELETE FROM document_version_labels WHERE document_version_id = :v",
                "UPDATE document_version_snapshots SET sha256 = 'x' WHERE document_version_id = :v",
                "DELETE FROM document_version_snapshots WHERE document_version_id = :v",
                "INSERT INTO document_version_labels (document_version_id, tenant_id, label) "
                "SELECT id, tenant_id, 'x' FROM document_versions WHERE id = :v "
                "ON CONFLICT (document_version_id) DO UPDATE SET label = 'x'"):
        with pytest.raises(Exception, match="immutable"):
            with _owner().begin() as c:
                c.execute(sqltext(sql), {"v": vid})
    # who-did-it columns may still go to NULL (a deleted user), nothing else
    with _owner().begin() as c:
        c.execute(sqltext("UPDATE document_version_snapshots SET created_by_user_id = NULL "
                          "WHERE document_version_id = :v"), {"v": vid})
    # the API refuses too, with a reason
    r = app_client.put(f"/api/documents/{doc_id}/versions/{vid}/label", headers=o["h"],
                       json={"label": "Changed"})
    assert r.status_code == 409
    assert _export(app_client, o, doc_id, vid).status_code == 409
    assert _save(app_client, o, doc_id, vid, _scene()).status_code == 409


def test_new_version_copies_canvas_and_label_but_not_the_snapshot(app_client):
    o = _world(app_client)
    doc_id, vid = _published(app_client, o)
    nv = _ok(app_client.post(f"/api/documents/{doc_id}/versions", headers=o["h"],
                             json={"bump": "major"}), 201)
    assert nv["version_label"] == "2.0"
    d = _ok(app_client.get(f"/api/documents/{doc_id}", headers=o["h"]))
    draft = d["open_version"]
    pub = next(x for x in d["versions"] if x["id"] == vid)
    assert draft["content"] == pub["content"] and draft["content_format"] == "DIAGRAM"
    assert draft["label"] == "Production LAN 2026" and draft["snapshot"] is None
    _ok(app_client.put(f"/api/documents/{doc_id}/versions/{draft['id']}/label", headers=o["h"],
                       json={"label": "Post-DR Cutover"}))
    r = _submit(app_client, o, doc_id, draft["id"])
    assert r.status_code == 409 and "export a snapshot" in r.json()["detail"]
    # the published version keeps its own label
    d = _ok(app_client.get(f"/api/documents/{doc_id}", headers=o["h"]))
    assert {x["version_label"]: x["label"] for x in d["versions"]} == {
        "2.0": "Post-DR Cutover", "1.0": "Production LAN 2026"}
    # a draft with a snapshot can still be discarded (the cascade is not a frozen delete)
    _ok(_export(app_client, o, doc_id, draft["id"]))
    assert app_client.delete(f"/api/documents/{doc_id}/versions/{draft['id']}",
                             headers=o["h"]).status_code == 204


def test_label_rules(app_client):
    o = _world(app_client)
    doc_id, vid = _diagram(app_client, o)
    assert app_client.put(f"/api/documents/{doc_id}/versions/{vid}/label", headers=o["h"],
                          json={"label": "x" * 81}).status_code == 400
    assert _ok(app_client.put(f"/api/documents/{doc_id}/versions/{vid}/label", headers=o["h"],
                              json={"label": "  Production   LAN  "}))["label"] == "Production LAN"
    assert _ok(app_client.put(f"/api/documents/{doc_id}/versions/{vid}/label", headers=o["h"],
                              json={"label": ""}))["label"] is None
    assert _ok(app_client.get(f"/api/documents/{doc_id}", headers=o["h"]))["open_version"]["label"] is None


def test_deleting_a_published_diagram_takes_its_snapshot_and_label_with_it(app_client):
    o = _world(app_client)
    doc_id, vid = _published(app_client, o)
    assert app_client.delete(f"/api/documents/{doc_id}", headers=o["h"]).status_code == 200
    with _owner().connect() as c:
        for tbl in ("document_version_snapshots", "document_version_labels"):
            assert c.execute(sqltext(f"SELECT count(*) FROM {tbl} WHERE document_version_id=:v"),
                             {"v": vid}).scalar() == 0


# ────────────────────────────────────────────── diff, downloads, signing

def test_diff_summarises_by_element(app_client):
    o = _world(app_client)
    doc_id, v1 = _published(app_client, o)
    v2 = _ok(app_client.post(f"/api/documents/{doc_id}/versions", headers=o["h"], json={}), 201)["version_id"]
    changed = [*_labelled("fw", "Edge firewall"), *_labelled("sw", "Core switch", x=260),
               *_labelled("dmz", "DMZ web")]
    _ok(_save(app_client, o, doc_id, v2, _scene(*changed)))
    r = _ok(app_client.get(f"/api/documents/{doc_id}/diff?from_version={v1}&to_version={v2}",
                           headers=o["h"]))
    assert r["diagram"] is True
    assert r["summary"]["added"] == ['rectangle "DMZ web"']
    assert r["summary"]["removed"] == ["arrow ar"]
    assert r["summary"]["moved"] == ['rectangle "Core switch"']
    assert r["summary"]["relabelled"] == ['rectangle "Firewall" → "Edge firewall"']
    assert (r["added"], r["removed"], r["moved"], r["relabelled"]) == (1, 1, 1, 1)
    assert "+ added rectangle \"DMZ web\"" in r["diff"]


def test_png_is_inline_and_svg_only_ever_an_attachment(app_client):
    o = _world(app_client)
    doc_id, vid = _published(app_client, o)
    png = app_client.get(f"/api/documents/{doc_id}/versions/{vid}/snapshot.png", headers=o["h"])
    assert png.status_code == 200 and png.headers["content-type"] == "image/png"
    assert png.content[:8] == b"\x89PNG\r\n\x1a\n" and png.headers["x-content-type-options"] == "nosniff"
    svg = app_client.get(f"/api/documents/{doc_id}/versions/{vid}/snapshot.svg", headers=o["h"])
    assert svg.status_code == 200 and svg.content == SVG
    assert svg.headers["content-disposition"].startswith("attachment")
    assert svg.headers["x-content-type-options"] == "nosniff"
    assert "default-src 'none'" in svg.headers["content-security-policy"]
    assert app_client.get(f"/api/documents/{doc_id}/versions/{vid}/snapshot.gif",
                          headers=o["h"]).status_code == 404
    draft = _diagram(app_client, o)
    assert app_client.get(f"/api/documents/{draft[0]}/versions/{draft[1]}/snapshot.png",
                          headers=o["h"]).status_code == 404
    with _owner().connect() as c:
        rows = dict(c.execute(sqltext(
            "SELECT s.format, f.purpose FROM document_version_snapshots s JOIN files f "
            "ON f.id = s.file_id WHERE s.document_version_id = :v"), {"v": vid}).all())
    assert rows == {"PNG": "DOC_IMAGE", "SVG": "GENERIC"}
    # the SVG is GENERIC, so the inline document-image route cannot serve it
    with _owner().connect() as c:
        svg_id = c.execute(sqltext("SELECT file_id FROM document_version_snapshots "
                                   "WHERE document_version_id=:v AND format='SVG'"), {"v": vid}).scalar()
    assert app_client.get(f"/api/documents/images/{svg_id}", headers=o["h"]).status_code == 404


def test_the_signing_page_shows_the_png(app_client):
    o = _world(app_client)
    doc_id, vid = _published(app_client, o)
    _ok(app_client.post(f"/api/documents/{doc_id}/audiences", headers=o["h"], json={
        "rules": [{"rule": "EXPLICIT", "person_id": o["approver"]}]}))
    camp = _ok(app_client.post(f"/api/documents/{doc_id}/attestation-campaign", headers=o["h"],
                               json={}), 201)
    tok = camp["issued"][0]["token"]
    page = _ok(app_client.get(f"/api/sign/{tok}"))
    assert page["content_format"] == "DIAGRAM" and page["content"] == ""
    assert page["diagram"]["label"] == "Production LAN 2026"
    img = app_client.get(page["diagram"]["png_url"])
    assert img.status_code == 200 and img.content[:4] == b"\x89PNG"
    with _owner().connect() as c:
        svg_id = c.execute(sqltext("SELECT file_id FROM document_version_snapshots "
                                   "WHERE document_version_id=:v AND format='SVG'"), {"v": vid}).scalar()
    assert app_client.get(f"/api/sign/{tok}/images/{svg_id}").status_code == 404


# ────────────────────────────────────────────── links: assets and SoA clauses

def test_asset_and_soa_clause_links(app_client):
    o = _world(app_client)
    h = o["h"]
    doc_id, _vid = _published(app_client, o)
    asset = _ok(app_client.post("/api/assets", headers=h, json={"name": "Core switch"}), 201)["id"]
    _ok(app_client.put(f"/api/documents/{doc_id}/assets/{asset}", headers=h))
    _ok(app_client.put(f"/api/documents/{doc_id}/assets/{asset}", headers=h))     # idempotent
    assert [d["id"] for d in _ok(app_client.get(f"/api/documents?asset_id={asset}", headers=h))] == [doc_id]
    fw = next(f for f in _ok(app_client.get("/api/frameworks", headers=h)) if f["clause_count"])
    clause = _ok(app_client.get(f"/api/frameworks/{fw['id']}/clauses", headers=h))[0]
    _ok(app_client.post(f"/api/frameworks/{fw['id']}/soa/clauses/{clause['id']}/documents",
                        headers=h, json={"document_id": doc_id}), 201)
    soa = _ok(app_client.get(f"/api/frameworks/{fw['id']}/soa", headers=h))
    row = next(c for c in soa["clauses"] if c["clause_id"] == clause["id"])
    assert row["documents"] == [{"id": doc_id, "title": "Production LAN", "document_type": "DIAGRAM"}]
    links = _ok(app_client.get(f"/api/documents/{doc_id}/links", headers=h))
    assert links["assets"] == [{"id": asset, "name": "Core switch"}]
    assert [c["clause_id"] for c in links["soa_clauses"]] == [clause["id"]]
    # the SoA export lists it
    from tests.test_readiness_soa import _pdf_text
    pdf = app_client.get(f"/api/frameworks/{fw['id']}/soa/export.pdf", headers=h)
    assert "Supporting documents" in _pdf_text(pdf.content)
    # a clause from another framework is refused
    other = next(f for f in _ok(app_client.get("/api/frameworks", headers=h))
                 if f["clause_count"] and f["id"] != fw["id"])
    oc = _ok(app_client.get(f"/api/frameworks/{other['id']}/clauses", headers=h))[0]
    assert app_client.post(f"/api/frameworks/{fw['id']}/soa/clauses/{oc['id']}/documents",
                           headers=h, json={"document_id": doc_id}).status_code == 404
    # unlink both
    _ok(app_client.delete(f"/api/frameworks/{fw['id']}/soa/clauses/{clause['id']}/documents/{doc_id}",
                          headers=h))
    _ok(app_client.delete(f"/api/documents/{doc_id}/assets/{asset}", headers=h))
    links = _ok(app_client.get(f"/api/documents/{doc_id}/links", headers=h))
    assert links["assets"] == [] and links["soa_clauses"] == []
    # deleting a linked asset is not blocked by the link
    _ok(app_client.put(f"/api/documents/{doc_id}/assets/{asset}", headers=h))
    assert app_client.delete(f"/api/assets/{asset}", headers=h).status_code in (200, 204)
    assert _ok(app_client.get(f"/api/documents/{doc_id}/links", headers=h))["assets"] == []


def test_link_routes_need_the_right_permission(app_client):
    from tests.test_rbac import _member_with_role
    o = _world(app_client)
    doc_id, _ = _diagram(app_client, o)
    asset = _ok(app_client.post("/api/assets", headers=o["h"], json={"name": "FW"}), 201)["id"]
    vh, _uid = _member_with_role(app_client, o["tid"], "Viewer")
    assert app_client.put(f"/api/documents/{doc_id}/assets/{asset}", headers=vh).status_code == 403
    assert app_client.put(f"/api/documents/{doc_id}/versions/x/label", headers=vh,
                          json={"label": "x"}).status_code == 403


def test_evidence_delete_is_unaffected(app_client):
    """No new table references evidence, so evidence delete keeps working with a diagram,
    its snapshot and links all present."""
    o = _world(app_client)
    h = o["h"]
    _published(app_client, o)
    r = app_client.post("/api/evidence", headers=h, data={
        "title": f"proof {uuid.uuid4().hex[:4]}", "evidence_type": "Screenshot"},
        files={"file": ("p.txt", b"proof", "text/plain")})
    assert r.status_code == 201, r.text
    assert app_client.delete(f"/api/evidence/{r.json()['id']}", headers=h).status_code in (200, 204)
    with _owner().connect() as c:
        assert c.execute(sqltext(
            "SELECT count(*) FROM pg_constraint WHERE contype='f' "
            "AND confrelid='public.evidence'::regclass AND conrelid::regclass::text = ANY(:t)"),
            {"t": ["document_version_snapshots", "document_version_labels", "asset_documents",
                   "soa_clause_documents"]}).scalar() == 0

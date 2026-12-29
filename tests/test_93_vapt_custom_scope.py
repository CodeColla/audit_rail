"""#93 — custom VAPT scan scope: handpicked Nuclei templates beside the four presets.

  • The image-build indexer (_docker/vapt/build_index.py) over a small nuclei-templates tree,
    and the runner's index loader, catalogue, facets and strict scope resolution: unknown,
    unsafe, code/ and headless/ ids refused; no path ever comes from the client, and an id or a
    tampered index entry like ../../etc can never reach `-t`.
  • The Nuclei argv: -etags, -exclude-severity unknown, -rl 50 -c 10, -ni -duc for every
    profile, never -itags / -include-templates; naabu first only for network templates.
  • The runner's HTTP API on a real socket: GET /v1/templates(/facets), POST
    /v1/templates/resolve and CUSTOM jobs (400 on a bad scope).
  • The API against a fake runner that resolves scopes with the real runner code: a CUSTOM scan
    stores its scope and digest, each selection gets its own scope_key, close_not_detected never
    cross-closes two selections, schedules carry the scope, the report PDF has "Scope tested",
    the catalogue routes proxy and cache, RBAC, and two-tenant isolation (API and RLS).
  • The hand migration on a real 1.5.0 database: twice, silent, refused as app_rw, its CHECKs,
    and the boot sentinels.
"""

from __future__ import annotations

import io
import ipaddress
import json
import threading
import urllib.error
import urllib.request
import uuid
from pathlib import Path

import httpx
import pytest
from sqlalchemy import create_engine, text as sqltext
from sqlalchemy.engine import make_url

from tests.test_69_vulnerabilities import (
    PAIRING, RUNNER_URL, FakeRunner, _fixture, _load_runner_module, _one, _org, _owner, _q,
    _scan, _target,
)
from tests.test_rbac import _member_with_role

ROOT = Path(__file__).resolve().parent.parent
MIG = ROOT / "db" / "migrations" / "93-vapt-custom-scope.sql"
INDEX_VERSION = "10.1.1"


# ── a small nuclei-templates tree ───────────────────────────────────────────────────────

def _tpl(tid, severity, tags, body="http:\n  - method: GET\n    path: ['{{BaseURL}}']\n",
         name=None, description="A check."):
    return (f"id: {tid}\ninfo:\n  name: {name or tid}\n  author: test\n  severity: {severity}\n"
            f"  description: {description}\n  tags: {tags}\n{body}")


TCP = "tcp:\n  - inputs:\n      - data: \"\\n\"\n    host: ['{{Hostname}}']\n    port: 22\n"
SSL = "ssl:\n  - address: '{{Host}}:{{Port}}'\n"
CODE = "code:\n  - engine: [sh]\n    source: id\n"
HEADLESS = "headless:\n  - steps:\n      - action: navigate\n"
WORKFLOW = "workflows:\n  - template: http/cves/2021/CVE-2021-41773.yaml\n"

TREE = {
    "http/cves/2021/CVE-2021-41773.yaml": _tpl("CVE-2021-41773", "critical", "cve,cve2021,apache,lfi"),
    "http/exposures/configs/exposed-git.yaml": _tpl("exposed-git", "medium", "exposure,git,config"),
    "http/misconfiguration/http-missing-security-headers.yaml":
        _tpl("http-missing-security-headers", "info", "misconfig,headers,generic"),
    "http/exposed-panels/grafana-panel.yaml": _tpl("grafana-panel", "info", "panel,grafana"),
    "ssl/tls-version.yaml": _tpl("tls-version", "info", "ssl,tls", SSL),
    "ssl/weak-cipher-suites.yaml": _tpl("weak-cipher-suites", "low", "ssl,tls,misconfig", SSL),
    "network/detection/ssh-detect.yaml": _tpl("ssh-detect", "info", "network,ssh,detect", TCP),
    # never selectable
    "http/vulnerabilities/sqli-time.yaml": _tpl("sqli-time", "high", "sqli,intrusive"),
    "http/fuzzing/header-fuzz.yaml": _tpl("header-fuzz", "info", "fuzz,headers"),
    "network/default-logins/ssh-brute.yaml": _tpl("ssh-brute", "high", "network,ssh,brute-force", TCP),
    "code/cves/code-rce.yaml": _tpl("code-rce", "critical", "cve,rce", CODE),
    "headless/screenshot.yaml": _tpl("headless-screenshot", "info", "headless", HEADLESS),
    "workflows/apache-workflow.yaml": _tpl("apache-workflow", "info", "apache", WORKFLOW),
    "dast/xss-reflected.yaml": _tpl("dast-xss", "medium", "xss,dast"),
    "file/keys/private-key.yaml": _tpl("private-key", "high", "file,keys", "file:\n  - extensions: [all]\n"),
    "http/misc/no-severity.yaml": _tpl("no-severity", "unknown", "misc"),
    "http/misc/dup-a.yaml": _tpl("dup-id", "low", "misc"),
    "http/misc/dup-b.yaml": _tpl("dup-id", "low", "misc"),
    # not templates at all
    "helpers/payloads/users.yaml": "- admin\n- root\n",
    "profiles/default.yml": "tags: [cve]\nexclude-tags: [dos]\n",
}
SAFE_IDS = {"CVE-2021-41773", "exposed-git", "http-missing-security-headers", "grafana-panel",
            "tls-version", "weak-cipher-suites", "ssh-detect"}


def _make_tree(root: Path) -> Path:
    for rel, text in TREE.items():
        f = root / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(text)
    (root / ".version").write_text(INDEX_VERSION + "\n")
    return root


def _indexer():
    import importlib.util
    spec = importlib.util.spec_from_file_location("vapt_build_index", ROOT / "_docker" / "vapt" / "build_index.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="module")
def tdir(tmp_path_factory):
    root = _make_tree(tmp_path_factory.mktemp("nuclei-templates"))
    assert _indexer().main(["build_index.py", str(root)]) == 0
    return root


@pytest.fixture(scope="module")
def rmod():
    return _load_runner_module()


# ── the build-time indexer ──────────────────────────────────────────────────────────────

def test_indexer_flags_every_excluded_template(tdir):
    index = json.loads((tdir / ".auditrail-index.json").read_text())
    assert index["version"] == INDEX_VERSION and index["format"] == 1
    by_path = {e["path"]: e for e in index["templates"]}
    assert "helpers/payloads/users.yaml" not in by_path and "profiles/default.yml" not in by_path
    safe = {e["id"] for e in index["templates"] if e["excluded"] is None}
    assert safe == SAFE_IDS
    reasons = {e["id"]: e["excluded"] for e in index["templates"] if e["excluded"]}
    assert "intrusive" in reasons["sqli-time"] and "fuzz" in reasons["header-fuzz"]
    assert "brute-force" in reasons["ssh-brute"]
    assert "-code" in reasons["code-rce"] and "-headless" in reasons["headless-screenshot"]
    assert "workflows" in reasons["apache-workflow"] and "-dast" in reasons["dast-xss"]
    assert "disk" in reasons["private-key"] and "severity" in reasons["no-severity"]
    assert "more than once" in reasons["dup-id"]
    ssh = next(e for e in index["templates"] if e["id"] == "ssh-detect")
    assert ssh["protocols"] == ["network"] and ssh["category"] == "network/detection"
    cve = next(e for e in index["templates"] if e["id"] == "CVE-2021-41773")
    assert cve["category"] == "http/cves" and cve["tags"] == ["cve", "cve2021", "apache", "lfi"]
    assert next(e for e in index["templates"] if e["id"] == "tls-version")["category"] == "ssl"


def test_indexer_refuses_a_tree_without_version_or_templates(tmp_path):
    ix = _indexer()
    (tmp_path / "x.yaml").write_text(_tpl("x", "info", "misc"))
    assert ix.main(["build_index.py", str(tmp_path)]) == 1                 # no .version
    (tmp_path / ".version").write_text("1\n")
    (tmp_path / "x.yaml").write_text(_tpl("x", "info", "intrusive"))
    assert ix.main(["build_index.py", str(tmp_path)]) == 1                 # nothing selectable


def test_the_runtime_needs_no_yaml_parser():
    src = (ROOT / "_docker" / "vapt" / "runner.py").read_text()
    assert "import yaml" not in src and "yaml." not in src
    dockerfile = (ROOT / "_docker" / "dockerfile" / "audit-rail-vapt.Dockerfile").read_text()
    runtime = dockerfile.split("FROM python:3.12-slim", 1)[1]
    assert "yaml" not in runtime.lower() and "build_index" not in runtime
    assert "build_index.py /out/nuclei-templates" in dockerfile.split("FROM python:3.12-slim", 1)[0]


# ── the runner: index, catalogue, resolution ────────────────────────────────────────────

def test_runner_index_loader_checks_the_version(rmod, tdir, tmp_path):
    idx = rmod.load_index(str(tdir))
    assert idx["version"] == INDEX_VERSION and {e["id"] for e in idx["safe"]} == SAFE_IDS
    other = _make_tree(tmp_path / "t")
    with pytest.raises(rmod.ScopeError, match="missing"):
        rmod.load_index(str(other))
    (other / ".auditrail-index.json").write_text((tdir / ".auditrail-index.json").read_text())
    (other / ".version").write_text("99.0.0\n")               # templates swapped under the index
    with pytest.raises(rmod.ScopeError, match="other templates"):
        rmod.load_index(str(other))
    with pytest.raises(rmod.ScopeError, match="other templates"):
        rmod.resolve_scope({"template_ids": ["exposed-git"]}, str(other))


def test_runner_catalogue_lists_only_selectable_templates(rmod, tdir):
    d = str(tdir)
    every = rmod.list_templates({"limit": ["200"]}, d)
    assert {e["id"] for e in every["items"]} == SAFE_IDS and every["total"] == len(SAFE_IDS)
    assert "path" not in every["items"][0] and every["index_version"] == INDEX_VERSION
    assert {e["id"] for e in rmod.list_templates({"tags": ["tls"]}, d)["items"]} == \
        {"tls-version", "weak-cipher-suites"}
    assert {e["id"] for e in rmod.list_templates({"tags": ["tls"], "severity": ["low"]}, d)["items"]} == \
        {"weak-cipher-suites"}
    assert {e["id"] for e in rmod.list_templates({"category": ["http/cves"]}, d)["items"]} == {"CVE-2021-41773"}
    assert {e["id"] for e in rmod.list_templates({"q": ["GRAFANA"]}, d)["items"]} == {"grafana-panel"}
    # unsafe tags and excluded folders find nothing, even when asked for by name
    assert rmod.list_templates({"tags": ["intrusive"]}, d)["total"] == 0
    assert rmod.list_templates({"ids": ["code-rce,headless-screenshot,sqli-time"]}, d)["total"] == 0
    page = rmod.list_templates({"offset": ["2"], "limit": ["2"]}, d)
    assert page["total"] == len(SAFE_IDS) and len(page["items"]) == 2 and page["offset"] == 2
    with pytest.raises(rmod.ScopeError):
        rmod.list_templates({"limit": ["x"]}, d)
    f = rmod.facets(d)
    tags = {x["tag"]: x["count"] for x in f["tags"]}
    assert tags["tls"] == 2 and "intrusive" not in tags and "brute-force" not in tags
    assert {x["category"] for x in f["categories"]} == {
        "http/cves", "http/exposures", "http/misconfiguration", "http/exposed-panels", "ssl",
        "network/detection"}
    assert {x["severity"]: x["count"] for x in f["severities"]}["critical"] == 1
    assert f["unsafe_tags"] == list(rmod.UNSAFE_TAGS) and f["excluded"]


def test_runner_resolves_tags_categories_severities_and_ids(rmod, tdir):
    d = str(tdir)

    def ids(scope):
        r = rmod.resolve_scope(scope, d)
        assert all(p.startswith(str(tdir.resolve()) + "/") for p in r["paths"])
        return {Path(p).name.rsplit(".", 1)[0] for p in r["paths"]}, r
    got, r = ids({"tags": ["TLS"]})
    assert got == {"tls-version", "weak-cipher-suites"} and r["network"] is False
    assert r["selection"] == {"tags": ["tls"], "severities": [], "categories": [], "template_ids": []}
    got, _ = ids({"tags": ["tls"], "severities": ["low"]})
    assert got == {"weak-cipher-suites"}
    got, _ = ids({"severities": ["critical", "medium"]})                # severity alone: all of them
    assert got == {"CVE-2021-41773", "exposed-git"}
    got, _ = ids({"categories": ["http/cves"], "tags": ["grafana"]})    # tag OR category
    assert got == {"CVE-2021-41773", "grafana-panel"}
    got, r = ids({"tags": ["tls"], "severities": ["low"], "template_ids": ["ssh-detect", "exposed-git"]})
    assert got == {"weak-cipher-suites", "ssh-detect", "exposed-git"}   # ids are never filtered
    assert r["network"] is True and r["count"] == 3 and r["index_version"] == INDEX_VERSION
    assert r["selection"]["template_ids"] == ["exposed-git", "ssh-detect"]


@pytest.mark.parametrize("scope, message", [
    ({"template_ids": ["no-such-template"]}, "unknown template id"),
    ({"template_ids": ["sqli-time"]}, "intrusive"),
    ({"template_ids": ["header-fuzz"]}, "fuzz"),
    ({"template_ids": ["ssh-brute"]}, "brute-force"),
    ({"template_ids": ["code-rce"]}, "-code"),
    ({"template_ids": ["headless-screenshot"]}, "-headless"),
    ({"template_ids": ["apache-workflow"]}, "workflows"),
    ({"template_ids": ["dup-id"]}, "more than once"),
    ({"tags": ["intrusive"]}, "never run"),
    ({"tags": ["dos"]}, "never run"),
    ({"tags": ["nosuchtag"]}, "matches no selectable"),
    ({"categories": ["code/cves"]}, "code and headless"),
    ({"categories": ["headless"]}, "code and headless"),
    ({"categories": ["dast"]}, "no selectable"),
    ({"severities": ["unknown"]}, "must be one of"),
    ({}, "matches no template"),
    ({"tags": "tls"}, "list of strings"),
    ({"paths": ["/etc/passwd"]}, "unknown fields"),
    (None, "scope object"),
    ({"template_ids": [f"t{i}" for i in range(2001)]}, "at most 2000"),
])
def test_runner_refuses_bad_scopes(rmod, tdir, scope, message):
    with pytest.raises(rmod.ScopeError, match=message):
        rmod.resolve_scope(scope, str(tdir))


@pytest.mark.parametrize("bad", ["../../etc/passwd", "../../../etc", "/etc/passwd", "..",
                                 "http/cves/2021/CVE-2021-41773.yaml", "-itags", "-include-templates",
                                 "exposed-git/../../etc", "exposed-git\x00", "%2e%2e%2fetc"])
def test_a_traversal_id_never_reaches_nuclei(rmod, tdir, bad):
    with pytest.raises(rmod.ScopeError, match="unknown template id"):
        rmod.resolve_scope({"template_ids": [bad]}, str(tdir))


def test_a_tampered_index_cannot_point_outside_the_templates(rmod, tdir, tmp_path):
    root = _make_tree(tmp_path / "t")
    outside = tmp_path / "secret.yaml"
    outside.write_text(_tpl("secret", "info", "misc"))
    (root / "http" / "link.yaml").symlink_to(outside)
    index = json.loads((tdir / ".auditrail-index.json").read_text())
    evil = dict(index["templates"][0], id="evil", path="../secret.yaml", excluded=None)
    link = dict(index["templates"][0], id="link", path="http/link.yaml", excluded=None)
    index["templates"] += [evil, link]
    (root / ".auditrail-index.json").write_text(json.dumps(index))
    for tid in ("evil", "link"):
        with pytest.raises(rmod.ScopeError, match="outside the templates"):
            rmod.resolve_scope({"template_ids": [tid]}, str(root))


def test_nuclei_argv_always_keeps_the_exclusions_and_rate_limits(rmod, tdir):
    paths = rmod.resolve_scope({"tags": ["tls"], "template_ids": ["exposed-git"]}, str(tdir))["paths"]
    fixed = ["-etags", "intrusive,dos,fuzz,fuzzing,bruteforce,brute-force", "-exclude-severity",
             "unknown", "-rl", "50", "-c", "10", "-timeout", "10", "-retries", "1", "-ni", "-duc"]
    for profile, tpl in (("CUSTOM", paths), ("FULL", None), ("TLS_WEB", None)):
        cmd = rmod.nuclei_command(profile, "/w/urls.txt", "/w/out.jsonl", tpl)
        joined = " ".join(cmd)
        assert " ".join(fixed) in joined, profile
        assert not {"-itags", "-include-tags", "-it", "-include-templates", "-code", "-headless",
                    "-dast"} & set(cmd), profile
        assert cmd[:3] == ["nuclei", "-l", "/w/urls.txt"] and cmd[-2:] == ["-o", "/w/out.jsonl"]
    custom = rmod.nuclei_command("CUSTOM", "u", "o", paths)
    selected = [custom[i + 1] for i, a in enumerate(custom) if a == "-t"]
    assert selected == paths and len(selected) == 3 and rmod.TEMPLATES_DIR not in selected
    assert "-tags" not in custom and "-severity" not in custom
    # the presets are exactly what they were before #93
    assert rmod.nuclei_command("FULL", "u", "o")[3:5] == ["-t", rmod.TEMPLATES_DIR]
    assert rmod.nuclei_command("TLS_WEB", "u", "o")[5:7] == ["-tags", "ssl,tls,http,headers,misconfig"]
    with pytest.raises(rmod.ScopeError):
        rmod.nuclei_command("CUSTOM", "u", "o", [])


def test_custom_runs_naabu_first_only_for_network_templates(rmod, tdir, tmp_path, monkeypatch):
    ran: list[list[str]] = []
    monkeypatch.setattr(rmod, "WORK_DIR", str(tmp_path / "work"))
    monkeypatch.setattr(rmod, "_run", lambda job_id, cmd, timeout: ran.append(cmd) or 0)
    monkeypatch.setattr(rmod, "versions", lambda: {"nuclei": "3.3.7"})

    def run(scope):
        r = rmod.resolve_scope(scope, str(tdir))
        jid = str(uuid.uuid4())
        rmod._jobs[jid] = {"id": jid, "profile": "CUSTOM", "status": "RUNNING", "progress": 0,
                           "targets": [{"kind": "HOST", "value": "203.0.113.5"}],
                           "templates": r["paths"], "network": r["network"]}
        ran.clear()
        rmod._execute(jid)
        assert rmod._jobs.pop(jid)["status"] == "COMPLETED"
        return [c[0] for c in ran]
    assert run({"tags": ["tls"]}) == ["nuclei"]
    assert run({"template_ids": ["ssh-detect", "exposed-git"]}) == ["naabu", "nuclei"]
    assert ran[0][ran[0].index("-top-ports") + 1] == "1000"
    assert rmod.PROFILES["CUSTOM"] == ("naabu", "nuclei")


# ── the runner's HTTP API on a real socket ──────────────────────────────────────────────

@pytest.fixture
def live_runner(rmod, tdir, tmp_path, monkeypatch):
    monkeypatch.setattr(rmod, "TEMPLATES_DIR", str(tdir))
    monkeypatch.setattr(rmod, "STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setattr(rmod, "PAIRING_KEY", PAIRING)
    monkeypatch.setattr(rmod, "denied_networks",
                        lambda: [ipaddress.ip_network(n) for n in rmod.ALWAYS_DENIED])
    monkeypatch.setattr(rmod, "denied_names", lambda: {"audit-rail-api"})
    monkeypatch.setattr(rmod, "_queue", __import__("queue").Queue())    # no worker picks it up
    server = rmod.ThreadingHTTPServer(("127.0.0.1", 0), rmod.Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_address[1]}"

    def call(method, path, body=None, token=None, headers=None):
        req = urllib.request.Request(base + path, method=method,
                                     data=json.dumps(body).encode() if body is not None else None,
                                     headers={"Content-Type": "application/json", **(headers or {}),
                                              **({"Authorization": f"Bearer {token}"} if token else {})})
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read() or b"{}")
    status, out = call("POST", "/v1/pair", {"label": "t"}, headers={"X-Pairing-Key": PAIRING})
    assert status == 201
    yield call, out["token"]
    server.shutdown()
    server.server_close()


def test_runner_http_catalogue_resolve_and_custom_jobs(live_runner, rmod):
    call, tok = live_runner
    assert call("GET", "/v1/templates")[0] == 401                     # bearer auth
    assert call("GET", "/v1/templates/facets")[0] == 401
    assert call("POST", "/v1/templates/resolve", {"scope": {"tags": ["tls"]}})[0] == 401
    st, page = call("GET", "/v1/templates?tags=tls&limit=1", token=tok)
    assert st == 200 and page["total"] == 2 and len(page["items"]) == 1
    st, f = call("GET", "/v1/templates/facets", token=tok)
    assert st == 200 and f["total"] == len(SAFE_IDS)
    st, h = call("GET", "/v1/health", token=tok)
    assert "CUSTOM" in h["profiles"] and h["template_index"]["selectable"] == len(SAFE_IDS)
    st, r = call("POST", "/v1/templates/resolve", {"scope": {"tags": ["tls"]}}, token=tok)
    assert st == 200 and r["resolved"] == 2 and r["network"] is False and "paths" not in r
    st, r = call("POST", "/v1/templates/resolve", {"scope": {"template_ids": ["../../etc/passwd"]}}, token=tok)
    assert st == 400 and "unknown template id" in r["error"]

    target = [{"kind": "HOST", "value": "203.0.113.5"}]
    for scope, want in (({"template_ids": ["code-rce"]}, "-code"), ({"tags": ["fuzzing"]}, "never run"),
                        (None, "scope object"), ({"template_ids": ["headless-screenshot"]}, "-headless")):
        st, r = call("POST", "/v1/jobs", {"profile": "CUSTOM", "targets": target, "scope": scope}, token=tok)
        assert st == 400 and want in r["error"], (scope, r)
    st, r = call("POST", "/v1/jobs", {"profile": "FULL", "targets": target,
                                      "scope": {"tags": ["tls"]}}, token=tok)
    assert st == 400 and "only accepted with profile CUSTOM" in r["error"]
    st, r = call("POST", "/v1/jobs", {"profile": "CUSTOM", "targets": target,
                                      "scope": {"tags": ["tls"], "template_ids": ["ssh-detect"]}}, token=tok)
    assert st == 201 and r["status"] == "QUEUED"
    assert r["scope"] == {"resolved": 3, "network": True, "index_version": INDEX_VERSION}
    job = rmod._jobs[r["id"]]
    assert job["network"] is True and len(job["templates"]) == 3
    # the deny-list still applies to CUSTOM jobs
    st, r = call("POST", "/v1/jobs", {"profile": "CUSTOM", "targets": [{"kind": "HOST", "value": "127.0.0.1"}],
                                      "scope": {"tags": ["tls"]}}, token=tok)
    assert st == 200 and r["status"] == "REJECTED"
    st, r = call("POST", "/v1/jobs", {"profile": "CUSTOM", "targets": [{"kind": "IMAGE", "value": "nginx:1"}],
                                      "scope": {"tags": ["tls"]}}, token=tok)
    assert r["status"] == "REJECTED"


# ── the API, against a fake runner that resolves scopes with the real runner code ────────

class ScopeRunner(FakeRunner):
    def __init__(self, rmod, tdir):
        super().__init__()
        self.rmod, self.tdir = rmod, str(tdir)
        self.results = {"tools": {"nuclei": _fixture("nuclei.jsonl").decode()},
                        "versions": {"nuclei": "3.3.7", "nuclei_templates": INDEX_VERSION}}

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.startswith("/v1/templates") or (path == "/v1/jobs" and request.method == "POST"):
            if request.headers.get("Authorization", "")[7:] not in self.tokens:
                return httpx.Response(401, json={"error": "unauthorised"})
            self.calls.append((request.method, path))
            r = self.rmod
            try:
                if path == "/v1/templates":
                    params: dict = {}
                    for k, v in request.url.params.multi_items():
                        params.setdefault(k, []).append(v)
                    return httpx.Response(200, json=r.list_templates(params, self.tdir))
                if path == "/v1/templates/facets":
                    return httpx.Response(200, json=r.facets(self.tdir))
                body = json.loads(request.content)
                if path == "/v1/templates/resolve":
                    res = r.resolve_scope(body.get("scope"), self.tdir)
                    return httpx.Response(200, json={"selection": res["selection"], "resolved": res["count"],
                                                     "network": res["network"],
                                                     "index_version": res["index_version"]})
                if body.get("profile") == "CUSTOM":
                    res = r.resolve_scope(body.get("scope"), self.tdir)
                    jid = str(uuid.uuid4())
                    self.jobs[jid] = {"body": body, "status": "QUEUED"}
                    return httpx.Response(201, json={"id": jid, "status": "QUEUED", "scope": {
                        "resolved": res["count"], "network": res["network"],
                        "index_version": res["index_version"]}})
            except r.ScopeError as e:
                return httpx.Response(400, json={"error": str(e)})
        return super().__call__(request)


@pytest.fixture
def srunner(monkeypatch, rmod, tdir):
    from api.core.config import settings
    from api.domain import vapt_scope
    from api.integrations import vapt_runner
    fake = ScopeRunner(rmod, tdir)
    monkeypatch.setattr(settings, "vapt_runner_url", RUNNER_URL)
    monkeypatch.setattr(settings, "vapt_pairing_key", PAIRING)
    monkeypatch.setattr(vapt_runner, "TRANSPORT", httpx.MockTransport(fake))
    vapt_scope.clear_cache()
    yield fake
    vapt_scope.clear_cache()


def _enabled_org(client):
    o = _org(client)
    assert client.post("/api/vulnerabilities/vapt/enable", headers=o["h"]).status_code == 201
    o["target"] = _target(client, o["h"], "HOST", "intranet.acme.test")
    return o


def _custom(client, o, scope, *, expect=201, **extra):
    body = {"name": "Custom edge", "profile": "CUSTOM", "target_ids": [o["target"]], "scope": scope, **extra}
    r = client.post("/api/vulnerabilities/scans", headers=o["h"], json=body)
    assert r.status_code == expect, r.text
    return r.json()


def test_a_custom_scan_stores_its_scope_and_digest(app_client, srunner):
    from api.domain import vapt_scope
    o = _enabled_org(app_client)
    st = app_client.get("/api/vulnerabilities/vapt/status", headers=o["h"]).json()
    assert "CUSTOM" in {p["key"] for p in st["profiles"]}
    out = _custom(app_client, o, {"template_ids": ["exposed-git", "CVE-2021-41773"], "tags": ["TLS"],
                                  "severities": ["INFO", "low"]})
    assert out["resolved"] == 4                          # 2 by id + tls templates of info/low
    s = _scan(o, out["scan_id"])
    sel = {"tags": ["tls"], "severities": ["info", "low"], "categories": [],
           "template_ids": ["CVE-2021-41773", "exposed-git"]}
    assert s["profile"] == "CUSTOM" and s["scope_digest"] == vapt_scope.digest(sel)
    assert s["scope_key"] == f"vapt:CUSTOM:{s['scope_digest'][:16]}"
    assert s["scope"] == {**sel, "index_version": INDEX_VERSION, "resolved_count": 4}
    sent = srunner.jobs[s["runner_job_id"]]["body"]
    assert sent["scope"] == sel and sent["profile"] == "CUSTOM"
    d = app_client.get(f"/api/vulnerabilities/scans/{out['scan_id']}", headers=o["h"]).json()
    assert d["scope"]["template_ids"] == sel["template_ids"] and d["scope_digest"] == s["scope_digest"]
    # the same selection in another order is the same scope; a preset scan has none
    again = _scan(o, _custom(app_client, o, {"tags": ["tls"], "severities": ["low", "info"],
                                             "template_ids": ["exposed-git", "CVE-2021-41773"]})["scan_id"])
    assert again["scope_key"] == s["scope_key"]
    preset = app_client.post("/api/vulnerabilities/scans", headers=o["h"], json={
        "name": "p", "profile": "FULL", "target_ids": [o["target"]]}).json()["scan_id"]
    p = _scan(o, preset)
    assert p["scope"] is None and p["scope_digest"] is None and p["scope_key"] == "vapt:FULL"
    assert "scope" not in srunner.jobs[p["runner_job_id"]]["body"]


def test_bad_custom_requests_are_refused_before_anything_is_queued(app_client, srunner):
    o = _enabled_org(app_client)
    for scope, code, want in (
            (None, 400, "needs a template selection"),
            ({}, 400, "at least one"),
            ({"template_ids": ["../../etc/passwd"]}, 400, "not a valid template id"),
            ({"template_ids": ["/etc/passwd"]}, 400, "not a valid template id"),
            ({"template_ids": ["no-such-template"]}, 400, "unknown template id"),
            ({"template_ids": ["code-rce"]}, 400, "-code"),
            ({"template_ids": ["headless-screenshot"]}, 400, "-headless"),
            ({"template_ids": ["sqli-time"]}, 400, "intrusive"),
            ({"tags": ["brute-force"]}, 400, "never run"),
            ({"categories": ["code/cves"]}, 400, "code and headless"),
            ({"severities": ["unknown"]}, 400, "severities must be"),
            ({"template_ids": [f"t-{i}" for i in range(2001)]}, 422, ""),
            ({"paths": ["/etc/passwd"]}, 422, "")):
        r = app_client.post("/api/vulnerabilities/scans", headers=o["h"], json={
            "name": "x", "profile": "CUSTOM", "target_ids": [o["target"]], "scope": scope})
        assert r.status_code == code and want in r.text, (scope, r.status_code, r.text)
    r = app_client.post("/api/vulnerabilities/scans", headers=o["h"], json={
        "name": "x", "profile": "FULL", "target_ids": [o["target"]], "scope": {"tags": ["tls"]}})
    assert r.status_code == 400 and "only used by the custom profile" in r.text
    image = _target(app_client, o["h"], "IMAGE", "registry.acme.test/app:1")
    r = app_client.post("/api/vulnerabilities/scans", headers=o["h"], json={
        "name": "x", "profile": "CUSTOM", "target_ids": [image], "scope": {"tags": ["tls"]}})
    assert r.status_code == 400
    assert _q("SELECT count(*) AS n FROM vuln_scans WHERE tenant_id=:t", t=o["tid"])[0]["n"] == 0
    # starting one stays an Admin act
    editor, _ = _member_with_role(app_client, o["tid"], "Editor")
    r = app_client.post("/api/vulnerabilities/scans", headers=editor, json={
        "name": "x", "profile": "CUSTOM", "target_ids": [o["target"]], "scope": {"tags": ["tls"]}})
    assert r.status_code == 403


def test_two_custom_selections_never_cross_close(app_client, srunner):
    from api.domain import vapt
    o = _enabled_org(app_client)
    a = {"template_ids": ["exposed-git", "CVE-2021-41773"]}
    b = {"tags": ["tls"]}
    srunner.next_status = "COMPLETED"
    sa = _custom(app_client, o, a)["scan_id"]
    assert vapt.poll(o["tid"], sa) == "COMPLETED"
    assert _one(app_client, o["h"], "exposed-git")["status"] == "OPEN"
    without_git = "\n".join(x for x in _fixture("nuclei.jsonl").decode().splitlines() if "exposed-git" not in x)
    srunner.results["tools"]["nuclei"] = without_git
    sb = _custom(app_client, o, b)["scan_id"]
    assert _scan(o, sb)["scope_key"] != _scan(o, sa)["scope_key"]
    assert vapt.poll(o["tid"], sb) == "COMPLETED"
    assert _one(app_client, o["h"], "exposed-git")["status"] == "OPEN"     # B never looked for it
    assert _scan(o, sb)["counts"]["closed"] == 0
    sa2 = _custom(app_client, o, a)["scan_id"]
    assert vapt.poll(o["tid"], sa2) == "COMPLETED"
    v = _one(app_client, o["h"], "exposed-git")
    assert v["status"] == "CLOSED" and v["closed_reason"] == "NOT_DETECTED_ON_RESCAN"
    assert _scan(o, sa2)["counts"]["closed"] == 1


def test_custom_schedule_round_trip(app_client, srunner):
    from api.core.database import engine, tenant_scope
    from api.domain import vapt, vapt_scope
    o = _enabled_org(app_client)
    h = o["h"]
    out = _custom(app_client, o, {"categories": ["http/cves"], "severities": ["critical"]},
                  run_now=False, frequency="WEEKLY", next_run_at="2026-01-05")
    sid = out["schedule_id"]
    assert out["scan_id"] is None
    row = next(s for s in app_client.get("/api/vulnerabilities/schedules", headers=h).json() if s["id"] == sid)
    sel = {"tags": [], "severities": ["critical"], "categories": ["http/cves"], "template_ids": []}
    assert row["profile"] == "CUSTOM" and row["scope"] == sel
    with tenant_scope(o["tid"]), engine.begin() as conn:
        queued = vapt.run_due_schedules_for(conn, o["tid"], now="2026-01-06T00:00:00Z")
    assert len(queued) == 1
    s = _scan(o, queued[0])
    assert s["schedule_id"] == sid and s["scope"] == sel
    assert s["scope_key"] == vapt_scope.scope_key(vapt_scope.digest(sel))
    assert vapt.submit(o["tid"], queued[0]) == "RUNNING"
    assert _scan(o, queued[0])["scope"]["resolved_count"] == 1
    assert srunner.jobs[_scan(o, queued[0])["runner_job_id"]]["body"]["scope"] == sel
    # the selection can be changed, never dropped, and only on a CUSTOM schedule
    r = app_client.patch(f"/api/vulnerabilities/schedules/{sid}", headers=h,
                         json={"scope": {"template_ids": ["ssh-detect"]}})
    assert r.status_code == 200, r.text
    row = next(s for s in app_client.get("/api/vulnerabilities/schedules", headers=h).json() if s["id"] == sid)
    assert row["scope"]["template_ids"] == ["ssh-detect"]
    for bad, code in (({"scope": None}, 400), ({"scope": {"template_ids": ["code-rce"]}}, 400),
                      ({"scope": {"template_ids": ["../x"]}}, 400)):
        assert app_client.patch(f"/api/vulnerabilities/schedules/{sid}", headers=h, json=bad).status_code == code
    ports = app_client.post("/api/vulnerabilities/schedules", headers=h, json={
        "name": "p", "profile": "PORTS", "frequency": "WEEKLY", "target_ids": [o["target"]]}).json()["id"]
    assert app_client.patch(f"/api/vulnerabilities/schedules/{ports}", headers=h,
                            json={"scope": {"tags": ["tls"]}}).status_code == 400
    for body in ({"name": "c", "profile": "CUSTOM", "frequency": "WEEKLY", "target_ids": [o["target"]]},
                 {"name": "c", "profile": "PORTS", "frequency": "WEEKLY", "target_ids": [o["target"]],
                  "scope": {"tags": ["tls"]}}):
        assert app_client.post("/api/vulnerabilities/schedules", headers=h, json=body).status_code == 400
    r = app_client.post("/api/vulnerabilities/schedules", headers=h, json={
        "name": "c", "profile": "CUSTOM", "frequency": "MONTHLY", "target_ids": [o["target"]],
        "scope": {"tags": ["panel"]}})
    assert r.status_code == 201
    acts = _q("SELECT detail FROM activity_log WHERE tenant_id=:t AND entity_id=:e", t=o["tid"], e=r.json()["id"])
    assert json.loads(acts[0]["detail"])["scope"] == "1 tag"


def test_the_report_pdf_lists_the_scope_tested(app_client, srunner):
    from pypdf import PdfReader
    from api.domain import vapt
    o = _enabled_org(app_client)
    srunner.next_status = "COMPLETED"
    sid = _custom(app_client, o, {"template_ids": ["exposed-git"], "tags": ["panel"]})["scan_id"]
    assert vapt.poll(o["tid"], sid) == "COMPLETED"

    def text(scan_id):
        r = app_client.get(f"/api/vulnerabilities/scans/{scan_id}/report.pdf", headers=o["h"])
        assert r.status_code == 200
        return " ".join(" ".join((p.extract_text() or "").split()) for p in PdfReader(io.BytesIO(r.content)).pages)
    t = text(sid)
    assert "Scope tested" in t and "exposed-git" in t and "panel" in t and INDEX_VERSION in t
    assert "excluded by design" in t and _scan(o, sid)["scope_digest"][:16] in t.replace(" ", "")
    # the stored evidence is that same report
    assert _scan(o, sid)["report_evidence_id"]
    full = app_client.post("/api/vulnerabilities/scans", headers=o["h"], json={
        "name": "f", "profile": "FULL", "target_ids": [o["target"]]}).json()["scan_id"]
    assert vapt.poll(o["tid"], full) == "COMPLETED"
    t = text(full)
    assert "Scope tested" in t and "Preset profile FULL" in t


def test_template_catalogue_routes_proxy_and_cache(app_client, srunner):
    o = _enabled_org(app_client)
    h = o["h"]
    r = app_client.get("/api/vulnerabilities/vapt/templates?tags=tls&limit=10", headers=h)
    assert r.status_code == 200 and {x["id"] for x in r.json()["items"]} == {"tls-version", "weak-cipher-suites"}
    every = app_client.get("/api/vulnerabilities/vapt/templates?limit=200", headers=h).json()
    assert {x["id"] for x in every["items"]} == SAFE_IDS
    f = app_client.get("/api/vulnerabilities/vapt/templates/facets", headers=h).json()
    assert f["total"] == len(SAFE_IDS) and f["index_version"] == INDEX_VERSION
    before = len([c for c in srunner.calls if c[1].startswith("/v1/templates")])
    viewer, _ = _member_with_role(app_client, o["tid"], "Viewer")
    for hh in (h, viewer):
        assert app_client.get("/api/vulnerabilities/vapt/templates?tags=tls&limit=10", headers=hh).status_code == 200
        assert app_client.get("/api/vulnerabilities/vapt/templates/facets", headers=hh).status_code == 200
    assert len([c for c in srunner.calls if c[1].startswith("/v1/templates")]) == before   # cached
    r = app_client.post("/api/vulnerabilities/vapt/templates/resolve", headers=viewer,
                        json={"tags": ["tls"], "template_ids": ["ssh-detect"]})
    assert r.status_code == 200 and r.json()["resolved"] == 3 and r.json()["network"] is True
    r = app_client.post("/api/vulnerabilities/vapt/templates/resolve", headers=h, json={"template_ids": ["code-rce"]})
    assert r.status_code == 400 and "-code" in r.json()["detail"]
    for path in ("/api/vulnerabilities/vapt/templates", "/api/vulnerabilities/vapt/templates/facets"):
        assert app_client.get(path, headers={}).status_code in (401, 403)
    app_client.post("/api/roles", headers=h, json={"name": "Assets only", "permissions": ["assets.view"]})
    nobody, _ = _member_with_role(app_client, o["tid"], "Assets only")
    for path in ("/api/vulnerabilities/vapt/templates", "/api/vulnerabilities/vapt/templates/facets"):
        assert app_client.get(path, headers=nobody).status_code == 403
    assert app_client.post("/api/vulnerabilities/vapt/templates/resolve", headers=nobody,
                           json={"tags": ["tls"]}).status_code == 403
    # an organisation without bundled scanning gets nothing, not even from the warm cache
    b = _org(app_client)
    assert app_client.get("/api/vulnerabilities/vapt/templates?tags=tls&limit=10", headers=b["h"]).status_code == 409
    assert app_client.get("/api/vulnerabilities/vapt/templates/facets", headers=b["h"]).status_code == 409
    assert app_client.post("/api/vulnerabilities/vapt/templates/resolve", headers=b["h"],
                           json={"tags": ["tls"]}).status_code == 409


def test_another_organisation_cannot_see_or_touch_a_custom_scope(app_client, srunner):
    from api.core.database import engine, tenant_scope
    a, b = _enabled_org(app_client), _enabled_org(app_client)
    sid = _custom(app_client, a, {"template_ids": ["exposed-git"]})["scan_id"]
    sched = _custom(app_client, a, {"tags": ["tls"]}, run_now=False, frequency="WEEKLY")["schedule_id"]
    assert app_client.get(f"/api/vulnerabilities/scans/{sid}", headers=b["h"]).status_code == 404
    assert app_client.get(f"/api/vulnerabilities/scans/{sid}/report.pdf", headers=b["h"]).status_code == 404
    assert app_client.patch(f"/api/vulnerabilities/schedules/{sched}", headers=b["h"],
                            json={"scope": {"tags": ["panel"]}}).status_code == 404
    assert all(s["id"] != sched for s in app_client.get("/api/vulnerabilities/schedules", headers=b["h"]).json())
    # b cannot queue a's target into its own custom scan
    r = app_client.post("/api/vulnerabilities/scans", headers=b["h"], json={
        "name": "x", "profile": "CUSTOM", "target_ids": [a["target"]], "scope": {"tags": ["tls"]}})
    assert r.status_code == 400
    # RLS as app_rw: b's tenant sees none of a's scope columns and cannot rewrite them
    for scope_tid, want in ((a["tid"], 1), (b["tid"], 0)):
        with tenant_scope(scope_tid), engine.connect() as c:
            n = c.execute(sqltext("SELECT count(*) FROM vuln_scans WHERE id=:i AND scope_digest IS NOT NULL"),
                          {"i": sid}).scalar()
            m = c.execute(sqltext("SELECT count(*) FROM vuln_scan_schedules WHERE id=:i AND scope IS NOT NULL"),
                          {"i": sched}).scalar()
            assert (n, m) == (want, want), scope_tid
    with tenant_scope(b["tid"]), engine.begin() as c:
        assert c.execute(sqltext("UPDATE vuln_scans SET scope_digest='x' WHERE id=:i"), {"i": sid}).rowcount == 0
        assert c.execute(sqltext("UPDATE vuln_scan_schedules SET scope='{}'::jsonb WHERE id=:i"),
                         {"i": sched}).rowcount == 0
    with tenant_scope(b["tid"]):
        with pytest.raises(Exception):
            with engine.begin() as c:
                c.execute(sqltext(
                    "INSERT INTO vuln_scans (id, tenant_id, name, source, profile, scan_date, scope, "
                    "scope_digest) VALUES (:i, :t, 'x', 'BUNDLED_VAPT', 'CUSTOM', '2026-01-01T00:00:00Z', "
                    "'{}'::jsonb, 'd')"), {"i": str(uuid.uuid4()), "t": a["tid"]})
    assert _scan(a, sid)["scope_digest"] != "x"


# ── the hand migration and the boot guard ───────────────────────────────────────────────

def _scratch_db(suffix: str):
    from api.core.database import owner_engine
    url = make_url(owner_engine.url.render_as_string(hide_password=False))
    name = f"{url.database}_{suffix}"
    assert "test" in name and name != "sr_auditrail"
    admin = create_engine(url.set(database="postgres"), isolation_level="AUTOCOMMIT")
    with admin.connect() as c:
        c.execute(sqltext(f'DROP DATABASE IF EXISTS "{name}"'))
        c.execute(sqltext(f'CREATE DATABASE "{name}"'))
    return admin, name, create_engine(url.set(database=name))


def _two_tables(catalog: dict) -> dict:
    """Only vuln_scans and vuln_scan_schedules: other 1.6.0 branches change other tables."""
    keep = {"vuln_scans", "vuln_scan_schedules"}
    return {k: [r for r in rows if r and r[0] in keep] for k, rows in catalog.items()}


def test_migration_on_a_1_5_0_database_twice_is_silent_and_matches_schema_sql(app_client):
    from tests.test_160_upgrade import SCHEMA, SCHEMA_150, _build, _catalog, _run
    admin, name, eng = _scratch_db("93_mig")
    fresh_admin, fresh_name, fresh = _scratch_db("93_fresh")
    try:
        _build(eng, SCHEMA_150.read_text())
        _build(fresh, SCHEMA.read_text())
        notices: list[str] = []
        with eng.begin() as c:
            _run(c, MIG.read_text())
        with eng.begin() as c:
            first = _catalog(c)
            raw = c.connection.driver_connection
            raw.add_notice_handler(lambda d: notices.append(d.message_primary))
            _run(c, MIG.read_text())
            assert _catalog(c) == first
        assert notices == [], notices                            # the rerun prints nothing
        with fresh.connect() as c:
            expected = _catalog(c)
        assert _two_tables(first) == _two_tables(expected)
        assert _two_tables(first)["columns"] and _two_tables(first)["policies"]
        with eng.begin() as c:
            defs = dict(c.execute(sqltext(
                "SELECT conname, pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid = ANY("
                "ARRAY['vuln_scans'::regclass, 'vuln_scan_schedules'::regclass])")).all())
            assert "CUSTOM" in defs["vuln_scans_profile_check"] and "CUSTOM" in defs["vuln_scan_schedules_profile_check"]
            assert {"vscan_custom_has_scope", "vsched_custom_has_scope"} <= set(defs)
            tid = str(uuid.uuid4())
            c.execute(sqltext("INSERT INTO tenants (id, name, slug, status) VALUES (:t, 'M', :s, 'active')"),
                      {"t": tid, "s": f"m-{tid[:8]}"})
            ins = ("INSERT INTO vuln_scan_schedules (tenant_id, name, profile, frequency, next_run_at, scope) "
                   "VALUES (:t, 'n', :p, 'WEEKLY', '2026-01-01T00:00:00Z', CAST(:s AS jsonb))")
            c.execute(sqltext(ins), {"t": tid, "p": "CUSTOM", "s": '{"tags": ["tls"]}'})
            c.execute(sqltext(ins), {"t": tid, "p": "PORTS", "s": None})
            for profile, scope in (("CUSTOM", None), ("NUKE", None)):
                with pytest.raises(Exception), c.begin_nested():
                    c.execute(sqltext(ins), {"t": tid, "p": profile, "s": scope})
            scan = ("INSERT INTO vuln_scans (tenant_id, name, source, profile, scan_date, scope, scope_digest) "
                    "VALUES (:t, 'n', 'BUNDLED_VAPT', :p, '2026-01-01T00:00:00Z', CAST(:s AS jsonb), :d)")
            c.execute(sqltext(scan), {"t": tid, "p": "CUSTOM", "s": '{"tags": ["tls"]}', "d": "ab"})
            for s_, d_ in ((None, "ab"), ('{"tags": ["tls"]}', None)):
                with pytest.raises(Exception), c.begin_nested():
                    c.execute(sqltext(scan), {"t": tid, "p": "CUSTOM", "s": s_, "d": d_})
            c.execute(sqltext(scan), {"t": tid, "p": None, "s": None, "d": None})       # imports
    finally:
        eng.dispose()
        fresh.dispose()
        for adm, n in ((admin, name), (fresh_admin, fresh_name)):
            with adm.connect() as c:
                c.execute(sqltext(f'DROP DATABASE IF EXISTS "{n}"'))
            adm.dispose()


def test_migration_refuses_to_run_as_the_app_role(app_client):
    from _db import split_sql
    from api.core.database import engine
    guard = split_sql(MIG.read_text())[0]
    with engine.connect() as c, pytest.raises(Exception, match="schema owner"):
        c.execute(sqltext(guard))


def test_migration_header_order_and_nothing_but_alters():
    body = MIG.read_text()
    assert "1.5.0 database" in body and "96 -> 91 -> 86 -> 85 -> 87 -> 93 -> 97 -> 95 -> 92" in body
    upper = "\n".join(line for line in body.upper().splitlines() if not line.lstrip().startswith("--"))
    for forbidden in ("CREATE VIEW", "CREATE TABLE", "CREATE FUNCTION", "SECURITY DEFINER", "GRANT ",
                      "DROP TABLE", "DROP COLUMN", "UPDATE ", "DELETE "):
        assert forbidden not in upper, forbidden


def test_schema_sql_section_and_in_place_tags():
    schema = (ROOT / "db" / "schema.sql").read_text()
    start = schema.index("-- ══ 1.6.0 #93 ══")
    assert schema.index("-- ══ 1.6.0 #87 ══") < start < schema.index("-- ══ 1.6.0 #97 ══") \
        < schema.index("-- VIEWS — the dashboard")
    assert "(reserved)" not in schema[start:schema.index("\n", start)]
    assert schema.count("\n    -- [1.6.0 #93 profile + scope]") == 2
    for table in ("vuln_scan_schedules", "vuln_scans"):
        block = schema[schema.index(f"CREATE TABLE {table} ("):]
        block = block[:block.index("\n);")]
        assert "'CONTAINER_IMAGE', 'CUSTOM')" in block and "scope              jsonb" in block


def test_boot_guard_names_the_migration(app_client):
    from api.main import _REQUIRED_COLUMNS, _check_schema_drift
    hints = {(tb, col): h for tb, col, h in _REQUIRED_COLUMNS}
    for key in (("vuln_scans", "scope_digest"), ("vuln_scan_schedules", "scope")):
        assert "93-vapt-custom-scope.sql" in hints[key]
    with _owner().begin() as c:
        c.execute(sqltext("ALTER TABLE vuln_scan_schedules RENAME COLUMN scope TO scope_x"))
    try:
        with pytest.raises(RuntimeError, match="93-vapt-custom-scope.sql"):
            _check_schema_drift()
    finally:
        with _owner().begin() as c:
            c.execute(sqltext("ALTER TABLE vuln_scan_schedules RENAME COLUMN scope_x TO scope"))


def test_profiles_agree_in_every_place():
    from api.domain import vapt
    from api.domain.vulnerabilities import PROFILE_TOOLS
    rmod = _load_runner_module()
    want = {"PORTS", "TLS_WEB", "FULL", "CONTAINER_IMAGE", "CUSTOM"}
    assert set(vapt.PROFILES) == set(PROFILE_TOOLS) == set(rmod.PROFILES) == want
    ts = (ROOT / "webui" / "src" / "lib" / "vulnerabilities.ts").read_text()
    assert 'CUSTOM: "Custom' in ts
    assert rmod.UNSAFE_TAGS == ("intrusive", "dos", "fuzz", "fuzzing", "bruteforce", "brute-force")

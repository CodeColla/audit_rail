#!/usr/bin/env python3
"""AuditRail bundled VAPT runner (#69) — a small job API in front of Nuclei, naabu and Trivy.

Runs inside the `audit-rail-vapt` container, reachable only on the internal `audit-rail` Docker
network (no published port). The AuditRail API is its only client:

    POST /v1/pair                 header X-Pairing-Key → {"token"}   (one token per organisation)
    GET  /v1/health               tool, template and vulnerability-database versions
    POST /v1/jobs                 {"profile", "targets": [{"kind", "value"}], "label", "scope"?}
                                  → {"id", "status", "scope"?}
    GET  /v1/jobs/{id}            {"status", "progress", "error"}
    GET  /v1/jobs/{id}/results    {"tools": {"naabu": jsonl, "nuclei": jsonl, "trivy": [json…]}, "versions"}
    POST /v1/jobs/{id}/cancel
    GET  /v1/templates            the CUSTOM-selectable templates, searched and paged (#93)
    GET  /v1/templates/facets     tag, category and severity counts of those templates
    POST /v1/templates/resolve    {"scope"} → how many templates it selects, or 400

Deliberately the Python standard library only: nothing to patch, nothing to license-review.
Licences of what it drives: Nuclei MIT, naabu MIT, Trivy Apache-2.0 — and nothing else. The
NPSL-licensed network mapper is not here and must never be added (see _docker/VAPT.md,
"Licensing"); AuditRail only imports the XML that customers produce with their own copy.

The API checks targets against the organisation's approved allow-list. This process checks them
AGAIN against a hard deny-list it owns (it knows the Docker networks it sits on; the API does
not), so a compromised or buggy API still cannot point the scanners at AuditRail itself, the
cloud metadata service, or the container network.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import queue
import re
import secrets
import shutil
import signal
import socket
import subprocess
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

STATE_DIR = os.environ.get("VAPT_STATE_DIR", "/var/lib/vapt")
WORK_DIR = os.environ.get("VAPT_WORK_DIR", "/tmp/vapt")
PAIRING_KEY = os.environ.get("VAPT_PAIRING_KEY", "")
LISTEN = os.environ.get("VAPT_LISTEN", "0.0.0.0")
PORT = int(os.environ.get("VAPT_PORT", "8000"))
MAX_CONCURRENT = max(1, int(os.environ.get("VAPT_MAX_CONCURRENT", "1")))
JOB_TIMEOUT = int(os.environ.get("VAPT_JOB_TIMEOUT_SECONDS", str(6 * 3600)))
MAX_TARGETS = int(os.environ.get("VAPT_MAX_TARGETS", "256"))
TEMPLATES_DIR = os.environ.get("NUCLEI_TEMPLATES_DIR", "/opt/nuclei-templates")
TRIVY_CACHE = os.environ.get("TRIVY_CACHE_DIR", "/opt/trivy-cache")
RESULT_LIMIT = 50 * 1024 * 1024          # per tool; the API refuses anything bigger anyway

# Rate limits are fixed here, not taken from the job: a scan of a customer's own estate must
# never be able to become a flood because someone edited a request.
NUCLEI_RATE = ["-rl", "50", "-c", "10"]
NAABU_RATE = ["-rate", "500", "-c", "25"]

# Always refused, whatever the configuration: link-local (cloud metadata lives at
# 169.254.169.254), loopback, "this network", multicast and reserved space.
ALWAYS_DENIED = ["169.254.0.0/16", "127.0.0.0/8", "0.0.0.0/8", "224.0.0.0/4", "240.0.0.0/4",
                 "255.255.255.255/32", "::1/128", "::/128", "fe80::/10", "ff00::/8"]
# Docker's default bridge and address pools. Extend with VAPT_DENY_CIDRS; on a host whose LAN
# genuinely uses 172.16/12 set VAPT_DENY_DOCKER_DEFAULTS=false and list the real Docker
# networks in VAPT_DENY_CIDRS instead.
DOCKER_DEFAULTS = ["172.17.0.0/16", "172.18.0.0/16", "172.19.0.0/16", "172.20.0.0/14",
                   "172.24.0.0/13"]
# AuditRail's own containers, by name on the shared network. Anything they resolve to is denied.
AUDITRAIL_HOSTS = ["audit-rail-api", "audit-rail-ui", "audit-rail-postgres", "audit-rail-landing",
                   "audit-rail-vapt", "localhost"]

PROFILES = {
    "PORTS": ("naabu",),
    "TLS_WEB": ("naabu", "nuclei"),
    "FULL": ("naabu", "nuclei"),
    "CONTAINER_IMAGE": ("trivy",),
    "CUSTOM": ("naabu", "nuclei"),       # naabu only when a selected template is network/tcp
}
# Always passed to Nuclei as -etags, whatever the profile. Never pass -itags or
# -include-templates: either one overrides -etags.
UNSAFE_TAGS = ("intrusive", "dos", "fuzz", "fuzzing", "bruteforce", "brute-force")
_HOSTNAME = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
                       r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.?$")
_IMAGE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._\-/:@]{0,254}$")


def log(msg: str) -> None:
    print(time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), msg, flush=True)


# ── deny-list ───────────────────────────────────────────────────────────────────────────

class Refused(Exception):
    pass


def _env_list(name: str) -> list[str]:
    return [x.strip() for x in os.environ.get(name, "").split(",") if x.strip()]


def _own_networks() -> list:
    """The networks this container sits on, as /24 (v4) — the API's and database's neighbours."""
    nets = []
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None):
            ip = ipaddress.ip_address(info[4][0])
            nets.append(ipaddress.ip_network(f"{ip}/{24 if ip.version == 4 else 64}", strict=False))
    except OSError:
        pass
    return nets


def denied_networks() -> list:
    raw = list(ALWAYS_DENIED) + _env_list("VAPT_DENY_CIDRS")
    if os.environ.get("VAPT_DENY_DOCKER_DEFAULTS", "true").lower() != "false":
        raw += DOCKER_DEFAULTS
    nets = [ipaddress.ip_network(n, strict=False) for n in raw]
    nets += _own_networks()
    for host in AUDITRAIL_HOSTS + _env_list("VAPT_DENY_HOSTS"):
        for ip in _resolve(host):
            nets.append(ipaddress.ip_network(ip))
    return nets


def denied_names() -> set[str]:
    return {h.lower().rstrip(".") for h in AUDITRAIL_HOSTS + _env_list("VAPT_DENY_HOSTS")}


def _resolve(host: str) -> set[str]:
    try:
        return {i[4][0].split("%")[0] for i in socket.getaddrinfo(host, None)}
    except OSError:
        return set()


def _overlaps(net, denied) -> bool:
    return any(net.version == d.version and net.overlaps(d) for d in denied)


def check_target(kind: str, value: str, *, denied=None, names=None, resolve=_resolve) -> str:
    """The value to hand the tool, or Refused. `resolve` is injectable for tests."""
    denied = denied if denied is not None else denied_networks()
    names = names if names is not None else denied_names()
    kind, value = (kind or "").upper(), (value or "").strip()
    if kind == "CIDR":
        try:
            net = ipaddress.ip_network(value, strict=False)
        except ValueError:
            raise Refused(f"{value}: not a network") from None
        if net.num_addresses > 4096:
            raise Refused(f"{value}: wider than 4096 addresses")
        if _overlaps(net, denied):
            raise Refused(f"{value}: overlaps a denied network")
        return str(net)
    if kind == "URL":
        parts = urlsplit(value)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise Refused(f"{value}: not an http(s) URL")
        _check_host(parts.hostname, denied, names, resolve)
        return value
    if kind == "HOST":
        _check_host(value, denied, names, resolve)
        return value
    if kind == "IMAGE":
        if not _IMAGE.match(value):
            raise Refused(f"{value}: not an image reference")
        first = value.split("/", 1)[0]
        if "/" in value and ("." in first or ":" in first or first == "localhost"):
            _check_host(first.split(":")[0], denied, names, resolve)    # a registry host
        return value
    raise Refused(f"unknown target kind {kind!r}")


def _check_host(host: str, denied, names, resolve) -> None:
    h = host.strip().lower().rstrip(".").strip("[]")
    if h in names:
        raise Refused(f"{host}: an AuditRail host")
    try:
        ips = {str(ipaddress.ip_address(h))}
    except ValueError:
        if not _HOSTNAME.match(h):
            raise Refused(f"{host}: not a hostname") from None
        ips = resolve(h)
        if not ips:
            raise Refused(f"{host}: does not resolve")
    for ip in ips:
        addr = ipaddress.ip_address(ip)
        if any(addr.version == d.version and addr in d for d in denied):
            raise Refused(f"{host}: resolves to a denied address ({ip})")


# ── CUSTOM scope (#93) ──────────────────────────────────────────────────────────────────
#
# A CUSTOM job names templates by id, tag, category and severity, never by path. Everything is
# checked against .auditrail-index.json, built into the image by build_index.py; ids map to the
# relative paths recorded there, and each path must still resolve inside TEMPLATES_DIR.

INDEX_NAME = ".auditrail-index.json"
SCOPE_KEYS = ("tags", "severities", "categories", "template_ids")
SEVERITIES = ("info", "low", "medium", "high", "critical")
MAX_SCOPE_IDS = 2000
MAX_SCOPE_GROUPS = 200                   # tags + categories in one selection
MAX_PAGE = 200
_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$")
_TAG = re.compile(r"^[a-z0-9][a-z0-9._:+-]{0,99}$")
_CATEGORY = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}(/[A-Za-z0-9][A-Za-z0-9._-]{0,63})?$")
_index_cache: dict = {}


class ScopeError(ValueError):
    """A CUSTOM selection the runner will not run. The message is safe to show."""


def _templates_version(templates_dir: str) -> str:
    try:
        with open(os.path.join(templates_dir, ".version")) as fh:
            return fh.read().strip()
    except OSError:
        return ""


def load_index(templates_dir: str | None = None) -> dict:
    """The index, with lookups built once per (file, mtime). ScopeError if it is missing,
    unreadable, or was built for other templates than the ones on disk."""
    root = templates_dir or TEMPLATES_DIR
    path = os.path.join(root, INDEX_NAME)
    try:
        mtime = os.stat(path).st_mtime_ns
    except OSError:
        raise ScopeError("the template index is missing from the scanner image; rebuild "
                         "audit-rail-vapt") from None
    hit = _index_cache.get(path)
    version = _templates_version(root)
    if hit and hit["mtime"] == mtime and hit["templates_version"] == version:
        return hit
    try:
        with open(path, encoding="utf-8") as fh:
            raw = json.load(fh)
    except (OSError, ValueError):
        raise ScopeError("the template index cannot be read; rebuild audit-rail-vapt") from None
    if not version or raw.get("version") != version:
        raise ScopeError("the template index was built for other templates than the ones in "
                         "this image; rebuild audit-rail-vapt")
    entries = [e for e in raw.get("templates") or [] if isinstance(e, dict) and e.get("id")]
    by_id: dict[str, dict] = {}
    for e in entries:
        by_id.setdefault(e["id"], e)
    safe = [e for e in entries if e.get("excluded") is None]
    tags: dict[str, int] = {}
    cats: dict[str, int] = {}
    sevs: dict[str, int] = {}
    for e in safe:
        for tg in e.get("tags") or []:
            tags[tg] = tags.get(tg, 0) + 1
        cats[e["category"]] = cats.get(e["category"], 0) + 1
        sevs[e["severity"]] = sevs.get(e["severity"], 0) + 1
    excluded: dict[str, int] = {}
    for e in entries:
        if e.get("excluded"):
            excluded[e["excluded"]] = excluded.get(e["excluded"], 0) + 1
    out = {"mtime": mtime, "templates_version": version, "root": root, "version": version,
           "by_id": by_id, "safe": safe, "tags": tags, "categories": cats, "severities": sevs,
           "excluded": excluded}
    _index_cache[path] = out
    return out


def _strings(raw, key: str, *, limit: int) -> list[str]:
    if raw is None:
        return []
    if not isinstance(raw, list) or not all(isinstance(x, str) for x in raw):
        raise ScopeError(f"scope.{key} must be a list of strings")
    out = list(dict.fromkeys(x.strip() for x in raw if x.strip()))
    if len(out) > limit:
        raise ScopeError(f"scope.{key} may hold at most {limit} entries")
    return out


def _template_path(root: str, rel: str) -> str:
    """The absolute path of an indexed template, or ScopeError if it would leave root."""
    base = os.path.realpath(root)
    full = os.path.realpath(os.path.join(base, rel))
    if (not isinstance(rel, str) or rel.startswith(("/", "-")) or ".." in rel.split("/")
            or os.path.commonpath([base, full]) != base or not os.path.isfile(full)):
        raise ScopeError("the template index points outside the templates; rebuild audit-rail-vapt")
    return full


def resolve_scope(raw, templates_dir: str | None = None) -> dict:
    """A CUSTOM selection → {"selection", "paths", "count", "network", "index_version"}.

    Selected = (templates carrying any chosen tag, or in any chosen category; with no tag or
    category but some severities, every template) limited to the chosen severities, plus every
    template chosen by id. Every problem is collected, so one 400 names them all."""
    if not isinstance(raw, dict):
        raise ScopeError("a CUSTOM job needs a scope object")
    unknown_keys = sorted(set(raw) - set(SCOPE_KEYS))
    if unknown_keys:
        raise ScopeError(f"scope has unknown fields: {', '.join(unknown_keys)}")
    tags = [x.lower() for x in _strings(raw.get("tags"), "tags", limit=MAX_SCOPE_GROUPS)]
    sevs = [x.lower() for x in _strings(raw.get("severities"), "severities", limit=len(SEVERITIES))]
    cats = _strings(raw.get("categories"), "categories", limit=MAX_SCOPE_GROUPS)
    ids = _strings(raw.get("template_ids"), "template_ids", limit=MAX_SCOPE_IDS)
    if len(tags) + len(cats) > MAX_SCOPE_GROUPS:
        raise ScopeError(f"choose at most {MAX_SCOPE_GROUPS} tags and categories together")
    idx = load_index(templates_dir)
    problems = []
    for tg in tags:
        if not _TAG.match(tg):
            problems.append(f"tag {tg[:60]!r} is not a valid tag")
        elif tg in UNSAFE_TAGS:
            problems.append(f"tag {tg!r} is never run (intrusive, DoS, fuzzing and brute-force "
                            "templates are excluded)")
        elif tg not in idx["tags"]:
            problems.append(f"tag {tg!r} matches no selectable template")
    for sv in sevs:
        if sv not in SEVERITIES:
            problems.append(f"severity {sv[:20]!r} must be one of {', '.join(SEVERITIES)}")
    for c in cats:
        if not _CATEGORY.match(c):
            problems.append(f"category {c[:60]!r} is not a valid category")
        elif c.split("/", 1)[0] in ("code", "headless"):
            problems.append(f"category {c!r} is excluded: code and headless templates never run")
        elif c not in idx["categories"]:
            problems.append(f"category {c!r} holds no selectable template")
    unknown, refused = [], []
    for i in ids:
        e = idx["by_id"].get(i) if _ID.match(i) else None
        if e is None:
            unknown.append(i[:80])
        elif e.get("excluded"):
            refused.append(f"{i} ({e['excluded']})")
    if unknown:
        problems.append(f"{len(unknown)} unknown template id(s): {', '.join(unknown[:10])}")
    if refused:
        problems.append(f"{len(refused)} template(s) excluded from CUSTOM scans: "
                        f"{'; '.join(refused[:10])}")
    if problems:
        raise ScopeError("; ".join(problems)[:1000])
    chosen: dict[str, dict] = {}
    if tags or cats or sevs:
        want_tags, want_cats, want_sevs = set(tags), set(cats), set(sevs)
        for e in idx["safe"]:
            if (tags or cats) and not (want_tags.intersection(e.get("tags") or [])
                                       or e["category"] in want_cats):
                continue
            if want_sevs and e["severity"] not in want_sevs:
                continue
            chosen[e["path"]] = e
    for i in ids:
        e = idx["by_id"][i]
        chosen[e["path"]] = e
    if not chosen:
        raise ScopeError("the selection matches no template")
    paths = [_template_path(idx["root"], rel) for rel in sorted(chosen)]
    return {"selection": {"tags": sorted(tags), "severities": [s for s in SEVERITIES if s in sevs],
                          "categories": sorted(cats), "template_ids": sorted(ids)},
            "paths": paths, "count": len(paths), "index_version": idx["version"],
            "network": any("network" in (e.get("protocols") or []) for e in chosen.values())}


def _public(e: dict) -> dict:
    return {k: e.get(k) for k in ("id", "name", "severity", "tags", "category", "protocols",
                                  "description")}


def list_templates(params: dict, templates_dir: str | None = None) -> dict:
    """Selectable templates only, filtered (every given filter must match) and paged."""
    idx = load_index(templates_dir)

    def many(key):
        return {x.strip() for v in params.get(key, []) for x in v.split(",") if x.strip()}
    q = " ".join(params.get("q", [""])).strip().lower()[:100]
    tags = {x.lower() for x in many("tags")}
    sevs = {x.lower() for x in many("severity")}
    cats = many("category")
    ids = many("ids")
    try:
        offset = max(0, int((params.get("offset") or ["0"])[0]))
        limit = max(1, min(MAX_PAGE, int((params.get("limit") or ["50"])[0])))
    except ValueError:
        raise ScopeError("offset and limit must be numbers") from None
    hits = []
    for e in idx["safe"]:
        if ids and e["id"] not in ids:
            continue
        if tags and not tags.intersection(e.get("tags") or []):
            continue
        if sevs and e["severity"] not in sevs:
            continue
        if cats and e["category"] not in cats:
            continue
        if q and q not in " ".join([e["id"], e.get("name") or "", " ".join(e.get("tags") or []),
                                    e.get("description") or ""]).lower():
            continue
        hits.append(e)
    return {"index_version": idx["version"], "total": len(hits), "offset": offset, "limit": limit,
            "items": [_public(e) for e in hits[offset:offset + limit]]}


def facets(templates_dir: str | None = None) -> dict:
    idx = load_index(templates_dir)

    def counted(d, key):
        return [{key: k, "count": n} for k, n in sorted(d.items(), key=lambda kv: (-kv[1], kv[0]))]
    return {"index_version": idx["version"], "total": len(idx["safe"]),
            "tags": counted(idx["tags"], "tag"), "categories": counted(idx["categories"], "category"),
            "severities": [{"severity": s, "count": idx["severities"].get(s, 0)} for s in SEVERITIES],
            "excluded": counted(idx["excluded"], "reason"), "unsafe_tags": list(UNSAFE_TAGS)}


def nuclei_command(profile: str, urls: str, out: str, templates: list[str] | None = None) -> list[str]:
    """The Nuclei argv. The exclusions, offline flags and rate limits are appended for every
    profile; only the template selection differs."""
    if profile == "CUSTOM":
        if not templates:
            raise ScopeError("a CUSTOM job has no templates")
        selection = [arg for path in templates for arg in ("-t", path)]
    else:
        selection = ["-t", TEMPLATES_DIR] + (
            ["-tags", "ssl,tls,http,headers,misconfig"] if profile == "TLS_WEB" else [])
    # -ni: no interactsh, so no out-of-band callbacks to the internet. -duc: never phone
    # home for template or binary updates — the templates are the snapshot baked into
    # the image. Intrusive, DoS, fuzzing and brute-force templates are always excluded.
    cmd = ["nuclei", "-l", urls, *selection, "-etags", ",".join(UNSAFE_TAGS),
           "-exclude-severity", "unknown", *NUCLEI_RATE, "-timeout", "10", "-retries", "1",
           "-ni", "-duc", "-silent", "-no-color", "-jsonl", "-o", out]
    if {"-itags", "-include-tags", "-it", "-include-templates"} & set(cmd):
        raise ScopeError("refusing a Nuclei command that would override the exclusions")
    return cmd


# ── state ───────────────────────────────────────────────────────────────────────────────

_lock = threading.Lock()
_jobs: dict[str, dict] = {}
_procs: dict[str, subprocess.Popen] = {}
_queue: "queue.Queue[str]" = queue.Queue()


def _tokens_path() -> str:
    return os.path.join(STATE_DIR, "tokens.json")


def _load_tokens() -> dict:
    try:
        with open(_tokens_path()) as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def _save_tokens(tokens: dict) -> None:
    os.makedirs(STATE_DIR, exist_ok=True)
    tmp = _tokens_path() + ".tmp"
    with open(tmp, "w") as fh:
        json.dump(tokens, fh)
    os.replace(tmp, _tokens_path())


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _client(headers) -> str | None:
    auth = headers.get("Authorization") or ""
    if not auth.startswith("Bearer "):
        return None
    d = _digest(auth[7:].strip())
    tokens = _load_tokens()
    for known in tokens:
        if hmac.compare_digest(known, d):
            return known
    return None


# ── tools ───────────────────────────────────────────────────────────────────────────────

def _version(cmd: list[str]) -> str | None:
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.TimeoutExpired):
        return None
    text = (out.stdout + out.stderr).strip()
    m = re.search(r"v?(\d+\.\d+\.\d+)", text)
    return m.group(1) if m else (text.splitlines()[0][:80] if text else None)


def versions() -> dict:
    out = {"nuclei": _version(["nuclei", "-version"]), "naabu": _version(["naabu", "-version"]),
           "trivy": _version(["trivy", "--version"]), "runner": "1.0"}
    try:
        with open(os.path.join(TEMPLATES_DIR, ".version")) as fh:
            out["nuclei_templates"] = fh.read().strip()
    except OSError:
        out["nuclei_templates"] = None
    try:
        with open(os.path.join(TRIVY_CACHE, "db", "metadata.json")) as fh:
            meta = json.load(fh)
        out["trivy_db_updated"] = meta.get("UpdatedAt")
        out["trivy_db_version"] = meta.get("Version")
    except (OSError, ValueError):
        out["trivy_db_updated"] = None
    return out


def _run(job_id: str, cmd: list[str], *, timeout: int) -> int:
    log(f"job {job_id}: {cmd[0]} started")
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                            start_new_session=True)       # its own group, so cancel kills children
    with _lock:
        _procs[job_id] = proc
    try:
        _out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        os.killpg(proc.pid, signal.SIGKILL)
        proc.wait()
        raise RuntimeError(f"{cmd[0]} exceeded its time limit")
    finally:
        with _lock:
            _procs.pop(job_id, None)
    if proc.returncode and _jobs[job_id]["status"] != "CANCELLED":
        tail = (err or b"").decode("utf-8", "replace").strip().splitlines()[-3:]
        log(f"job {job_id}: {cmd[0]} exited {proc.returncode}: {' | '.join(tail)}")
    return proc.returncode


def _read(path: str) -> tuple[str, bool]:
    """The tool's output, and whether it was cut at RESULT_LIMIT (then its last line may be a
    fragment, which the API drops instead of failing the scan)."""
    try:
        with open(path, "rb") as fh:
            data = fh.read(RESULT_LIMIT + 1)
    except OSError:
        return "", False
    return data[:RESULT_LIMIT].decode("utf-8", "replace"), len(data) > RESULT_LIMIT


def _network_targets(targets: list[dict]) -> list[str]:
    out = []
    for x in targets:
        if x["kind"] == "URL":
            out.append(urlsplit(x["value"]).hostname)
        else:
            out.append(x["value"])
    return sorted(set(out))


def _execute(job_id: str) -> None:
    job = _jobs[job_id]
    work = os.path.join(WORK_DIR, job_id)
    os.makedirs(work, exist_ok=True)
    profile, targets = job["profile"], job["targets"]
    tools = PROFILES[profile]
    if profile == "CUSTOM" and not job.get("network"):
        tools = ("nuclei",)
    deadline = time.time() + JOB_TIMEOUT
    results: dict = {}
    truncated: dict = {}
    steps = len(tools)

    def remaining() -> int:
        left = int(deadline - time.time())
        if left <= 0:
            raise RuntimeError("the job exceeded its time limit")
        return left

    for i, tool in enumerate(tools):
        if job["status"] == "CANCELLED":
            return
        job["progress"] = int(i * 100 / steps)
        if tool == "naabu":
            hosts = os.path.join(work, "hosts.txt")
            with open(hosts, "w") as fh:
                fh.write("\n".join(_network_targets(targets)) + "\n")
            out = os.path.join(work, "naabu.jsonl")
            ports = ["-top-ports", "1000"] if profile != "TLS_WEB" else \
                ["-p", "80,443,8000,8080,8443,8888,9443"]
            # -scan-type c: a plain TCP connect scan, so the container needs no raw-socket
            # capability (it runs with every capability dropped).
            _run(job_id, ["naabu", "-list", hosts, *ports, *NAABU_RATE, "-scan-type", "c",
                          "-json", "-silent", "-no-color", "-disable-update-check", "-o", out],
                 timeout=remaining())
            results["naabu"], truncated["naabu"] = _read(out)
        elif tool == "nuclei":
            urls = os.path.join(work, "urls.txt")
            lines = [x["value"] for x in targets if x["kind"] == "URL"]
            lines += [h for h in _network_targets([x for x in targets if x["kind"] != "URL"])]
            with open(urls, "w") as fh:
                fh.write("\n".join(sorted(set(lines))) + "\n")
            out = os.path.join(work, "nuclei.jsonl")
            _run(job_id, nuclei_command(profile, urls, out, job.get("templates")),
                 timeout=remaining())
            results["nuclei"], truncated["nuclei"] = _read(out)
        elif tool == "trivy":
            reports = []
            for n, x in enumerate(y for y in targets if y["kind"] == "IMAGE"):
                if job["status"] == "CANCELLED":
                    return
                out = os.path.join(work, f"trivy-{n}.json")
                _run(job_id, ["trivy", "image", "--cache-dir", TRIVY_CACHE, "--skip-db-update",
                              "--skip-java-db-update", "--offline-scan", "--no-progress",
                              "--scanners", "vuln,misconfig", "--format", "json",
                              "--output", out, x["value"]], timeout=remaining())
                raw, _cut = _read(out)
                if raw.strip():
                    reports.append(json.loads(raw))
            results["trivy"] = reports
    if job["status"] == "CANCELLED":
        return
    truncated = {k: True for k, v in truncated.items() if v}
    if truncated:
        log(f"job {job_id}: output of {', '.join(sorted(truncated))} cut at {RESULT_LIMIT} bytes")
    job["results"] = {"tools": results, "versions": versions(),
                      **({"truncated": truncated} if truncated else {})}
    job["progress"] = 100
    job["status"] = "COMPLETED"
    job["finished_at"] = time.time()


def _worker() -> None:
    while True:
        job_id = _queue.get()
        job = _jobs.get(job_id)
        if not job or job["status"] != "QUEUED":
            continue
        job["status"] = "RUNNING"
        job["started_at"] = time.time()
        try:
            _execute(job_id)
        except Exception as e:                                   # noqa: BLE001
            if job["status"] != "CANCELLED":
                job["status"] = "FAILED"
                job["error"] = str(e)[:500]
                log(f"job {job_id}: failed: {e!r}")
        finally:
            shutil.rmtree(os.path.join(WORK_DIR, job_id), ignore_errors=True)
            log(f"job {job_id}: {job['status']}")


def _reap() -> None:
    """Finished jobs are kept in memory for a day so the API can collect them, then dropped."""
    while True:
        time.sleep(600)
        cutoff = time.time() - 86400
        with _lock:
            for jid in [j for j, v in _jobs.items() if (v.get("finished_at") or time.time()) < cutoff]:
                _jobs.pop(jid, None)


# ── HTTP ────────────────────────────────────────────────────────────────────────────────

class Handler(BaseHTTPRequestHandler):
    server_version = "audit-rail-vapt/1.0"
    sys_version = ""

    def log_message(self, fmt, *args):                          # one line, no client details
        log(f"{self.command} {self.path.split('?')[0]} {args[1] if len(args) > 1 else ''}")

    def _send(self, code: int, body: dict) -> None:
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _body(self) -> dict:
        n = int(self.headers.get("Content-Length") or 0)
        if n > 1024 * 1024:
            raise ValueError("request too large")
        raw = self.rfile.read(n) if n else b"{}"
        out = json.loads(raw or b"{}")
        if not isinstance(out, dict):
            raise ValueError("expected a JSON object")
        return out

    def _job(self, client: str, job_id: str) -> dict | None:
        job = _jobs.get(job_id)
        return job if job and job["client"] == client else None

    def do_GET(self):                                           # noqa: N802
        client = _client(self.headers)
        if client is None:
            return self._send(401, {"error": "unauthorised"})
        path, _, query = self.path.partition("?")
        parts = path.strip("/").split("/")
        if parts == ["v1", "health"]:
            try:
                idx = load_index()
                index = {"version": idx["version"], "selectable": len(idx["safe"])}
            except ScopeError as e:
                index = {"error": str(e)}
            return self._send(200, {"status": "ok", "versions": versions(),
                                    "profiles": list(PROFILES), "queued": _queue.qsize(),
                                    "rate_limits": {"nuclei": NUCLEI_RATE, "naabu": NAABU_RATE},
                                    "template_index": index})
        if parts in (["v1", "templates"], ["v1", "templates", "facets"]):
            try:
                if len(parts) == 3:
                    return self._send(200, facets())
                return self._send(200, list_templates(parse_qs(query, max_num_fields=20)))
            except ScopeError as e:
                return self._send(503 if "rebuild" in str(e) else 400, {"error": str(e)})
            except ValueError:
                return self._send(400, {"error": "bad query"})
        if len(parts) in (3, 4) and parts[:2] == ["v1", "jobs"]:
            job = self._job(client, parts[2])
            if job is None:
                return self._send(404, {"error": "no such job"})
            if len(parts) == 3:
                return self._send(200, {"id": job["id"], "status": job["status"],
                                        "progress": job["progress"], "error": job.get("error")})
            if parts[3] == "results":
                if job["status"] != "COMPLETED":
                    return self._send(409, {"error": f"job is {job['status'].lower()}"})
                return self._send(200, job["results"])
        return self._send(404, {"error": "not found"})

    def do_POST(self):                                          # noqa: N802
        parts = self.path.split("?")[0].strip("/").split("/")
        try:
            body = self._body()
        except ValueError as e:
            return self._send(400, {"error": str(e)})
        if parts == ["v1", "pair"]:
            given = self.headers.get("X-Pairing-Key") or ""
            if not PAIRING_KEY or not hmac.compare_digest(given.encode(), PAIRING_KEY.encode()):
                return self._send(403, {"error": "bad pairing key"})
            token = secrets.token_urlsafe(32)
            with _lock:
                tokens = _load_tokens()
                tokens[_digest(token)] = {"label": str(body.get("label") or "")[:100],
                                          "created_at": time.time()}
                _save_tokens(tokens)
            return self._send(201, {"token": token})
        client = _client(self.headers)
        if client is None:
            return self._send(401, {"error": "unauthorised"})
        if parts == ["v1", "jobs"]:
            return self._submit(client, body)
        if parts == ["v1", "templates", "resolve"]:
            try:
                r = resolve_scope(body.get("scope"))
            except ScopeError as e:
                return self._send(503 if "rebuild" in str(e) else 400, {"error": str(e)})
            return self._send(200, {"selection": r["selection"], "resolved": r["count"],
                                    "network": r["network"], "index_version": r["index_version"]})
        if len(parts) == 4 and parts[:2] == ["v1", "jobs"] and parts[3] == "cancel":
            job = self._job(client, parts[2])
            if job is None:
                return self._send(404, {"error": "no such job"})
            if job["status"] in ("QUEUED", "RUNNING"):
                job["status"] = "CANCELLED"
                job["finished_at"] = time.time()
                with _lock:
                    proc = _procs.get(job["id"])
                if proc is not None:
                    try:
                        os.killpg(proc.pid, signal.SIGTERM)
                    except ProcessLookupError:
                        pass
            return self._send(200, {"id": job["id"], "status": job["status"]})
        return self._send(404, {"error": "not found"})

    def _submit(self, client: str, body: dict):
        profile = str(body.get("profile") or "").upper()
        if profile not in PROFILES:
            return self._send(400, {"error": f"profile must be one of {', '.join(PROFILES)}"})
        raw = body.get("targets") or []
        if not isinstance(raw, list) or not raw or len(raw) > MAX_TARGETS:
            return self._send(400, {"error": f"send 1–{MAX_TARGETS} targets"})
        resolved = None
        if profile == "CUSTOM":
            try:
                resolved = resolve_scope(body.get("scope"))
            except ScopeError as e:
                return self._send(400, {"error": str(e)})
        elif body.get("scope") is not None:
            return self._send(400, {"error": "a scope is only accepted with profile CUSTOM"})
        denied, names = denied_networks(), denied_names()
        targets, refused = [], []
        for x in raw:
            kind = str((x or {}).get("kind") or "").upper()
            try:
                if (profile == "CONTAINER_IMAGE") != (kind == "IMAGE"):
                    raise Refused(f"{x.get('value')}: a {kind} target does not fit profile {profile}")
                targets.append({"kind": kind, "value": check_target(kind, str(x.get("value") or ""),
                                                                    denied=denied, names=names)})
            except Refused as e:
                refused.append(str(e))
        job_id = str(uuid.uuid4())
        if refused:
            log(f"job {job_id}: rejected ({len(refused)} denied targets)")
            return self._send(200, {"id": job_id, "status": "REJECTED", "error": "; ".join(refused)[:500]})
        _jobs[job_id] = {"id": job_id, "client": client, "label": str(body.get("label") or "")[:100],
                         "profile": profile, "targets": targets, "status": "QUEUED", "progress": 0,
                         "error": None, "created_at": time.time(), "finished_at": None}
        if resolved:
            _jobs[job_id].update(templates=resolved["paths"], network=resolved["network"])
        _queue.put(job_id)
        out = {"id": job_id, "status": "QUEUED"}
        if resolved:
            out["scope"] = {"resolved": resolved["count"], "network": resolved["network"],
                            "index_version": resolved["index_version"]}
        return self._send(201, out)


def main() -> None:
    if not PAIRING_KEY:
        log("WARNING: VAPT_PAIRING_KEY is empty — no organisation can pair until it is set")
    os.makedirs(WORK_DIR, exist_ok=True)
    for _ in range(MAX_CONCURRENT):
        threading.Thread(target=_worker, daemon=True).start()
    threading.Thread(target=_reap, daemon=True).start()
    server = ThreadingHTTPServer((LISTEN, PORT), Handler)
    log(f"audit-rail-vapt listening on {LISTEN}:{PORT} (profiles: {', '.join(PROFILES)})")
    server.serve_forever()


if __name__ == "__main__":
    main()

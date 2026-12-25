"""A fake connector for the browser suite and the framework tests. No network at all.

Registered only when E2E_TEST_HOOKS=1 (the `_e2e_` prefix, see registry.py), so it can never
appear on a production Integrations tab. Its config drives what it emits:

- `variant`: changes the evidence payload, so a re-sync with a new variant is a "change";
- `fail`: "" | "auth" | "network" | "crash" | "partial", to exercise every failure path.
"""

from __future__ import annotations

from api.integrations.base import BaseConnector, ConnectorError, SyncContext, TestResult
from api.integrations.registry import ConnectorType, EvidenceKey, Field

TYPE = ConnectorType(
    key="_e2e_demo",
    display_name="Demo",
    category="SAAS_IDP",
    description="A test-only connector that produces predictable evidence, objects and hosts.",
    modes=("EXTERNAL", "BUNDLED"),
    credential_fields=(
        Field("api_key", "API key", type="password", required=True, secret=True),
    ),
    config_fields=(
        Field("variant", "Variant", help="Change it to make the next sync produce new content."),
        Field("fail", "Failure mode", type="select",
              options=(("", "None"), ("auth", "Auth"), ("network", "Network"),
                       ("crash", "Crash"), ("partial", "Partial"))),
    ),
    evidence_keys=(
        EvidenceKey("demo.settings", "Demo security settings",
                    "Settings as reported by the demo service.",
                    suggested_control_codes=("AM 3.a", "AM 5.a"), freshness_days=90),
    ),
    object_types=("demo.item",),
    emits_hosts=True,
    min_interval_minutes=15,
    setup_steps=("Any API key works; this connector never leaves the server.",),
)


class Connector(BaseConnector):
    def _maybe_fail(self, ctx: SyncContext) -> None:
        mode = ctx.config.get("fail") or ""
        if mode == "auth":
            raise ConnectorError("AUTH", "the demo service rejected the API key (401)",
                                 http_status=401, endpoint="/demo/settings")
        if mode == "network":
            raise ConnectorError("NETWORK", "cannot connect to demo.invalid")
        if mode == "crash":
            # Includes the key on purpose: the engine must redact it from logs and messages.
            raise RuntimeError(f"demo connector crashed with key {ctx.credentials.get('api_key')}")

    def test(self, ctx: SyncContext) -> TestResult:
        self._maybe_fail(ctx)
        return TestResult(True, "Connected to the demo service", {"variant": ctx.config.get("variant")})

    def sync(self, ctx: SyncContext) -> None:
        self._maybe_fail(ctx)
        variant = ctx.config.get("variant") or "a"
        ctx.emit_evidence("demo.settings", {"mfa_required": True, "variant": variant},
                          summary={"mfa_required": True, "variant": variant},
                          source_ref="/demo/settings")
        for i in range(3):
            ctx.emit_object("demo.item", f"item-{i}", {"n": i, "variant": variant},
                            display_name=f"Item {i}")
        for i in range(2):
            ctx.upsert_host(f"host-{i}", hostname=f"demo-{i}.local", ip_addresses=[f"10.0.0.{i + 1}"],
                            os_name="Ubuntu", os_version="22.04", status="ONLINE")
            ctx.record_check(f"host-{i}", "demo.av", "Antivirus running",
                             "PASS" if i == 0 else "FAIL", category="AV")
        if ctx.config.get("fail") == "partial":
            ctx.error("HTTP", "one demo endpoint answered 500", http_status=500,
                      endpoint="/demo/extra")

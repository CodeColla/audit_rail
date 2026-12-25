"""The bundled VAPT scanner (#69) as a #36 connector type: `vapt`, BUNDLED only.

The connection row holds the runner token (encrypted, AAD-bound to this tenant and row) and
gives the scanner a status, a Test button and sync history on the Integrations tab. Scans
themselves are started from Vulnerabilities → Scans, never from here; a "sync" only records the
runner's tool, template and vulnerability-database versions so stale offline data is visible.

The connection is created by `POST /api/vulnerabilities/vapt/enable`, which pairs with the
runner; the generic Connect form is not how this one is set up (see setup_steps).
"""

from __future__ import annotations

from api.integrations.base import BaseConnector, ConnectorError, SyncContext, TestResult
from api.integrations.registry import ConnectorType, EvidenceKey, Field

TYPE = ConnectorType(
    key="vapt",
    display_name="Bundled vulnerability scanner",
    category="BUNDLED_TOOL",
    description="AuditRail's own scanner (nuclei, naabu and Trivy, offline templates): port, "
                "TLS/web and container-image scans of the targets you approve. Results land in "
                "Vulnerabilities; you never see a third-party console.",
    modes=("BUNDLED",),
    requires_setting="VAPT_RUNNER_URL",
    credential_fields=(
        Field("runner_token", "Runner token", type="password", required=True, secret=True,
              help="Issued by the scanner when bundled scanning is enabled. You do not type it."),
    ),
    evidence_keys=(
        EvidenceKey("vapt.scanner_versions", "Vulnerability scanner versions",
                    "The bundled scanner's tool versions and the dates of its offline "
                    "templates and vulnerability database.",
                    suggested_control_codes=(), freshness_days=90),
    ),
    object_types=("vapt.runner",),
    min_interval_minutes=60,
    setup_steps=(
        "Start the scanner on the AuditRail host: _docker/scripts/service_ctl.sh start 6 "
        "(compose profile `vapt`). See _docker/VAPT.md.",
        "Set VAPT_RUNNER_URL and VAPT_PAIRING_KEY in the API env file and restart the API.",
        "Open Vulnerabilities → Scans and choose “Enable bundled scanning”.",
    ),
    docs_path="_docker/VAPT.md",
)


def _versions(health: dict) -> dict:
    return {k: health.get(k) for k in sorted(health) if k in (
        "runner_version", "tools", "nuclei_templates", "trivy_db")}


class Connector(BaseConnector):
    def _health(self, ctx: SyncContext) -> dict:
        token = ctx.credentials.get("runner_token")
        if not token:
            raise ConnectorError("CONFIG", "no runner token stored; re-enable bundled scanning")
        ctx.http.headers["Authorization"] = f"Bearer {token}"
        data = ctx.http.get_json("/v1/health")
        if not isinstance(data, dict):
            raise ConnectorError("PARSE", "the scanner's health answer is not an object",
                                 endpoint="/v1/health")
        return data

    def test(self, ctx: SyncContext) -> TestResult:
        h = self._health(ctx)
        return TestResult(True, "The bundled scanner is up", _versions(h))

    def sync(self, ctx: SyncContext) -> None:
        h = self._health(ctx)
        versions = _versions(h)
        ctx.emit_object("vapt.runner", "runner", versions, display_name="Bundled scanner")
        ctx.emit_evidence("vapt.scanner_versions", versions, summary=versions,
                          source_ref="/v1/health")

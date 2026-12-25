"""The contract every catalogue test codes against (#37).

A test is a `TestDef`: identity, the data source it reads, the controls it proves by default,
its tunable thresholds and an `evaluate(ctx) -> Outcome` function. Evaluators only READ what the
integrations already collected (connector objects, hosts, host checks, evidence snapshots, the
vulnerability register); they never make HTTP calls, so a run is one short transaction.

An evaluator answers PASS or FAIL. It raises `CannotEvaluate` when the data it needs is not
there (a GitHub token that cannot see 2FA, an unreachable Wazuh indexer) — that run is ERROR —
and `NotApplicable` when there is nothing for it to judge (no Windows or macOS host to check for
disk encryption) — that run is SKIP. Any other exception is also an ERROR run; the engine never
lets one escape.
"""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field
from typing import Any, Callable

RESULTS = ("PASS", "FAIL", "ERROR", "SKIP")
#: A run records at most this many failing items; `details.failing_total` keeps the real count.
MAX_REFS = 200
REF_KINDS = ("connector_object", "host", "vulnerability", "evidence")


class CannotEvaluate(Exception):
    """The source is connected but the data this test needs is missing or unreadable."""


class NotApplicable(Exception):
    """Nothing in scope for this test (e.g. no host of a platform it checks)."""


@dataclass(frozen=True)
class Param:
    name: str
    label: str
    default: int
    minimum: int
    maximum: int
    unit: str = ""


@dataclass
class Outcome:
    result: str                                 # PASS | FAIL
    summary: str
    details: dict = field(default_factory=dict)
    failing: list[dict] = field(default_factory=list)


@dataclass
class EvalContext:
    conn: Any
    tenant_id: str
    params: dict
    connector_ids: list[str]
    now: str                                     # iso_ts, seconds, UTC

    @property
    def today(self) -> str:
        return self.now[:10]

    def hours_ago(self, hours: int) -> str:
        base = dt.datetime.strptime(self.now, "%Y-%m-%dT%H:%M:%SZ")
        return (base - dt.timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")

    def days_ago(self, days: int) -> str:
        return self.hours_ago(24 * days)


@dataclass(frozen=True)
class TestDef:
    key: str
    name: str
    description: str
    source_type: str
    evaluate: Callable[[EvalContext], Outcome]
    default_control_codes: tuple[str, ...] = ()
    parameters: tuple[Param, ...] = ()
    default_interval_minutes: int = 1440

    __test__ = False      # not a pytest test class, despite the name

    def params(self, overrides: dict | None) -> dict:
        """The catalogue defaults with the organisation's overrides, each clamped to its range,
        so a bad stored value can never make a test meaningless."""
        out = {}
        for p in self.parameters:
            v = (overrides or {}).get(p.name, p.default)
            try:
                v = int(v)
            except (TypeError, ValueError):
                v = p.default
            out[p.name] = min(max(v, p.minimum), p.maximum)
        return out

    def public(self) -> dict:
        return {"key": self.key, "name": self.name, "description": self.description,
                "source_type": self.source_type,
                "default_control_codes": list(self.default_control_codes),
                "default_interval_minutes": self.default_interval_minutes,
                "parameters": [{"name": p.name, "label": p.label, "default": p.default,
                                "minimum": p.minimum, "maximum": p.maximum, "unit": p.unit}
                               for p in self.parameters]}


def ref(kind: str, id_: str, label: str | None = None, **extra) -> dict:
    out = {"kind": kind, "id": id_, "label": label or id_}
    out.update({k: v for k, v in extra.items() if v is not None})
    return out


def pct(n: int, total: int) -> float:
    return round(100.0 * n / total, 1) if total else 0.0


def plural(n: int, word: str, many: str | None = None) -> str:
    return f"{n} {word if n == 1 else (many or word + 's')}"

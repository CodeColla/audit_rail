"""Certificates, licences and subscriptions (#68): the expiry badge and the alert thresholds.

Shared by the router (badges, filters, summary, report) and the expiry job, so both agree on
what "expiring within 30 days" means. The badge is computed on every read and never stored:
a stored badge would go stale at midnight with nothing to refresh it.
"""

from __future__ import annotations

import datetime as dt

KINDS = ("TLS_CERTIFICATE", "SOFTWARE_LICENSE", "SUBSCRIPTION", "OTHER")
LIFECYCLES = ("ACTIVE", "RENEWED", "RETIRED")

#: Every badge the API can return, most urgent first. The summary endpoint counts each one.
BADGES = ("expired", "expiring_30", "expiring_60", "expiring_90", "valid", "no_expiry",
          "renewed", "retired")

#: Days before expiry at which the renewal owner is told. 0 = the day it expires (or later).
THRESHOLDS = (90, 60, 30, 0)


def utc_today() -> dt.date:
    return dt.datetime.now(dt.timezone.utc).date()


def days_left(expiry_date: str | None, today: dt.date) -> int | None:
    if not expiry_date:
        return None
    return (dt.date.fromisoformat(expiry_date[:10]) - today).days


def badge(lifecycle_status: str, expiry_date: str | None, today: dt.date) -> str:
    if lifecycle_status == "RENEWED":
        return "renewed"
    if lifecycle_status == "RETIRED":
        return "retired"
    left = days_left(expiry_date, today)
    if left is None:
        return "no_expiry"
    if left < 0:
        return "expired"
    if left <= 30:
        return "expiring_30"
    if left <= 60:
        return "expiring_60"
    if left <= 90:
        return "expiring_90"
    return "valid"


def crossed_thresholds(left: int) -> list[int]:
    """The thresholds a certificate with `left` days to go has reached, widest first."""
    return [th for th in THRESHOLDS if left <= th]

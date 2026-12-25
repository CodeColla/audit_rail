"""Automated control tests and drift alerts (#37).

  base.py       the TestDef / Outcome contract a catalogue test codes against
  catalog/      the tests themselves, one module per source pack, auto-discovered
  sources.py    is the source connected, and is its data current (SKIP / ERROR rules)
  data.py       read helpers over the collected integration data
  engine.py     run, drift, exceptions, findings, alerts; the per-tenant scheduled pass

The scheduler entry point is api/jobs/control_tests.py; the HTTP surface is
api/routers/control_tests.py; readiness reads engine.tests_by_control().
"""

"""Per-tenant background jobs (1.4.0). Each module exposes a function that run_maintenance
(api/domain/tasks_engine.py) calls inside the tenant's own `tenant_scope` and transaction."""

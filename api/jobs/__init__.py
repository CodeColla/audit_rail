"""Background jobs that run per tenant (1.4.0).

Per-tenant maintenance jobs (#68 certificate expiry, #66 risk reviews) expose a function that
`api.domain.tasks_engine.run_maintenance` calls inside the tenant's own `tenant_scope` and
transaction.
"""

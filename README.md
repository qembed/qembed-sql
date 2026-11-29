# Qembed SQL

PostgreSQL schema, migrations, verifier components and database-side security/integrity tests for Qembed.

## Project status

See [SQL_PROJECT_REPORT.md](SQL_PROJECT_REPORT.md) for current architecture, completed work, verified CI evidence, QSA-003 release gates and unresolved risks.

## Validation target

Current SQL CI target: PostgreSQL 19 + pgvector 0.8.7. QSA-003's approved verifier target is PostgreSQL 19 on Ubuntu 24.04 LTS x86_64.

A green smoke or prototype workflow is not production approval. QSA-003 remains IN_PROGRESS; do not apply the draft signed-context migration to a live deployment.

## Main implementation areas

- `qembed_m0_v2_3_3_clean_schema.sql` — clean-install schema
- `migrations/` — incremental migration candidates
- `tests/` — PostgreSQL smoke and regression tests
- `.github/workflows/` — CI validation and release-evidence workflows

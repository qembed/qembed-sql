# SQL Markdown documentation audit

**Baseline:** `master` after the SQL project-report consolidation merge
**Inventory:** 16 Markdown files (recursive tree, 2026-11-30)
**Purpose:** per-file disposition before archival or deletion.

## Disposition rules

- **KEEP — normative:** accepted architecture, schema/security contract, acceptance requirement, remediation decision or release gate.
- **KEEP — evidence:** verifier feasibility, migration, provenance, smoke-test or audit evidence.
- **KEEP — operational:** repository entry point or project status report.
- **REVIEW — consolidation candidate:** historical status text may be summarized in `SQL_PROJECT_REPORT.md`, but removal requires migration of unique findings/evidence and a verified inbound-link scan.

No file is deleted or moved by this audit. The SQL documents include normative requirements and release restrictions; a report summary does not supersede their detailed contracts.

## File-by-file inventory

| File | Disposition | Reason |
|---|---|---|
| `README.md` | KEEP — operational | Short entry point linking to the primary report and validation target. |
| `SQL_PROJECT_REPORT.md` | KEEP — primary | Canonical current status, architecture scope, CI evidence, QSA-003 gates and open risks. |
| `ADR_RT-039_to_RT-047.md` | KEEP — normative | Accepted RT-039…RT-048 decisions for snapshot bytes, leases/fencing, bindings, definer roles, encrypted payloads, retention, tenant erasure and M1a boundaries. |
| `ADR_RT-049_Caller_Memory_RLS.md` | KEEP — normative with evidence caveat | Caller-level memory RLS decision; its own status notes PostgreSQL execution evidence was pending at that revision. Do not silently upgrade that historical status. |
| `ADR_RT-049_Principal_Caller_Delegation.md` | KEEP — normative | Principal-to-Caller delegation, revocation race and Rust integration contract; also defines the explicit legacy-GUC trust boundary. |
| `ADR_RT-050_Cryptographically_Verified_Transaction_Context.md` | KEEP — normative architecture | Signed transaction-context trust model, database integration requirements, residual risks and decision gates. |
| `ADR_RUST-044_Identical_Content_Version_Deduplication.md` | KEEP — normative | Accepted identical-content version semantics and required application tests; no DDL change. |
| `Qembed_M0_v2_3_3_Finalization_Addendum.md` | KEEP — normative source | Frozen M0 v2.3.3 architecture/acceptance consolidation and explicit priority rules. |
| `acceptance_T-01_to_T-64.md` | KEEP — acceptance source | Canonical acceptance IDs, regression cases, failure-injection matrix and evidence boundaries. |
| `SECURITY_AND_INTEGRITY_REMEDIATION_ROADMAP.md` | KEEP — active remediation source | QSA-001…QSA-012 findings, priorities, statuses and follow-up; not just a duplicate project-status roadmap. |
| `sql_remediation_backlog_rust_compatibility.md` | KEEP — audit evidence | AUDIT-001…010 compatibility backlog and SQL-to-Rust contract reconciliation; preserve original findings and their dispositions. |
| `docs/QSA-003_LEGACY_GUC_CONSUMER_MAP.md` | KEEP — security/migration contract | Exact legacy identity-GUC consumer map, current-risk regression and required migration contract. |
| `docs/QSA-003_MINIMAL_VERIFIER_PROTOTYPE.md` | KEEP — feasibility evidence | Ed25519 verifier design, PostgreSQL 19 probes, fuzzing and explicit prototype limitations. |
| `docs/QSA-003_RELEASE_GATES_PLAN.md` | KEEP — release contract | Detailed RG-01…RG-06 acceptance criteria and explicit production-approval gates. |
| `docs/QSA-003_SIGNED_CONTEXT_RLS_MIGRATION.md` | KEEP — migration contract | Candidate migration behavior, installation order and rollout warning; explicitly not production-approved. |
| `docs/QSA003_BUILD_PROVENANCE.md` | KEEP — build evidence | Exact toolchain/provenance claims and their evidence boundaries; not a release approval. |

## Link and deletion gate

The inventory and document headings/content were reviewed. The SQL docs include cross-links between the Principal/Caller ADR, the legacy-GUC consumer map and RT-050. Code-search absence is not accepted as proof of no inbound Markdown links. Before any removal:

1. enumerate inbound Markdown links across all 16 files;
2. inspect workflow path filters and scripts for document references;
3. transfer unique QSA findings, T-01…T-64 assertions, ADR decisions, migration warnings, verifier limitations and exact CI evidence;
4. update and verify links;
5. run the SQL PostgreSQL smoke workflow and any affected provenance workflow.

**Audit outcome:** no safe deletion is approved in this pass. All 16 files currently carry unique normative, audit, acceptance, migration or evidence content. Keep them as the detailed reference set; the project report remains the concise current-status entry point.

## Technical cross-reference pass (2026-11-30)

- Checked relative Markdown links across all 16 Markdown files in the repository tree. Every discovered relative link target exists; no broken local Markdown links were found in this pass.
- Inspected all nine GitHub Actions workflow files and all six shell/Python helper scripts. Workflow references to migrations, tests and helper scripts resolve to files in the current tree; the root clean-schema path is explicitly used by README.md, tests/run_smoke.sh and the RT-058/RT-061/RT-062/RT-063 migration smoke scripts.
- Compared Git blob identities across the complete repository tree. No two files share an identical blob SHA; there are no exact byte-for-byte duplicate files.
- Two files shared the basename `qembed_m0_v2_3_3_clean_schema.sql`, but they were not byte-identical duplicates. The repository-root copy is the current PostgreSQL 19 / pgvector 0.8.7 candidate (2,686 lines); the nested copy was an older PostgreSQL 15+ / pgvector 0.8 candidate (2,044 lines), last updated on 2026-11-21, while the root copy continued to evolve through 2026-11-29.
- The repository README, smoke harness and RT-058/RT-061/RT-062/RT-063 migration smoke scripts all use the root schema. The nested path was not referenced by the 16 Markdown files, nine workflows or six shell/Python helper scripts inspected. The repository code-search index is not enabled, so this finding is limited to those inspected surfaces.

**Resolved disposition:** removed the nested historical schema copy. It was stale relative to the repository's current approved PostgreSQL 19 / pgvector 0.8.7 target, was not used by the repository's documented validation paths, and duplicated the role of the root clean-install schema with older compatibility behavior. The root schema remains unchanged and is the only documented clean-install entry point.

## Tracked-file cleanup pass (2026-11-30)

- Removed `qembed/qembed-sql/qembed_m0_v2_3_3_clean_schema.sql`, the stale nested schema candidate described above. Kept the repository-root `qembed_m0_v2_3_3_clean_schema.sql` used by README and smoke validation.
- No migrations, acceptance tests, verifier source, workflow files, PDF source specifications, or normative ADRs were removed.
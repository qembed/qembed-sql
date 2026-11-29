# Qembed SQL — SQL project report

> Living project record. This file is the primary status, implementation-history, release-gate, and test-evidence document for the SQL repository.
>
> Last reconciled: 2026-11-30. Repository baseline: `master` at `207509413d32dfec819b843367c82b7a2e9f7ad7`.

## 1. Current status

The repository contains the PostgreSQL schema, verifier implementation/prototype, migrations, security policies and SQL smoke/acceptance tests used by Qembed.

- The current CI validation target for the SQL repository is PostgreSQL 19 + pgvector 0.8.7.
- QSA-003 remains **IN_PROGRESS** and is **not production-approved**.
- The QSA-003 supported target tuple has been approved and exercised by dedicated CI: PostgreSQL 19 on Ubuntu 24.04 LTS x86_64.
- The deployment model and package format are not yet decided.
- A passing smoke suite, verifier prototype, fuzz campaign or provenance groundwork does not by itself authorize production deployment.

## 2. Scope and architecture

The SQL repository owns database-side schema and enforcement:

- clean-install schema and migration candidates;
- tenant isolation, RLS, roles, grants and SECURITY DEFINER boundaries;
- append-only/event/outbox and retention invariants;
- invocation/task/knowledge persistence and integrity constraints;
- cryptographic transaction-context verifier integration;
- SQL smoke, migration, security and compatibility evidence.

The Rust repository remains the source of application/domain contracts. SQL changes that alter those contracts require an explicit cross-repository architecture decision; SQL must not silently redefine Rust behavior.

## 3. Completed work and recorded decisions

| Area | Recorded outcome | Evidence/status |
|---|---|---|
| Rust/SQL physical compatibility | AUDIT-001…010 compatibility work recorded as applied in the SQL README | Verify current source and dedicated regression tests before treating each item as production-certified |
| Tenant RLS and role separation | RLS policies, restricted runtime/worker/definer roles and negative isolation probes | SQL smoke and remediation records |
| Caller memory isolation | ADR RT-049; Caller-scoped episodic-memory policies and child-row visibility rules | Smoke test added; original ADR notes PostgreSQL execution evidence was pending at its revision |
| Signed transaction context | RT-050 accepted architecture; Rust ContextIssuer integration and SQL verifier/migration candidate | Candidate migration is not production-approved |
| Verifier and fuzzing | Native Ed25519 verifier prototype, RFC 8032 checks, least-privilege/RLS InitPlan probes and retained ASan/UBSan fuzz campaign | QSA-003 workflow evidence below |
| QSA-003 target matrix | PostgreSQL 19 / Ubuntu 24.04 LTS / x86_64 fixed and tested | PR #106 merged |

## 4. Verified test and CI evidence

### Latest SQL smoke on master

- Commit: [`207509413d32dfec819b843367c82b7a2e9f7ad7`](https://github.com/qembed/qembed-sql/commit/207509413d32dfec819b843367c82b7a2e9f7ad7)
- Workflow run: [SQL PostgreSQL smoke #46306670373](https://github.com/qembed/qembed-sql/actions/runs/46306670373)
- Result: PostgreSQL 19 / pgvector 0.8.7 job succeeded.
- Successful steps included the PostgreSQL smoke suite, signed-context verifier build, RT-058 incremental migration smoke, RT-061 caller erasure/restore replay and append-only ledger smoke, RT-062 reservation sweeper migration smoke, and RT-063 knowledge revision pinning/GC migration smoke.
- Do not attach a test count to this run unless the workflow output/artifact for this exact run is inspected.

### QSA-003 verifier and approved target

- PR head: [`60ee4180f330f55bafc92f80404341a853f38132`](https://github.com/qembed/qembed-sql/commit/60ee4180f330f55bafc92f80404341a853f38132)
- Verifier workflow: [run #46305297441](https://github.com/qembed/qembed-sql/actions/runs/46305297441) — success.
- Approved target job asserted Ubuntu 24.04 and x86_64, installed PostgreSQL 19 on the Ubuntu host, built/installed the verifier, and passed RFC 8032, least-privilege, RLS InitPlan and transaction-bound context/JCS issuer probes.
- The same workflow passed the bounded verifier fuzz job and the 10-minute ASan/UBSan libFuzzer campaign with retained corpus/crash/environment artifacts.
- SQL smoke PR run: [#46305304134](https://github.com/qembed/qembed-sql/actions/runs/46305304134) — success.

### Evidence discipline

Record exact commit, workflow run, PostgreSQL/pgvector versions, role, test file/command and result. A successful smoke run does not prove every acceptance assertion or every migration lifecycle. Do not claim PG15/16 compatibility based on PG19-only CI.

## 5. QSA-003 release gates

| Gate | Current status | Remaining work |
|---|---|---|
| RG-01 supported target | Target tuple approved and dedicated CI passed | Decide deployment model; distinguish build/install compatibility from functional support |
| RG-02 ABI/binary compatibility | OPEN | Define ABI surface and compatibility rules; add tests for the approved target |
| RG-03 build provenance | Implementation groundwork exists | Run and retain successful provenance evidence for the exact release candidate; define artifact/registry retention and recovery ownership |
| RG-04 packaging and update lifecycle | OPEN | Choose package/container/distribution model, dependencies, signing, install/upgrade/rollback and support ownership |
| RG-05 independent security review | OPEN | Obtain independent review and disposition findings |
| RG-06 external adversarial retest | OPEN | Retest final merged release candidate and record evidence |

QSA-003 must remain IN_PROGRESS until all required gates are evidenced and explicitly accepted. Prototype/fuzz success does not close the production release.

## 6. Open risks and decisions

1. **Deployment model:** self-managed package, container image or another channel remains undecided.
2. **Package format and lifecycle:** signing, installation, upgrade, rollback, dependency and retention policy remain open.
3. **ABI contract:** public binary/extension interface and compatibility policy are not yet specified as a release contract.
4. **Production verifier migration:** the signed-context RLS migration remains a candidate; do not apply to a live deployment without completing the documented prerequisites and rollout gates.
5. **Independent security review and adversarial retest:** still required.
6. **Compatibility claims:** current QSA-003 target is PostgreSQL 19 on Ubuntu 24.04 LTS x86_64 only. Do not infer support for other PostgreSQL majors, Linux distributions/releases, OS families or architectures.

## 7. Documentation policy

This report is the primary SQL project-status and work-history document.

- `README.md` is a short entry point and must not duplicate a long roadmap or claim unsupported compatibility.
- Normative addenda, accepted ADRs, acceptance assertions, migration contracts and security decisions are retained as reference material until their operative content and precedence are represented here or in a successor contract.
- Historical remediation reports and duplicate progress documents may be removed only after their unique findings, dispositions, tests, PR/commit links, CI runs and remaining risks have been transferred.
- SQL schema, migrations, test scripts, CI workflows and verifier source are implementation artifacts, not documentation cleanup candidates.
- A candidate migration is not a production authorization.

## 8. Evidence update format

For each completed SQL task, record:

1. task/finding/gate ID and scope;
2. schema, migration, role/policy or verifier changes;
3. PR URL and merge commit;
4. exact CI run and PostgreSQL/pgvector target;
5. test files/commands and passed/failed/skipped counts when available;
6. unresolved findings, rollout restrictions and follow-up.

Keep implementation status, test evidence and production approval as separate fields.

# QSA-003 — production release gates and execution plan

**Status:** Planning baseline; QSA-003 remains IN_PROGRESS and is not production-approved.  
**Scope:** The native PostgreSQL Ed25519 verifier and the signed transaction-context/RLS integration tracked by QSA-003.  
**Baseline:** `master` after SQL PR #104, commit `543e01cc4340daf376d45891b85e043941b56030`.  
**Rule:** Passing prototype CI, fuzzing, or build-provenance checks is evidence for the tested candidate only. It does not by itself authorize production deployment or close QSA-003.

## 1. Current position

The following evidence is already present:

- **Verifier functional/integration probes:** PostgreSQL 19 build, RFC 8032 vector, least-privilege/RLS InitPlan checks, and transaction-bound JCS issuer probe pass in the QSA-003 workflow.
- **Fuzzing:** SQL PR #104 is merged. Its exact-head CI passed the 60-second ASan/UBSan smoke campaign and the 10-minute ASan/UBSan libFuzzer campaign. The corpus, crash directory, log, and environment metadata were uploaded as a 90-day artifact. The corresponding SQL PostgreSQL smoke workflow also passed.
- **Build provenance groundwork:** `docs/QSA003_BUILD_PROVENANCE.md` and `.github/workflows/qsa003-build-provenance.yml` already define a digest-pinned archived OCI toolchain, two independent builds, byte-for-byte comparison, GitHub build-provenance attestation, verification, and evidence artifact retention. This is an implementation candidate, not yet a recorded release acceptance on the final release candidate.
- **Candidate boundary:** `docs/QSA-003_MINIMAL_VERIFIER_PROTOTYPE.md` and `docs/QSA-003_SIGNED_CONTEXT_RLS_MIGRATION.md` explicitly state that the native verifier and signed-context migration remain candidates, not production-approved rollout artifacts.

The following release gates remain open:

| Gate | Current status | What is still missing |
|---|---|---|
| Extended fuzz evidence | **Completed for current master baseline** | Preserve the resulting artifact and promote any discovered crash into a regression test; continue corpus maintenance for later code changes |
| Build provenance | **Implemented; release acceptance pending** | Run and retain successful provenance evidence for the selected release candidate; document registry/artifact retention and recovery ownership |
| ABI and binary compatibility | **Not yet specified as a release contract** | Define supported ABI surface and compatibility rules; test them across the approved PostgreSQL/OS/architecture targets |
| PostgreSQL support matrix | **Decision and validation pending** | Explicitly approve supported major versions; PostgreSQL 19 is the currently evidenced target, not proof of a wider support range |
| Packaging and update lifecycle | **Policy pending** | Define package format, dependency constraints, signing, install/upgrade/rollback and support ownership |
| Independent security review | **External review pending** | Obtain a review by a reviewer independent of the implementation and close or explicitly disposition findings |
| External adversarial retest | **Pending** | Re-run attacker-oriented scenarios against the final merged release candidate and record evidence |

## 2. Workstreams and acceptance criteria

### RG-01 — Approve the support and deployment target

**Purpose:** Avoid inventing compatibility promises from the fact that one CI target currently passes.

**Work:**
- Supported PostgreSQL major version: **PostgreSQL 19 only**. No other PostgreSQL major is in scope.
- Supported operating-system family and architecture: **Linux x86_64 only**. Other operating systems and CPU architectures are out of scope.
- Supported Linux distribution and release: **Ubuntu 24.04 LTS only** (x86_64). Other Linux distributions and releases are out of scope.
- Record whether support means build/install compatibility, functional test coverage, or both.
- Identify the production deployment model (self-managed package, container image, or another explicitly chosen distribution channel).
- Record exclusions and the policy for adding/removing a supported target.

**Acceptance:**
- The approved scope is PostgreSQL 19 on Linux x86_64 only; all other PostgreSQL majors, operating-system families and CPU architectures are unsupported.
- The approved concrete target is **Ubuntu 24.04 LTS x86_64**; other Linux distributions and releases are unsupported.
- CI matrix entries are derived from PostgreSQL 19 on Ubuntu 24.04 LTS x86_64.
- The dedicated target job asserts Ubuntu 24.04 and x86_64, installs PostgreSQL 19 on the host, builds/installs the verifier, and runs RFC 8032, least-privilege, RLS InitPlan and transaction-context/JCS issuer probes.
- PostgreSQL 19 is the only PostgreSQL target requiring validation; no cross-major compatibility claim is made.

**Dependency:** Must precede final ABI matrix and packaging decisions.

### RG-02 — Define and verify the native ABI contract

**Purpose:** Make the binary compatibility boundary explicit. Reproducible builds do not, by themselves, establish ABI compatibility.

**Work:**
- Inventory the extension's externally visible SQL objects, C symbols, PostgreSQL extension control/version metadata, shared-library dependencies and required libsodium ABI/SONAME.
- Decide which parts are private implementation details and which form a supported interface.
- Define compatibility expectations across PostgreSQL major upgrades. Do not assume a PostgreSQL extension binary is portable across major versions.
- Define extension versioning and whether SQL upgrade scripts are required between released extension versions.
- Add automated checks for the agreed exported-symbol/API surface and dependency constraints where technically applicable.
- Exercise build, install, load, function calls and extension upgrade paths for every approved target from RG-01.

**Acceptance:**
- A versioned ABI/compatibility statement is reviewed and committed.
- The approved target matrix passes build, install, load and verifier behavior tests.
- An extension upgrade test proves the supported old-to-new path; if no in-place upgrade is supported, the documented replacement/reinstall procedure is tested.
- No binary is described as cross-major compatible unless that exact compatibility has been demonstrated.

**Dependency:** RG-01.

### RG-03 — Complete build provenance for release artifacts

**Purpose:** Tie a released binary to reviewed source and a known build environment.

**Existing implementation:** `docs/QSA003_BUILD_PROVENANCE.md` and `.github/workflows/qsa003-build-provenance.yml`.

**Work:**
- Run the provenance workflow against the exact release-candidate commit after the final ABI and supported-target changes.
- Confirm both independent builds use the exact pinned OCI digest and produce byte-identical binaries and toolchain fingerprints.
- Verify the GitHub attestation and retain the binary, SHA-256 manifest, package inventory, toolchain fingerprint and provenance summary.
- Confirm the archived GHCR toolchain package is access-controlled and has an identified preservation/restore owner; digest pinning alone does not prevent package deletion.
- If the approved support matrix contains more than one PostgreSQL major or target architecture, decide whether each target requires its own pinned toolchain and attested artifact.

**Acceptance:**
- A successful provenance workflow is linked to the exact release-candidate commit.
- Independent builds match byte-for-byte for each artifact covered by the policy.
- Attestation verification succeeds and the subject digest matches the retained binary.
- Toolchain image digest and required evidence are recorded in the release record.
- Registry retention and access responsibilities are documented.

**Dependencies:** RG-01 and RG-02. The current workflow is PostgreSQL 19-specific and must not be represented as covering untested targets.

### RG-04 — Define packaging, installation and update policy

**Purpose:** Ensure operators can install, upgrade, roll back and maintain the native extension safely.

**Work:**
- Select the distribution format and repository/channel for each approved OS target.
- Define package name, versioning, ownership, installation paths, PostgreSQL server-development/runtime dependencies and libsodium runtime dependency constraints.
- Define package signing, checksum publication, provenance/attestation verification and release publication permissions.
- Define clean install, upgrade, rollback, uninstall and PostgreSQL major-upgrade procedures.
- Define how a libsodium ABI/security update is handled and how incompatible extension/library combinations fail safely.
- Document service restart/backend lifecycle requirements for replacing a loaded shared library.
- Define vulnerability response, supported release lifetime and artifact retention.

**Acceptance:**
- A clean environment can install the package using the documented operator procedure.
- Automated tests cover clean install, supported upgrade, rollback/recovery and dependency failure behavior.
- Package signature/checksum and build provenance can be verified before installation.
- The operator guide states supported targets, required privileges, restart requirements and recovery steps.
- No package is published as production-ready before RG-01 through RG-03 are satisfied for that target.

**Dependencies:** RG-01, RG-02 and RG-03.

### RG-05 — Independent security review

**Purpose:** Obtain a security assessment independent of the implementation work.

**Review scope:**
- C verifier implementation and shared verifier core, including input lengths, pointer/bytea handling, error paths and libsodium use.
- PostgreSQL extension boundary: SQL-visible functions, grants, schema ownership, loading behavior and runtime privileges.
- Signed-context verification and key lifecycle assumptions that are in the SQL candidate.
- Transaction/backend/database/deployment binding, expiry and replay controls.
- RLS and SECURITY DEFINER consumers, including the threat model for legacy identity GUCs.
- Build, dependency and packaging assumptions relevant to the attack surface.

**Work:**
- Select and record an independent reviewer and the exact source commit/revision reviewed.
- Provide source, threat model, test instructions, fuzz corpus/artifacts and build provenance.
- Track each finding with severity, affected component, reproduction, owner and disposition.
- Fix findings in separate reviewable PRs and request reviewer confirmation for material fixes.
- Explicitly record accepted residual risks with rationale and project-owner approval; do not silently downgrade or close findings.

**Acceptance:**
- A written review report identifies scope, revision, methods, findings and limitations.
- No unresolved Critical/High finding remains.
- Medium/Low findings are fixed or explicitly accepted by the project owner with rationale and compensating controls.
- Reviewer confirms closure of required findings against the corrected revision.

**Dependency:** A stable release-candidate implementation and RG-03 evidence should be available. Review may begin earlier, but final sign-off must identify the final reviewed revision.

### RG-06 — External adversarial retest

**Purpose:** Independently attempt to violate the security properties after remediation.

**Work:**
- Use an independent tester or team, not solely the implementation author.
- Retest malformed and boundary signature/key/message inputs, oversized payloads, invalid encodings and error paths.
- Attempt signature/context substitution, forged legacy GUC identity, cross-tenant access, principal/caller confusion, token expiry and replay across transactions/backends/databases/deployments.
- Test transaction commit/rollback/savepoint behavior and connection/backend reuse.
- Test least-privilege boundaries using the actual runtime role, not only superuser or schema-owner sessions.
- Include supported PostgreSQL targets from RG-01 and the packaged artifact from RG-04.
- Record exact commit, package digest, database version, role, test procedure and result for every scenario.

**Acceptance:**
- A written retest report identifies the tested release-candidate commit and package/binary digests.
- All required negative security assertions pass on every supported target.
- New findings are tracked and fixed; material fixes trigger focused retest and regression coverage.
- The final report contains no unresolved Critical/High finding.

**Dependencies:** RG-01 through RG-05. The final retest must target the release candidate after security-review remediation.

## 3. Recommended execution order

1. **RG-01 — Support/deployment decision.** The target is fixed: PostgreSQL 19 on Ubuntu 24.04 LTS x86_64.
2. **RG-02 — ABI contract and compatibility tests.** Define the extension contract and test it on the approved matrix.
3. **RG-03 — Release build provenance.** Extend/run the existing provenance workflow for the exact release candidate and each required target.
4. **RG-04 — Packaging and lifecycle.** Build and test install/upgrade/rollback procedures using the attested artifacts.
5. **RG-05 — Independent security review.** Review the stable implementation and its deployment boundary; fix findings.
6. **RG-06 — External adversarial retest.** Retest the corrected, packaged release candidate.
7. **Final release decision.** Review all evidence together and explicitly approve or reject production rollout.

Security review preparation may proceed in parallel with RG-01/RG-02, but final sign-off must apply to the exact final candidate. Packaging design may be explored earlier, but package acceptance depends on the approved target matrix and ABI contract.

## 4. Release evidence record

Maintain one evidence row per gate and target. Do not mark a gate complete based on a document existing or a workflow being defined.

| Gate | Required evidence | Status |
|---|---|---|
| RG-01 | PostgreSQL 19 on Ubuntu 24.04 LTS x86_64; matching CI matrix and deployment model | IN_PROGRESS — target tuple approved; approved-target CI job passed on commit `620dba5e6b69ba0bcf32995f97efebf27f004304` ([workflow run #46305170105](https://github.com/qembed/qembed-sql/actions/runs/46305170105)); deployment model pending |
| RG-02 | ABI contract, symbol/dependency checks, install/upgrade tests | OPEN |
| RG-03 | Successful exact-candidate independent builds, attestation verification and retained artifacts | IN_PROGRESS — implementation exists; candidate acceptance pending |
| RG-04 | Signed package plus clean install/upgrade/rollback evidence and operator guide | OPEN |
| RG-05 | Independent review report and finding dispositions | OPEN |
| RG-06 | External adversarial retest report against final packaged candidate | OPEN |
| Fuzz baseline | PR #104 exact-head 60-second and 10-minute ASan/UBSan campaigns passed; 90-day artifact retained | COMPLETED for baseline commit |

For every evidence entry, record:
- source commit and, where applicable, PR/merge commit;
- workflow run URL and conclusion;
- PostgreSQL, OS, architecture and libsodium versions;
- package/binary SHA-256 and attestation reference;
- test/review report location;
- findings and their disposition.

## 5. Explicit non-goals and safety boundaries

- This plan does not approve the native verifier or signed-context RLS migration for production.
- The supported target is PostgreSQL 19 on Linux x86_64 only. Other PostgreSQL majors, operating-system families and CPU architectures are out of scope.
- Ubuntu 24.04 LTS x86_64 is the only supported Linux target. Package format and release-support period remain to be selected.
- It does not claim the existing PostgreSQL 19 CI proves compatibility with other PostgreSQL majors.
- It does not treat reproducible builds as proof of ABI compatibility or absence of vulnerabilities.
- It does not treat automated fuzzing as a replacement for independent code review or external adversarial testing.
- It does not authorize applying the Draft signed-context migration to a live database.
- QSA-003 remains **IN_PROGRESS** until all applicable gates are evidenced and an explicit production release decision is recorded.

## 6. Immediate next action

RG-01 target decision: PostgreSQL 19 on Ubuntu 24.04 LTS x86_64 only. The dedicated target CI job passes on the approved tuple. Next, select the deployment model and package format; do not advertise support for other PostgreSQL majors, Linux distributions/releases, operating systems or architectures.

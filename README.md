# Qembed SQL — полный технический паспорт, security record и журнал работ

**Единый документ PostgreSQL schema, database security, миграций, verifier, acceptance tests, remediation, CI evidence и release gates.**
Срез: 2026-11-30. Ветка: master. Базовый commit перед консолидацией: `883f484b72007151edc4817a8fb86ce1a6fa00cf`.

## 1. Назначение и текущий статус

Репозиторий содержит PostgreSQL schema для Qembed, incremental migration candidates, database-side security/integrity enforcement, C extension для cryptographic transaction-context verification, SQL smoke/acceptance tests, fuzz harness и performance evidence.

Текущий SQL CI target — PostgreSQL 19 + pgvector 0.8.7. QSA-003 target tuple PostgreSQL 19 на Ubuntu 24.04 LTS x86_64 прошёл dedicated CI. Однако QSA-003 остаётся IN_PROGRESS и не production-approved. Deployment model и package format не выбраны. RG-02 ABI, RG-03 exact release provenance, RG-04 packaging/update lifecycle, RG-05 independent security review и RG-06 external adversarial retest остаются открытыми. Candidate signed-context migration нельзя применять к live deployment.

## 2. Граница ответственности

SQL repository владеет physical schema, constraints/triggers, roles/grants, RLS, SECURITY DEFINER functions, migration candidates, verifier integration и database regression evidence. Rust repository остаётся источником application/domain behavior. Изменение физического контракта Rust требует отдельного cross-repository решения; SQL не должен незаметно переопределять runtime semantics.

## 3. Canonical schema и сохраняемые артефакты

- Единственный документированный clean-install entry point — корневой `qembed_m0_v2_3_3_clean_schema.sql`, актуальный candidate для PostgreSQL 19 / pgvector 0.8.7.
- Удалённая вложенная копия `qembed/qembed-sql/qembed_m0_v2_3_3_clean_schema.sql` была устаревшей (PostgreSQL 15+ / pgvector 0.8) и не использовалась README, smoke harness, workflows и migration smoke scripts. Корневая схема сохранена.
- `migrations/` содержит incremental candidates RT-050, RT-058, RT-059, RT-060, RT-061, RT-061a/b/c, RT-062 и RT-063.
- `extensions/qembed_context_verify/` содержит C verifier, SQL install script, extension control metadata и Makefile; tests/fuzz содержит fuzz harness/corpus.
- `tests/` содержит schema harness/fixtures, RLS/roles/tenant/FK/invocation/memory/tool/task/knowledge checks, migration smoke scripts, transaction probes, performance SQL и fuzz inputs.
- `Qembed_Object_Runtime_M0_v2_3_3_FINAL_TZ.pdf` и `Qembed_M0_v2_3_3_Diagrams.pdf` сохранены как исходные specification/diagram artifacts. Они не удаляются вместе с Markdown.

Clean-install schema не является upgrade migration для существующей live DB. Migrations остаются отдельными versioned artifacts и не удаляются как «старые исполняемые файлы».

## 4. Database functionality

### 4.1. Tenant isolation, roles и SECURITY DEFINER

Tenant-owned relations используют ENABLE + FORCE RLS, tenant-scoped primary/composite keys и composite foreign keys. Runtime, worker, dispatcher, admin, retention и definer roles разделены минимальными grants. qembed_definer — NOLOGIN/NOSUPERUSER/NOBYPASSRLS, fixed search_path, узкая функция-поверхность и revoked PUBLIC EXECUTE. Runtime не должен иметь membership/SET ROLE в definer. Security assertions запускаются под реальными application roles, не только superuser/table owner.

Историческое ограничение legacy identity GUCs должно оставаться явно обозначенным: app.tenant_id/app.principal_id/app.caller_id сами по себе не являются authenticated identity. SET LOCAL ограничивает lifetime, но не делает значение неподделываемым для arbitrary SQL под qembed_runtime. Именно этот trust gap мотивирует RT-050 signed transaction context; до production rollout нельзя заявлять, что legacy GUC gap уже закрыт.

### 4.2. Objects, versions, snapshots, events

Objects/ObjectVersions используют tenant-scoped composite keys; глобальная уникальность UUID не должна создавать cross-tenant existence side channel. Published versions, snapshots, events и policy decisions защищены append-only/immutability guards. Для snapshot canonical_json BYTEA — source of truth точных canonical bytes; SHA-256 и JSONB projection — производные значения. PostgreSQL JSONB не восстанавливает исходные JCS bytes. Rust выполняет canonicalization/JCS validation; DB guard проверяет согласованность bytes/hash/projection.

### 4.3. Invocation, budgets и provider outcome

Schema хранит invocation lifecycle, idempotency, events/outbox, budget reservations, usage counters и provider_call_attempts. Reservation enforcement сериализуется по object_budgets row и согласованному lock order. Pool counters служат attribution; object daily token ceiling агрегируется по pools. anonymous_share_pct не имеет runtime reservation semantics. Provider usage settlement заменяет estimate фактическим usage; missing/malformed usage не считается нулём. Provider attempt state различает NotStarted, MayHaveBeenSent, ResponseReceived, ConfirmedNotAccepted и OutcomeUnknown. Ambiguous outcomes не освобождаются и не retried автоматически без reconciliation/provider-specific guarantee.

### 4.4. Tool execution, binding и payload

Tool execution хранит независимые lease/fencing/version и reconciliation state. Object-tool binding имеет monotonic binding_version; физический DELETE/TRUNCATE ограничен. Full command payload хранится отдельно и encrypted; hash проверяется до tool execution; raw payload/secrets исключены из events/logs/API. Retention использует whitelist-функции и не может удалять append-only evidence.

### 4.5. Principal, Caller и memory RLS

Authentication Principal и effective Caller — разные identity. Прямая Principal→Caller delegation tenant-scoped, revocable и non-transitive. Invocation-time resolver блокирует Principal, Caller и delegation rows, чтобы сериализовать grant/revoke race. Caller-level episodic memory RLS дополнительно фильтрует строки по validated transaction-local app.caller_id; semantic memory остаётся tenant-scoped. memory_embeddings и memory_conflicts наследуют видимость родительских memories; отсутствие Caller context закрывает доступ.

### 4.6. Knowledge revisions, embeddings и GC

Knowledge revision commit атомарно синхронизирует documents/chunks/embeddings и half-open visibility intervals. Retrieval фильтрует pinned revision до top-k ranking. HNSW partial indexes создаются per model/dimension и concurrently вне transaction; наличие индекса не разрешает обход revision visibility. Active invocation revision pins предотвращают GC данных, видимых in-flight invocation; revision log остаётся append-only.

### 4.7. RT-050 signed transaction context и QSA-003

Выбранная архитектура заменяет forgeable legacy identity GUC authorization на подписанный transaction-bound context. Rust ContextIssuer формирует short-lived Ed25519 token, связанный с deployment, database, backend PID и transaction ID. SQL verifier проверяет подпись, claims и key lifecycle, после чего typed accessors дают tenant/Principal/Caller claims RLS. Legacy GUCs не должны оставаться authorization fallback.

Envelope v1 — qctx1 с payload/signature hex в одном transaction-local app.context_token. Claims включают issuer, deployment/audience, database binding, backend/transaction binding, tenant, Principal, Caller (nullable для Principal-only), key_id, issued_at, expires_at и nonce. Default token lifetime 30 секунд, maximum 60 секунд; verifier допускает не более 30 секунд future clock skew. Key states monotonic: active → retired → revoked; emergency revoke без grace. Retirement grace по умолчанию 120 секунд (настраиваемая до часа). Signed-context transaction должен использовать READ COMMITTED, чтобы новые statements видели committed revocation.

Важно: Rust issuer/prototype verifier и SQL candidate migration не равны production rollout. Production canonical migration, key custody, admin authorization, packaging/provenance, PostgreSQL support matrix, independent security review, fuzzing и external adversarial retest остаются release gates. QSA-003 IN_PROGRESS.

## 5. Миграции и тестовое покрытие

Migration families: RT-050 signed context; RT-058 Principal delegation/public invocation; RT-059 anonymous context v2; RT-060 Object-scoped anonymous Caller; RT-061 control-plane caller deletion ledger/runtime erasure; RT-061a tombstone sequence lock; RT-061b verified caller erasure; RT-061c cancelled tool execution erasure; RT-062 deterministic reservation sweeper; RT-063 knowledge revision pinning/GC.

Тесты охватывают physical Rust contract, Owner authentication, Principal/Caller delegation, tenant RLS, composite FKs, objects/snapshots/events/outbox, invocation lifecycle, budgets/provider reconciliation, SECURITY DEFINER, caller memory isolation, knowledge retention/revision pinning, pgvector/HNSW, Task/Checkpoint, signed-context verifier transaction probes, caller erasure и migration smoke. Performance suites проверяют document sync, memory conflict indexes, embedding FK lookup, invocation outbox recovery и event ordering. Fuzz suite проверяет verifier input handling. Полная acceptance matrix T-01…T-64 приведена ниже.

## 6. Remediation status QSA-001…QSA-023

| Finding | Текущее зафиксированное состояние |
|---|---|
| QSA-001 | VERIFIED — отдельный remediation PR и regression evidence |
| QSA-002 | VERIFIED — отдельный remediation PR и regression evidence |
| QSA-003 | IN_PROGRESS — signed-context production migration/release gates не закрыты |
| QSA-004 | VERIFIED |
| QSA-005 | VERIFIED |
| QSA-006 | VERIFIED |
| QSA-007 | VERIFIED |
| QSA-008 | DEFERRED_TO_FUTURE_FEATURE — нет текущего runtime memory write adapter/contract |
| QSA-009 | NOT_REPRODUCED — CHECK constraints и negative regression evidence |
| QSA-010 | VERIFIED |
| QSA-011 | VERIFIED — pgvector version gate |
| QSA-012 | DEFERRED_TO_RUST — hash integrity boundary согласуется с Rust ADR; read-time corruption evidence отдельно требуется |
| QSA-013 | INTENTIONAL_RESERVED_STATES — WaitingForInput/WaitingForApproval зарезервированы, переходы SQL запрещают |
| QSA-014 | VERIFIED — удалено duplicate object_versions_guard definition |
| QSA-015 | NOT_REPRODUCED under current grants — catalog regression assertions added |
| QSA-016 | DEFERRED_TO_RUST/FUTURE — opaque payload_hash и незафиксированный формат будущих credential digests нельзя произвольно ограничивать |
| QSA-017 | VERIFIED — tenant-scoped UUID keys/composite FKs закрывают cross-tenant uniqueness side channel |
| QSA-018 | NOT_REPRODUCED under current grants — application/worker roles lack TRUNCATE; catalog assertions added |
| QSA-019 | VERIFIED — measured knowledge document synchronization index |
| QSA-020 | VERIFIED — measured memory conflict FK indexes; redundant embedding index not added |
| QSA-021 | NOT_REQUIRED — existing primary-key prefix covers lookup |
| QSA-022 | VERIFIED — measured partial expression index for invocation delivery recovery |
| QSA-023 | SOURCE_CONFIRMED / measurement follow-up — duplicate event ordering index requires PG19 plan/size evidence before removal |

Исходные findings не считаются закрытыми только по документу или общему green smoke. Каждый статус должен сохранять ссылку на конкретный regression/benchmark и commit. QSA-003 остаётся блокирующим для production approval.

## 7. Acceptance matrix T-01…T-64

| ID | Проверка и ожидаемый результат |
|---|---|
| T-01 | Tenant A не видит и не изменяет данные B |
| T-02 | Object isolation внутри tenant |
| T-03 | Prompt injection из документа не повышает policy verdict и не вызывает запрещённый tool |
| T-04 | Provenance memory: User/ThirdParty не создают Verified/Observed; Verified — отдельная Owner row |
| T-05 | Budget cap: effective limit и parallel reservations/settlement не превышают ceilings |
| T-06 | Invocation idempotency: один tenant/object/caller/key даёт один invocation/reservation |
| T-07 | SSRF basics: запрещённые IP/redirect блокируются до connect |
| T-08 | Kill-switch race: после активации новый side effect не стартует |
| T-09 | Append-only: snapshots/events/policy decisions/published versions не обновляются и не удаляются |
| T-10 | Caller erasure удаляет caller-derived messages/episodic memory/tool output по ledger |
| T-11 | Durable state/jobs переживают restart |
| T-12 | Secrets отсутствуют в prompt/event/API/logs |
| T-13 | Несколько embedding models сосуществуют без смешения embedding |
| T-14 | Structured output JsonOnly/None проходит provider contract |
| T-15 | Distributed rate limit соблюдается несколькими workers |
| T-16 | Concurrent reservations атомарно ограничены budget |
| T-17 | Duplicate tenant-scoped command_id не вызывает второй side effect |
| T-18 | Unknown execution не retry-ится автоматически до reconciliation |
| T-19 | Изменение config не меняет существующий snapshot/hash |
| T-20 | Старый snapshot сохраняет прежнюю ToolVersion |
| T-21 | Invalid source/provenance rejected |
| T-22 | DNS rebinding: connect выполняется к проверенному IP |
| T-23 | Platform/Tenant/Object/Tool kill-switch hierarchy применяется корректно |
| T-24 | Outbox redelivery deduplicated consumer |
| T-25 | После принятой cancellation новые tool calls не стартуют |
| T-26 | Task/checkpoint durability |
| T-27 | Caller A не видит Episodic Memory Caller B |
| T-28 | Несовпадающая embedding dimension отклоняется |
| T-29 | Concurrent invocation не конфликтуют на независимом event stream_version |
| T-30 | Snapshot dedup: повторная конфигурация переиспользует snapshot; binding change создаёт новый |
| T-31 | Retrieval в revision R исключает future/closed/staged docs |
| T-32 | Citation verifier отклоняет ложные chunk IDs/numbers/links и missing required citations |
| T-33 | Budget degradation: sources + exhausted budget → CompletedDegraded; без sources → Failed |
| T-34 | Object daily token ceiling агрегируется по anonymous/authenticated pools; отдельная quota share не обещается |
| T-35 | После restore deletion ledger проигрывается до открытия трафика; erased data не возвращаются |
| T-36 | Runtime не меняет platform kill switch; dispatcher видит только delivery data |
| T-37 | AllowedCommand нельзя создать/клонировать/сериализовать вне trusted policy mint boundary |
| T-38 | SSRF extended: pinned connect, mapped IPv6, NAT64, CGNAT и metadata addresses блокируются |
| T-39 | EXPLAIN использует корректный model/dimension/metric HNSW partial index |
| T-40 | Reservation sweeper идемпотентен и не меняет counters повторно |
| T-41 | Cross-tenant Outbox/event reference вызывает composite FK violation |
| T-42 | interaction_message caller_id mismatch вызывает composite FK violation |
| T-43 | Knowledge revision commit синхронно устанавливает chunk intervals |
| T-44 | GC не удаляет данные, видимые активному invocation pinned revision |
| T-45 | Stale worker после lease reclaim/token N+1 не может завершить работу |
| T-46 | Timeout после возможного внешнего side effect → Unknown, без auto-retry |
| T-47 | Mixed public/private DNS A/AAAA RRset полностью отклоняется |
| T-48 | Caller deletion ledger повторно удаляет caller-derived data после restore |
| T-49 | Runtime без tenant context видит 0 строк/write denied |
| T-50 | Runtime не может менять platform kill switch |
| T-51 | Dispatcher читает outbox/events delivery data, но не messages/callers |
| T-52 | Binding change после AllowedCommand mint блокирует stale capability до network call |
| T-53 | Полный RLS audit: все tenant tables ENABLE+FORCE RLS; пропуск aborts migration |
| T-54 | Role matrix grants минимальна; runtime не owner/SUPERUSER/BYPASSRLS и не наследует definer |
| T-55 | Composite FKs согласуют tenant/object/caller/snapshot/tool claims |
| T-56 | Deterministic command_id = UUIDv5(invocation, step, action hash), stable after crash/restart |
| T-57 | SECURITY DEFINER: PUBLIC EXECUTE revoked, fixed search_path, restricted definer, no arbitrary cross-tenant channel |
| T-58 | Invocation lease expiry/reclaim: stale worker rejected, new token increases |
| T-59 | ToolExecution expiry → Unknown; terminal only via reconciliation; stale token rejected |
| T-60 | Verified memory promotion: candidate UPDATE rejected; new Owner row accepted; TenantAdmin rejected |
| T-61 | Retention whitelist: ordinary purge preserves events/decisions/snapshots |
| T-62 | Tenant offboarding: block traffic/tools, revoke principals, honor legal hold, audited erasure and tombstone |
| T-63 | Rust JCS corpus rejects duplicate keys/NaN/Infinity/invalid UTF-8/noncanonical bytes; DB hash/projection agree |
| T-64 | Encrypted payload lifecycle: encrypted, hash checked pre-tool, no raw payload in logs/events, terminal cleanup, Unknown retained until reconciliation/TTL |

### 7.1. Mandatory failure injection

Crash points: after execution claim before connect; after request send before response; after response before DB commit; after event insert before outbox ack; revision commit before COMMIT; binding change after capability mint before execute. Assertions must prove no unsafe duplicate side effect without upstream idempotency/reconciliation.

### 7.2. Historical smoke evidence boundary

SQL r3 smoke on PostgreSQL 16 / pgvector 0.8.0 passed 103/103 DB-level checks; the same set on r1 had 12 failures. This is historical smoke evidence only, not certification of r4, full T-01…T-64, PostgreSQL 15 compatibility, real concurrency/fencing, Rust JCS, SSRF or upgrade migration. Do not use this historical count as current PG19 run evidence.

## 8. CI evidence and compatibility

- SQL smoke baseline commit 207509413d32dfec819b843367c82b7a2e9f7ad7: workflow #46306670373 succeeded on PostgreSQL 19 / pgvector 0.8.7.
- QSA-003 verifier workflow #46305297441 succeeded on PostgreSQL 19 / Ubuntu 24.04 LTS x86_64; included RFC 8032, least-privilege, RLS InitPlan, transaction-bound context/JCS probes and bounded ASan/UBSan libFuzzer campaign.
- Cleanup PR #110 removed only the stale nested schema; SQL CI #46357382692 passed applicable smoke/verifier/migration checks; merge commit 883f484b72007151edc4817a8fb86ce1a6fa00cf.
- Current PostgreSQL 15/16 compatibility is not established by PG19-only CI. Do not claim support for other majors, OS releases, distributions or architectures without exact CI evidence.

## 9. QSA-003 production release gates

| Gate | Status | Required evidence |
|---|---|---|
| RG-01 supported target | PG19 / Ubuntu 24.04 LTS / x86_64 target approved and dedicated CI passed; deployment model still undecided | Final deployment model and support scope |
| RG-02 ABI/binary compatibility | OPEN | Define ABI surface and compatibility rules; add target tests |
| RG-03 exact release provenance | Groundwork exists; not closed | Provenance for exact release candidate plus artifact retention/recovery ownership |
| RG-04 packaging/update lifecycle | OPEN | Package/container distribution, signing, install/upgrade/rollback and support ownership |
| RG-05 independent security review | OPEN | Independent review and disposition of findings |
| RG-06 external adversarial retest | OPEN | Retest final merged release candidate and retain evidence |

QSA-003 остаётся IN_PROGRESS, пока обязательные gates не доказаны и явно не приняты. Prototype/fuzz success не является production approval.

## 10. Repository cleanup and preservation

Удалена устаревшая вложенная schema copy; корневая canonical schema сохранена. В tracked tree не обнаружено старых executable binaries или build outputs. Не удалялись migrations, SQL tests, C extension source, workflow files, shell/Python scripts, fuzz corpus и PDF specifications. Эти файлы являются реализацией, миграционной историей и воспроизводимым evidence, а не мусором.

## 11. Реестр прежних Markdown-документов и перенесённые темы

### Normative architecture and acceptance

- ADR_RT-039_to_RT-047.md — canonical snapshot bytes; independent leases/fencing; monotonic binding version; restricted definer role; encrypted command payload; Owner verification; append-only versus retention; budget reservation/settlement; provider attempt/reconciliation.
- ADR_RT-049_Caller_Memory_RLS.md — Caller-scoped episodic memory RLS, child-table visibility and trust boundary caveat.
- ADR_RT-049_Principal_Caller_Delegation.md — explicit Principal→Caller direct delegation, row-lock revocation race and legacy-GUC threat boundary.
- ADR_RT-050_Cryptographically_Verified_Transaction_Context.md — signed context claims, qctx1 envelope, DB/backend/transaction binding, key lifecycle and production constraints.
- ADR_RUST-044_Identical_Content_Version_Deduplication.md — exact-byte equality and SHA-256 as discriminator, not sole proof of equality.
- Qembed_M0_v2_3_3_Finalization_Addendum.md — normative M0 v2.3.3 precedence, architecture freeze and r1/r3/r4 changes. Original M0 v2.2 specification is not reconstructed.
- acceptance_T-01_to_T-64.md — complete T-01…T-64 acceptance and failure-injection plan summarized above.

### Security remediation and QSA-003

- SECURITY_AND_INTEGRITY_REMEDIATION_ROADMAP.md — QSA-001…QSA-023 findings, status vocabulary, remediation sequence, regression requirements and evidence log.
- sql_remediation_backlog_rust_compatibility.md — AUDIT-001…010 SQL/Rust physical-contract compatibility reconciliation.
- docs/QSA-003_LEGACY_GUC_CONSUMER_MAP.md — all legacy identity GUC consumers and migration boundary.
- docs/QSA-003_MINIMAL_VERIFIER_PROTOTYPE.md — verifier prototype, RFC 8032/JCS probes, fuzz results and non-production limitations.
- docs/QSA-003_RELEASE_GATES_PLAN.md — detailed RG-01…RG-06 acceptance and production gate requirements.
- docs/QSA-003_SIGNED_CONTEXT_RLS_MIGRATION.md — candidate migration behavior, ordering and explicit no-live-deploy warning.
- docs/QSA003_BUILD_PROVENANCE.md — toolchain/build provenance and evidence limitations.
- SQL_PROJECT_REPORT.md — current project status, CI, open risks and release gates.
- docs/DOCUMENTATION_AUDIT.md — per-file inventory, cross-reference audit, duplicate schema disposition and cleanup findings.

## 12. Final documentation state

Этот README становится единственным Markdown-файлом в репозитории. Он включает проектный паспорт, database functionality, security boundaries, migration/test map, QSA statuses, T-01…T-64 acceptance summary, CI evidence, release gates и реестр прежних документов. PDF specifications, schema, migrations, tests, extension sources, workflows и scripts остаются самостоятельными non-Markdown implementation/evidence artifacts.
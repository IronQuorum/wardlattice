# Implementation queue

The W01–W49 reference roadmap and the W50–W52 application release workstream are merged on `main`. Each milestone records its implementation and verification scope, including any operational evidence still required.

## Discovery and context

- [x] W01 — Expanded AWS discovery (experimental reference implementation; live validation outstanding)
- [x] W02 — Cross-source application identity (experimental attributed membership view; live evidence integration outstanding)
- [x] W03 — Environment context enrichment (experimental application-scoped review; live evidence validation outstanding)
- [x] W04 — Change-driven threat modeling (experimental scoped trigger review; live scheduling and validation outstanding)
- [x] W05 — Application-level coverage intelligence (experimental configured evidence rollup; runtime conformance outstanding)
- [x] W06 — Unified orchestration (experimental transactional read-only cycle; distributed and live validation outstanding)

W01 includes scoped EC2 and ACK network inventory, S3, ELBv2, RDS DB instances, Lambda functions, account-global IAM roles and co-observed configuration relationships. See [AWS environment discovery](../../defense/aws-environment.md) for supported operations and limitations. Discovery remains read-only. Live SDK/controller conformance, production coverage, effective permission and reachability evaluation, and broader resource families remain future work.

W02 adds an independently scoped, graph-bound [application membership view](../../defense/application-identity.md) for exact cross-source asset identities. Conflicting/shared, missing, stale and insufficiently corroborated claims require review. Live authoritative mapping and verification remain outstanding.

W03 composes existing context/trust-zone evidence with the W02 exact application membership view, preserving per-asset gaps and independently classifying application boundaries for reported flows and relationships. See [environment context](../../defense/environment-context.md). No inherited trust, reachability or control-effectiveness claims.

W04 adds [change-driven threat review](../../defense/threat-model.md#change-driven-application-threat-review-experimental) from the existing change feeds, recomputing application context and threat scenarios rather than trusting event-provided risk. Exact direct or explicitly mapped subjects only; unresolved or stale events do not create assets or close hypotheses.

W05 adds [application coverage intelligence](../../defense/asset-coverage.md#application-level-coverage-intelligence-experimental) by recomputing the existing assurance, governed detection mapping, exposure and threat-control evidence per exact application scope. Unattributed assets/scenarios and unknown delivery/mapping evidence remain visible. Counts are configured evidence, not operational coverage percentages.

W06 adds [unified read-only orchestration](../../defense/security-orchestration.md), composing original evidence, pinning independently administered policy/catalog digests, and committing complete reports and consumed trigger IDs in one local transaction. Reuses bounded collection intake and before/after risk comparison. No automated actuator or live authorization.

## Behavioral detection platform

- [x] W07 — Unified YAML behavioral engine (experimental bounded batch registry; runtime conformance outstanding)
- [x] W08 — Persistent baseline management (experimental immutable candidate snapshots; governed activation and live validation outstanding)
- [x] W09 — Streaming detection and event-time handling (experimental bounded event-time session; live/durable streaming outstanding)
- [x] W10 — Behavioral algorithm library (experimental reusable rarity/novelty and distribution-shift reference; adopter tuning outstanding)
- [x] W11 — Cross-domain behavioral detectors (seven experimental cataloged profiles with synthetic replay)
- [x] W12 — OCSF and SIEM interoperability (offline behavioral finding projections; runtime conformance outstanding)
- [x] W13 — Threat-model integration (experimental advisory linking of behavioral findings to existing scenarios)
- [x] W14 — Governed adaptive learning (offline holdout comparison and approved snapshot pointer transitions)
- [x] W15 — Scalability and runtime validation (bounded synthetic parity and measured local replay; production qualification outstanding)

W07 unifies the five existing behavioral algorithms under one [registered YAML replay boundary](../../behavioral/README.md#unified-yaml-engine-experimental-batch-reference), preserving legacy CLI finding formats and validating algorithm scopes, parameters and separated chronological datasets. W08 adds [persistent candidate baselines](../../behavioral/README.md#persistent-candidate-baselines-experimental-offline-reference) with explicit tenant/source/configuration binding, minimized count state, authenticated immutable snapshots and read-only offline replay. W09 adds a [bounded event-time session](../../behavioral/README.md#event-time-session-experimental-bounded-stream-reference) with monotonic watermarks, late/conflicting duplicate rejection, tumbling windows and cross-watermark identity sequence handling. W10 adds a [reusable categorical algorithm library](../../behavioral/README.md#reusable-categorical-algorithm-library-experimental) with explicit profile binding, rarity/novelty and total-variation distribution shift across batch, snapshot and event-time execution. W11 catalogues [seven typed detector profiles](../detection-packs/cross-domain-behavioral-starter-pack.md#categorical-profiles) covering network, edge, application, database, Kubernetes, data and CI/CD, with positive and negative synthetic fixtures. W12 adds [offline behavioral finding projections](behavioral-finding-interoperability.md) for OCSF, Elastic and Splunk. W13 adds [behavioral finding review](../../defense/threat-model.md#behavioral-finding-review) for exact, reviewed source, entity and template mappings to current asset-scoped scenarios. W14 adds [governed behavioral snapshot review](../../defense/learning-registry.md#stored-behavioral-snapshot-review) with labeled holdouts, approved local promotion and rollback. W15 adds a [bounded runtime benchmark](behavioral-runtime-validation.md) and optimizes validation while preserving finding parity at the local event capacity. Live telemetry mappings, tuning, SIEM runtime conformance and distributed streaming remain outstanding.

## Agentic MDR

- [x] W16 — Incident lifecycle and case management (local tenant-scoped case lifecycle and audit journal)
- [x] W17 — Human and agent participant registry (local identity bindings, ownership and lifecycle)
- [x] W18 — Agent identity and capability contracts (offline signed assertion and case-scoped grant verification)
- [x] W19 — Alert correlation and incident creation (offline exact asset correlation and idempotent local case creation)
- [x] W20 — Automated triage and investigation (read-only scoped evidence and investigation brief)
- [x] W21 — Incident evidence graph and timeline (read-only provenance graph and case-anchored timeline)
- [x] W22 — Threat hunting framework (offline exact-scope templates over normalized telemetry references)
- [x] W23 — Response playbook engine (versioned local review simulation and exact rollback verification)
- [x] W24 — Human-agent collaboration and escalation (signed case handoff, delegated review and human takeover)
- [x] W25 — Configurable autonomy and approval policies (default-deny offline case decision and independent signed review)
- [x] W26 — External MDR provider integration (redacted offline exchange and signed fixture receipts; live access gated)
- [x] W27 — Multi-tenant isolation and delegated access (isolated local routing and signed read-scope delegation)
- [x] W28 — SOC dashboards and SLA metrics (offline case dashboard and SLA calculations with explicit denominators)
- [x] W29 — Incident simulation and response validation (disposable synthetic case and review-marker workflow)
- [x] W30 — Post-incident learning and threat-model updates (independently signed advisory review candidates)

W16 adds [local incident case management](../../defense/incident-cases.md) with scoped case creation, revision-checked transitions, evidence references, pagination, and an externally checkable audit chain. W17 adds a [participant directory](../../defense/incident-participants.md) for exact tenant-scoped human and agent bindings with owner-dependent lifecycle. W18 adds [signed incident capability contracts](../../defense/incident-capabilities.md) scoped to an exact request, case revision and current participant. W19 adds [scoped alert correlation](../../defense/incident-correlation.md) and explicit local case creation using closed windows and independent source groups. W20 adds an [automated triage brief](../../defense/incident-triage.md) that recomputes correlation, application context and threat evidence for the exact local case. W21 adds a [case evidence graph and timeline](../../defense/incident-evidence-graph.md) connecting source alert provenance, evidence digests and case journal transitions. W22 adds [local hunt templates](../../defense/incident-hunting.md) that enforce exact case, asset, source and window scope over supplied telemetry references. W23 adds [versioned incident playbook simulation](../../defense/incident-playbooks.md) with evidence prerequisites, dependency ordering and exact rollback readback. W24 adds [local incident handoff](../../defense/incident-handoff.md) with signed shift acceptance, agent review delegation under a current human lead, and independently scoped human takeover. W25 adds [case autonomy policy and signed independent review](../../defense/incident-autonomy.md) with configured modes and fixed floors for state-changing capabilities. W26 adds an [offline MDR exchange contract](../../defense/mdr-provider-exchange.md) with redacted packages and exact signed fixture receipts. W27 adds [separate tenant routing and delegated review](../../defense/tenant-incident-access.md) with signed case-scoped read contracts and cross-tenant denial tests. W28 adds a [local SOC dashboard](../../defense/incident-dashboard.md) with journal-derived as-of time-to-triage, first-resolution and SLA metrics. W29 adds [synthetic incident validation](../../defense/incident-validation.md) for deterministic case replay, incident evidence and exact simulation rollback in a disposable store. W30 adds [signed post-incident review](../../defense/post-incident-learning.md) bound to the closed case, recorded disposition and retained evidence graph. Live provider access remains gated on deployment and execution isolation.

## Open SOC and MDR ecosystem

- [x] W31 — SOC operating models and ownership ([local ownership review](../../defense/soc-operating-model.md))
- [x] W32 — Bring your own LLM and model routing ([offline route selection](../../defense/soc-model-routing.md))
- [x] W33 — Agent interoperability: APIs, MCP and A2A ([scoped protocol fixtures](../../defense/soc-agent-interop.md))
- [x] W34 — Agent execution security and workload identity ([independent workload isolation evidence](../../defense/soc-workload-isolation.md))
- [x] W35 — Agent security assurance and adversarial evaluation ([defensive isolation assurance fixtures](../../defense/soc-agent-assurance.md))
- [x] W36 — Shared responsibility framework ([tenant control responsibility review](../../defense/soc-shared-responsibility.md))
- [x] W37 — Detection content federation and provenance ([signed detection package provenance](../../defense/soc-content-federation.md))
- [x] W38 — Independent MDR provider assurance ([independent MDR control assessments](../../defense/soc-provider-assurance.md))
- [x] W39 — Incident and provider portability ([minimized local export and readback](../../defense/soc-incident-portability.md))
- [x] W40 — SOC economics and FinOps ([offline metering and budget estimates](../../defense/soc-finops.md))
- [x] W41 — Continuous SOC evaluation and historical replay ([read-only historical checkpoints](../../defense/soc-historical-replay.md))
- [x] W42 — Enterprise deployment, resilience and disaster recovery ([local SQLite recovery rehearsal; production failover qualification outstanding](../../defense/soc-recovery.md))

## Continuous adversarial validation

- [x] W43 — Continuous vulnerability intelligence acquisition and exploit-evidence provenance (extend existing adapters) ([CISA KEV metadata and collector receipts; adopter-managed polling](../../defense/vulnerability-intelligence.md))
- [x] W44 — Runtime vulnerability applicability and reachability evidence (extend asset correlation and graph review) ([signed component and single-connection observations](../../defense/runtime-exposure.md))
- [x] W45 — Authorized adversarial validation contracts and isolated lab adapters (reuse approval and execution gates) ([independently approved defensive fixture evaluator](../../defense/soc-fixture-lab.md))
- [x] W46 — Portable security validation evidence and framework interoperability (reuse existing replay contracts) ([synthetic SARIF projection and readback](../../defense/soc-validation-exchange.md))
- [x] W47 — Threat-model-driven red-team agent coordination for approved isolated simulations (reuse agent registry and orchestration) ([read-only coordination of defensive fixture evidence](../../defense/soc-fixture-coordination.md))
- [x] W48 — Purple-team correlation of simulation evidence, telemetry and detection coverage (reuse assurance and replay) ([synthetic evidence, signal and detection correlation](../../defense/soc-purple-review.md))
- [x] W49 — Independent remediation retesting and reviewed adversarial evidence feedback (reuse verification and learning) ([independently signed local retest and advisory feedback](../../defense/soc-remediation-retest.md))

### Verification scope

W31–W49 deliver reference implementations and focused fixture validation. Live provider onboarding, production workload isolation, target SIEM runtime validation and enterprise failover require deployment-specific authorization and verification. W45 and W47 restrict validation to existing defensive fixtures under independent approval and isolation evidence.

### Reuse and overlap decisions

- Extend [vulnerability intelligence](../../defense/vulnerability-intelligence.md) and enterprise risk; do not recreate CVE, KEV, EPSS, CVSS, CycloneDX or VEX contracts. W43 adds independently acquired intelligence and evidence, not exploit execution.
- Extend [continuous risk](../../defense/continuous-risk.md) and environment context; reported flow/dependency paths are not proven attack paths. W44 adds independently sourced runtime applicability and reachability evidence; unknown remains unknown.
- W45–W47 reuse signed approval, controlled execution, W18/W25/W27/W34 and W33. Use pinned synthetic defensive fixtures, independently approved case review, isolation evidence, revocation checks and stop controls.
- Fold AI red teaming into W35; incident simulation into W29; historical replay and evaluation into W41. W48 adds the missing cross-domain simulation-to-detection evidence join, not another replay engine.
- W49 extends [outcome verification](../../defense/outcome-verification.md), W14 and W30; no separate learning or remediation engine. Retest evidence cannot automatically promote baselines or close incidents.
- Before opening each engineering PR, inspect merged code, schemas and tests, identify reuse and update the existing milestone if overlap is found. This is a documentation-level overlap review, not a full code audit.

## Application release lineage and security impact

- [x] W50 — Verify signed source, build, deployment and runtime evidence for an exact workload and rollout ([release lineage](../../defense/release-lineage.md)).
- [x] W51 — Compare scoped telemetry, detection, threat and exposure observations across committed release windows ([release impact](../../defense/release-lineage.md#compare-application-security-evidence)).
- [x] W52 — Record the reviewed dossier and accountable case lead under independently signed case approval ([case attachment walkthrough](../../defense/release-lineage.md#walk-through-a-reviewed-case-attachment)).

## Enterprise adoption, gateway defense and application telemetry

- [x] W53 — Package a read-only enterprise pilot and source connection checks ([pilot deployment](../../deploy/pilot/README.md))
- [x] W54 — Integrate Elastic findings, telemetry summaries and signed release evidence ([signed evidence intake](../../deploy/pilot/evidence-intake.md))
- [x] W55 — Provide an authenticated application review queue and case handoff ([pilot review queue](../../deploy/pilot/review-queue.md))
- [x] W56 — Qualify durable application review intake and recovery ([local 300-application qualification](../../deploy/pilot/application-review-jobs.md))
- [x] W57 — Add structured application logging references for Spring Boot ([application logging starter](../../deploy/pilot/application-logging/README.md))
- [x] W58 — Review defensive AI signals from Envoy and Spring Cloud Gateway projections ([gateway evidence review](../../deploy/pilot/gateway/README.md))
- [x] W59 — Add independently approved, isolated synthetic gateway canaries ([decoy controls](../../deploy/pilot/gateway/decoy/README.md))
- [x] W60 — Integrate read-only AWS WAF observations and policy comparisons ([WAF evidence review](../../deploy/pilot/waf-evidence.md))

See the [enterprise adoption workstreams](enterprise-adoption-workstreams.md) for scope, dependencies and acceptance criteria.

## Dependency and acceptance gates

W01–W60 are stable backlog IDs with independent GitHub PR numbers. Implement tenant isolation (W27), scoped identity (W18), independent approvals (W25) and execution isolation (W34) before enabling external provider access (W26) or live agent actions. Earlier milestones may use synthetic local fixtures only. W17 supports humans and third-party agents; W21 requires evidence provenance and chain of custody; W23 requires versioned dry-run and rollback; W24 requires takeover and shift handover; W28 includes MTTD, MTTR and investigation quality; W29 includes adversarial simulations. Each milestone requires regression tests, explicit limitations and review before merge.

## MDR security requirements

Humans, customer agents and external MDR providers are first-class participants with tenant-scoped identities, explicit case assignment, least privilege, evidence provenance, independent authorization and revocation. Cases support human takeover, escalation, evidence preservation and audit. Agent output and telemetry are untrusted; no agent may authorize itself. Autonomy ranges from observe and recommend to human-approved execution and bounded pre-authorized actions; advanced coordination never bypasses independent policy. High-impact actions require independent approval; stop controls, verification and safe rollback remain mandatory. External providers require tenant isolation, delegated access expiry and cross-tenant negative tests. Integrations are planned, not certified. Baseline promotion remains review-gated.

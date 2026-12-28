# Wardlattice

**Open Autonomous Defense Platform**

*Discover continuously. Understand threats. Detect intelligently. Respond together.*

Wardlattice is an open-source, vendor-neutral, threat-model-centric enterprise defense platform in development. Its vision is to continuously understand what exists in an enterprise, how it changes, what threats matter, whether defenses actually have supporting evidence, and how to respond safely and learn from outcomes.

The broader vision is an **open agentic security operations platform for managed detection and response (MDR)**, where human SOC analysts, specialized AI agents and external providers can collaborate in a shared incident and evidence workspace. The repository includes offline SOC and MDR workflows. The target operating models are self-managed enterprise SOCs, provider-managed MDR and hybrid operations with explicit shared responsibility.

## Project status

**Ready for a controlled, read-only enterprise pilot. Production qualification is pending.** The 60 roadmap milestones (W01–W60), the EKS platform chart and the five SOC agent roles are merged on `main` at their documented reference or pilot scope. [Implementation queue](docs/architecture/implementation-queue.md) · [CI on main](https://github.com/garysahib/wardlattice/actions/workflows/validate.yml?query=branch%3Amain)

Wardlattice connects application inventory, release changes, telemetry coverage and security findings to threat reviews and cases. In the Elastic pilot, the adopter's collector and SIEM handle raw logs and high-volume detection. Wardlattice consumes scoped findings, windowed telemetry summaries and signed evidence. The local application job regression processes **300 synthetic applications** and recovers **70 abandoned leases** after restart. Production throughput and recovery still need measurement. [Signed evidence intake](deploy/pilot/evidence-intake.md) · [Application review jobs](deploy/pilot/application-review-jobs.md)

[Deploy, test and contribute](docs/adoption/deploy-and-test.md) · [What is implemented today](#what-is-implemented-today) · [Try the five SOC agents](#five-soc-agent-roles) · [Run the pilot or offline demo](deploy/pilot/README.md) · [Install the private EKS review service](deploy/eks/README.md) · [Install the EKS platform chart](deploy/eks/workloads/README.md) · [What still needs validation](#what-still-needs-validation) · [What we plan to build later](#what-we-plan-to-build-later)

## Why Wardlattice exists

Enterprises continually introduce applications, infrastructure, identities, dependencies and AI workloads. Security teams often discover them late, lack reliable environmental context, maintain static threat models, and cannot establish whether the right controls and detections cover each asset. Fragmented inventory, telemetry and security products make it difficult to connect a change to its security consequences.

Wardlattice aims to connect these capabilities into one evidence-driven defense loop rather than replace existing SIEM, EDR, cloud or deployment platforms.

## Vision

**Discover → Contextualize → Threat model → Assure → Detect → Investigate → Assess → Respond → Verify → Learn**

- Continuously discover applications and assets from independent sources and reconcile changes into a temporal enterprise knowledge graph.
- Understand identity, ownership, dependencies, data sensitivity, exposure and trust boundaries with explicit provenance and uncertainty.
- Maintain living threat hypotheses and map each to expected controls, telemetry and detection coverage.
- Prioritize zero-day and known vulnerability exposures, behavioral anomalies and visibility gaps in environmental context.
- Enable proportionate, independently authorized defense actions with verification, emergency stop and reviewed feedback.
- Remain vendor-neutral through portable Sigma detections, OCSF normalization, extensible adapters and model-agnostic reasoning.

- Support portable behavioral analytics across endpoint, identity, network, cloud, application, database and AI telemetry.
- Enable human analysts, specialized triage, investigation, hunting, response and recovery agents, and delegated MDR providers to collaborate with human takeover and explicit escalation.
- Support tenant-scoped case ownership, evidence timelines, configurable autonomy, independently enforced permissions and audited response.

AI may assist reasoning and propose actions; it must never control the enforcement boundary that governs its own permissions.

## Architecture at a glance

The following diagram describes the **target architecture**, including implemented reference components and planned production integrations. It is not a claim of live deployment or complete end-to-end automation.

![Wardlattice target architecture: continuous discovery, living threat models, open agentic SOC, adversarial validation, independent enforcement and reviewed learning](docs/architecture/wardlattice-architecture-v4.svg)

[Editable Mermaid source](docs/architecture/wardlattice-architecture.mmd)

Every observed enterprise change should trigger a review of its security implications. Missing or conflicting evidence remains explicit; the reasoning layer cannot authorize its own actions. Feedback is review-gated, not automatic policy or baseline promotion.

## Agentic MDR

The local incident workflow links scoped alerts to assets, threat hypotheses, evidence, investigation, human decisions and review outcomes. Tenant-scoped cases record journal revisions, evidence anchors, ownership and handoffs. [Incident lifecycle](defense/incident-cases.md) · [Case evidence graph](defense/incident-evidence-graph.md) · [Autonomy policy](defense/incident-autonomy.md)

### Five SOC agent roles

| Role | What it does today |
| --- | --- |
| Triage Agent | Prioritizes the case and proposes review tasks from scoped alerts and application context. |
| Investigation Agent | Builds a case evidence graph and timeline. |
| Hunting Agent | Matches supplied offline telemetry against approved templates within the case's asset, source and time window. |
| Response Agent | Simulates an approved playbook after independent human approval for the exact task. |
| Recovery Agent | Compares supplied readback with the expected state after a simulated rollback. |

The current runners use deterministic review tools. An operator supplies an independently signed task bound to the agent role, case revision and input digest. The runner rechecks authorization before returning the result. The EKS job mounts evidence read-only and writes its results to a separate protected volume. [Task authorization](defense/soc-agents.md#authorize-a-task) · [EKS agent profiles](defense/soc-agents.md#run-the-roles-on-eks)

From the repository root, with the [pilot dependencies](requirements-pilot.txt) installed, run the credential-free demo.

```bash
python scripts/run_soc_agent.py demo > soc-agent-demo.json
```

The demo walks a fictional case through all five roles and verifies that its case journal is unchanged.

Triage and Investigation also offer an opt-in local model mode. The model selects which signed case evidence sections to inspect and drafts findings with evidence citations for a human reviewer. [Run the AI agent demo](defense/soc-agents.md#run-model-backed-triage-and-investigation).

## Open SOC ecosystem

The repository implements offline references for model selection, API/MCP/A2A request review, signed isolation evidence, MDR evidence exchange and provider assurance, portable incident evidence, detection content provenance and SOC evaluation. Operational integration requires environment-specific identity, execution, transport, audit and provider authorization. See the [model routing](defense/soc-model-routing.md), [agent interoperability](defense/soc-agent-interop.md) and [provider exchange](defense/mdr-provider-exchange.md) contracts.

## Defensive validation

Vulnerability intelligence combines scoped feed receipts and exposure correlation with independent runtime observations. The defensive fixture workflow checks authorization, isolation evidence and prerequisites, correlates synthetic telemetry and detection results, and records independently reviewed remediation retests. It can export evidence in SARIF. See [runtime exposure evidence](defense/runtime-exposure.md), [defensive fixture validation](defense/soc-fixture-lab.md) and [remediation retesting](defense/soc-remediation-retest.md).

## What is implemented today

| Capability | Implemented scope |
| --- | --- |
| Detection engineering | Governed Sigma catalog, OCSF-oriented adapters, Elastic and Splunk projections, synthetic replay and pinned backend compilation |
| Behavioral analytics | Stateful YAML detectors, immutable candidate baselines, bounded event-time processing, cross-domain profiles and governed promotion |
| Asset discovery and change intelligence | Scoped AWS, Kubernetes and GitHub metadata collectors, signed GitHub events, Argo CD deployment changes and Terraform plan and drift intake |
| AWS environment signals | ACK and direct AWS read-only collection for scoped network, S3, ELBv2, RDS, Lambda and IAM resources and reported relationships |
| Application and threat context | Attributed application membership, temporal asset graph, trust boundaries, STRIDE-style threat hypotheses and change-triggered review |
| Security assurance and risk | Asset-specific telemetry expectations, receipt-level quality and freshness, explicit detection mappings, exposure correlation and bounded risk review |
| Governed response and learning | Independent signed approval, staged local intents, independent readback, compensating withdrawal and reviewed learning candidates |
| Incident operations | Scoped alert correlation, case journal, evidence graph, triage, hunting, local playbook simulation, human takeover and metrics |
| Open SOC references | Model routes, offline agent and MDR contracts, signed content and assurance, portable evidence, cost estimates and recovery rehearsal |
| Defensive validation | Trusted intelligence receipts, observed runtime exposure evidence, approved synthetic fixtures, SARIF projection and independent local retests |
| Application release review (W50–W52) | Signed source, build, deployment and runtime lineage, release-to-release security impact comparison and independently approved case attachment. [Release lineage](defense/release-lineage.md) |
| Enterprise pilot (W53–W56) | Read-only GitHub, Argo CD, EKS and Elastic scope checks, signed Elastic or file-based evidence intake, authenticated reviewer queue behind an adopter-managed sign-in proxy, and durable local application review jobs. [Pilot deployment](deploy/pilot/README.md) · [Review queue](deploy/pilot/review-queue.md) |
| EKS deployment | Helm chart for the private reviewer, OpenTelemetry collector and isolated staging canary, with 49 selectable job profiles for discovery, evidence intake, SOC review and other workflows. [EKS platform chart](deploy/eks/workloads/README.md) |
| Structured application logging (W57) | Spring Boot references for exporting structured Logback and Log4j2 records through OpenTelemetry, with service, release and trace context and a minimized evidence projection. [Application logging](deploy/pilot/application-logging/README.md) |
| AI gateway evidence (W58) | Envoy and Spring Cloud Gateway references for reviewing corroborated signals from trusted sources on enrolled routes. Independently attributed Agentic Offensive Framework (AoF) signals can enter this review path. [Gateway evidence](deploy/pilot/gateway/README.md) |
| Isolated gateway decoy (W59) | Staging or synthetic canary with a static response, independently signed single-use admission, an operator stop and a reference deny-egress Kubernetes policy. [Canary controls](deploy/pilot/gateway/decoy/README.md) |
| WAF evidence (W60) | Read-only AWS WAF export review, policy snapshot comparison and gateway correlation using independently supplied links. [WAF evidence review](deploy/pilot/waf-evidence.md) |

## Application release security review

The release review connects a GitHub source revision and build digest to an Argo CD deployment and a Kubernetes runtime observation. It compares two recorded application security cycles and shows changes in telemetry, detection mappings, threat hypotheses and scoped exposure evidence. A case lead can attach the verified report with separate human approval.

Run the [offline walkthrough](defense/release-lineage.md#walk-through-a-reviewed-case-attachment) for a release, coverage gap and reviewed case attachment.

Use the [release review ontology](defense/release-ontology.md) to trace a gap in telemetry delivery evidence to the detections that depend on that signal. The optional graph links those prerequisites to the exact application, workload and reviewed windows.

## What still needs validation

- **Provider and SIEM behavior.** Run a company-controlled pilot with representative applications. Verify source permissions and receipt freshness across GitHub, Argo CD, EKS and Elastic, and measure detection parity and behavior in the target SIEM. [Pilot deployment](deploy/pilot/README.md) · [Adopter SIEM testing](docs/architecture/adopter-siem-conformance.md)
- **Service controls and recovery.** Verify enterprise sign-in, tenant and application isolation, independent approval, protected audit, backup and restore, and recovery under load. Measure backlog, change-to-review latency and missed or duplicate evidence. [Review queue](deploy/pilot/review-queue.md) · [Application review jobs](deploy/pilot/application-review-jobs.md)
- **SOC agent runtime.** Qualify signed task delivery and authorization on EKS, verify isolation and audit for agent results, and validate recovery readback against independent evidence from the target environment. [SOC agent guide](defense/soc-agents.md)
- **Logging, gateway and WAF compatibility.** Test the deployed OpenTelemetry agent and collector, proxy versions and AWS WAF exports. Measure evidence loss, latency and false positives, and evaluate AoF-related detection using independently attributed defensive observations. Rehearse canary isolation and disablement in staging. [Application logging](deploy/pilot/application-logging/README.md) · [Gateway evidence](deploy/pilot/gateway/README.md) · [Canary controls](deploy/pilot/gateway/decoy/README.md) · [WAF evidence review](deploy/pilot/waf-evidence.md)

## What we plan to build later

- **Fleet-scale evidence processing.** Broker-backed intake and review workers, managed retention and archival, backlog monitoring and recovery across deployments.
- **Deeper release and change analysis.** Source and infrastructure diff review, expanded build and SBOM evidence, and broader artifact provenance checks.
- **Broader integration coverage.** Additional inventory and WAF providers, more application logging frameworks, and more supported gateway, collector and SIEM configurations.
- **Enterprise SOC and MDR operations.** Automated signed task routing, additional model providers, provider onboarding and scoped delegation, independently enforced agent permissions, and protected audit export.
- **Governed live defensive actions.** Adopter-controlled actuators for explicitly enrolled workflows, with separately approved changes, independent outcome verification, rollback and an operator stop.

The [Snowflake and Panther integration plan](docs/adoption/snowflake-panther.md) covers the proposed adapters and rollout for that stack. The [architecture roadmap](docs/architecture/autonomous-defense-roadmap.md) describes the long-term direction and readiness gates. The [enterprise adoption workstreams](docs/architecture/enterprise-adoption-workstreams.md) define the W53–W60 design and acceptance criteria.

Formerly known as Detection-rules. Existing detection IDs, paths, schemas, evidence contracts and the Apache 2.0 license are retained.


[Adopt this project](docs/adoption/README.md) · [Entra ID audit mapping](docs/adoption/entra-id-identity-audit-mapping.md) · [CloudTrail event fidelity](docs/adoption/aws-cloudtrail-event-fidelity.md) · [Add a source](docs/adoption/add-a-source.md) · [Add a backend](docs/adoption/add-a-backend.md) · [Architecture](docs/architecture/README.md) · [Interoperability](docs/architecture/interoperability.md) · [Backend conformance](docs/architecture/backend-conformance.md) · [Adopter SIEM testing](docs/architecture/adopter-siem-conformance.md) · [Detection catalog](catalog/README.md) · [Cross-domain detection starter pack](docs/detection-packs/cross-domain-starter-pack.md) · [Detection quality coverage phase 1](docs/detection-packs/detection-quality-coverage-phase1.md) · [Identity, cloud, and endpoint coverage phase 2](docs/detection-packs/identity-cloud-endpoint-phase2.md) · [Real telemetry fidelity](docs/detection-packs/real-telemetry-fidelity-phase1.md) · [Quality and evidence standard](docs/detection-quality-standard.md) · [Detection testing](docs/detection-testing.md) · [Contributing](CONTRIBUTING.md) · [License](LICENSE)

## The defense loop (target architecture)

**Discover → Assure telemetry → Observe → Learn → Detect → Assess → Respond → Verify → Improve**

- Continuously reconcile enterprise assets across independent sources; surface newly observed assets, missing inventory and uncertain relationships.
- Establish which security signals each asset should produce; verify actual delivery, freshness, quality and detection prerequisites. Never equate missing data with safety.
- Collect and normalize evidence across enterprise telemetry sources; preserve provenance and coverage limits.
- Learn approved behavioral baselines and detect abnormal or policy-violating activity.
- Assess threat risk separately from the operational risk of a proposed defense action.
- Execute only explicitly authorized, bounded, low-impact actions automatically; require independent human approval for high-risk changes and deny prohibited actions.
- Verify outcomes, audit every decision, roll back when safe and appropriate, and feed reviewed outcomes into future improvements.

The AI or analytics layer may propose actions, but it must never authorize its own permissions or bypass the independent policy enforcement boundary.

## Enterprise asset discovery and telemetry assurance

The offline [asset discovery graph](defense/asset-discovery.md) reconciles exact, tenant-scoped identities and directed relationships from independently acquired normalized inventory exports. It preserves source provenance, separates current and stale sightings, reports coverage claims and conflicts, and compares snapshots without treating missing assets as retired. [Read-only inventory export adapters](defense/inventory-adapters.md) normalize sanitized EC2, Kubernetes and generic inventory projections with independent scope bindings and pagination checks. [Asset-specific telemetry profiles](defense/telemetry-profiles.md) derive expected periodic and event-driven security signals, required fields and conditional requirements from the reconciled graph. [Telemetry assurance](defense/telemetry-assurance.md) assesses independently supplied, scoped observation-window receipts for reported delivery, quality, freshness and unknown evidence. [Asset coverage mapping](defense/asset-coverage.md) joins exact asset-scoped telemetry prerequisites to real catalog IDs and independently bound zero-day/n-day exposure triage. [Governed visibility repair](defense/visibility-remediation.md) derives typed, risk-gated simulation proposals from inventory and assurance gaps, requires scoped independent approvals for collection/mapping changes, and assesses later source receipts without claiming causal remediation. The [continuous collection intake runtime](defense/collection-runtime.md) polls locally produced sanitized cycles with bounded age and a transactional, idempotent ledger. The [temporal enterprise graph](defense/temporal-graph.md) preserves retained first/last sightings, status transitions, unresolved missing assets and as-of freshness. [Live-capable read-only inventory collectors](defense/live-inventory.md) implement scoped EC2 and Kubernetes API projections with mocked conformance, no real environment tested. [Environmental context and trust boundaries](defense/environment-context.md) enrich graph assets and directed flow claims with independently attributed zone, data, authentication, authorization and privilege properties while preserving uncertainty. The [living threat-model compiler](defense/threat-model.md) derives stable, evidence-bound STRIDE-style threat hypotheses and explicit control/signal requirements. [Threat-centric coverage](defense/threat-coverage.md) associates exact threat hypotheses with scoped control-test claims, expected signal delivery and reviewed catalog/detection mappings. [Continuous risk review](defense/continuous-risk.md) compares recomputed threat and exposure evidence and produces bounded reported flow and dependency-impact review paths. The [signed approval gateway](defense/signed-approval.md) verifies challenge-bound independently signed identity and approver assertions, expiry, signer scope and one-time acceptance before a simulated high-risk decision. [Controlled local execution](defense/controlled-execution.md) recomputes decisions, re-verifies signed approvals and commits scoped review markers or repair intents under independent policy, idempotency, rate and stop gates. It does not mutate production. [Independent outcome verification and compensating withdrawal](defense/outcome-verification.md) read back committed local effects, evaluate later scoped signals without asserting causal remediation and authorize local withdrawal via a separately pinned signed policy. [Continuous governed learning feedback](defense/continuous-learning.md) recomputes temporal risk changes and independently read local outcomes into review-only candidates; a separate signed adjudication gate can nominate manual held-out replay without generating training labels or promoting controls. The [GitHub repository inventory connector](defense/github-inventory.md) adds a read-only installation-scoped GitHub Cloud collector with metadata-only credentials, stable repository identities, attributable metadata, temporal changes, and repository-specific signal/threat review. It does not inspect code or establish application deployment.

[GitHub change monitoring](defense/github-changes.md) queues authenticated repository, push and pull request events and reconciles inventory and missed delivery summaries. [Argo CD and Terraform changes](defense/deployment-changes.md) flag deployment state changes, infrastructure plans and resource drift for review. [ACK and AWS environment monitoring](defense/aws-environment.md) compares controller settings with direct VPC and S3 observations and exports scoped inventory. The pilot review service accepts scoped enterprise-issued tokens through an adopter-managed sign-in proxy. Target IdP and detection runtime qualification, additional collectors and production remediation remain future work.

## Governed defense simulation (experimental)

The first offline defense decision engine evaluates scoped proposals against separately controlled policy, evidence, asset context and approval records. It separates threat risk from action-impact risk, requires independent approval for medium/high/critical action risk, and never authorizes or performs live changes. [Run the synthetic examples and inspect the security boundaries](defense/README.md).

## Enterprise context and zero-day / n-day exposure triage (experimental)

Proactively prioritize scoped component exposures, including suspected zero-days without an assigned CVE, published CVEs/advisories, patch availability, CVSS, EPSS and known-exploitation evidence. The offline [enterprise risk reference](defense/enterprise-risk.md) correlates scoped signals and raises action-impact risk for critical/privileged targets and dependencies while retaining the independent simulation-only policy boundary. The [vulnerability intelligence adapters](defense/vulnerability-intelligence.md) ingest independently acquired CycloneDX, advisory, CISA KEV, FIRST EPSS and OpenVEX exports, correlate exact package versions and compare exposure snapshots. No live network collection, vulnerability scanning, patching or production risk calibration is implemented.

## Governed response laboratory (experimental)

The [lab response reference](defense/lab-response.md) executes typed actions only against synthetic local state, after recomputing the enterprise decision and applying independently supplied lab controls. It includes persistent idempotency, approval gating, emergency stop, rate limiting, read-only outcome verification, separately approved rollback, and a tamper-evident local journal with external checkpoint support. No real actuator, independently authenticated approval service, or independent audit sink is implemented.

## Governed adaptive learning (experimental)

The [adaptive learning reference](defense/adaptive-learning.md) fits separate champion and candidate count baselines, evaluates them on independently reviewed held-out windows, detects drift, and gates recommendations against error and distribution changes. It never automatically promotes a baseline or changes policy.

## Optional model-assisted security reasoning

The [model-agnostic reasoning interface](defense/security-reasoning.md) independently recomputes minimized learning or exposure facts and validates model selections against grounded review codes. Offline replay works without a model; optional loopback chat inference requires an adopter-managed local server. Models never authorize execution.

## Model-assisted defense drafts (experimental)

The [review draft compiler](defense/review-candidates.md) generates typed behavioral count-window candidates from gated independent learning metrics and maps grounded mitigation suggestions to independently triaged exposures. It cannot deploy rules, choose arbitrary thresholds or authorize changes.

## Governed feedback and baseline promotion (experimental)

The [learning registry](defense/learning-registry.md) records independently reviewed promotion and rollback of offline baseline pointers, checks exact evidence and approval bindings, prevents reuse of consumed holdout windows and accepts adjudicated verified synthetic response feedback without automatically creating training records. No production model deployment or weight training is performed.

## Core model (implemented foundation)

- **Sigma** is the preferred portable source for event-pattern detections; **behavioral detectors** handle stateful baselines, frequency analysis, and sequences.
- **OCSF** is the preferred normalized event model, not a mandatory source wire format.
- **Source adapters** onboard producer telemetry and preserve raw evidence, provenance, and coverage semantics.
- **SIEM backends** provide normalized field projections, compilation checks, and controlled deployment guidance for platform-specific engines.
- **The governed detection catalog** tracks ownership, lifecycle, telemetry prerequisites, evidence maturity, and backend compatibility independently of rule logic.
- **Backend-native detections** are supported when portable Sigma cannot express the required semantics.

## Stateful behavioral analytics

Behavioral detections are first-class catalog entries alongside Sigma. The initial offline Linux command-frequency reference engine consumes normalized process-execution events, uses separate training and evaluation datasets, and emits privacy-minimized findings. Additional experimental detectors cover Windows process lineage, identity sequences, cloud API activity, and AI-agent tool behavior. See the [behavioral detection architecture](docs/architecture/behavioral-detections.md) and [framework guide](behavioral/README.md).

## Quality over rule count

Every detection is expected to document its hypothesis, telemetry prerequisites, required field semantics, positive and negative evidence, false-positive guidance, lifecycle, and backend limitations. Synthetic fixtures prove deterministic logic only; they do not prove production telemetry coverage or live SIEM compatibility. CI checks repository consistency, not runtime enforcement.

## Reference implementations

The initial reference path is CrowdStrike Falcon → OCSF → ECS compatibility projection → Elastic Security 9.5. AWS CloudTrail management API activity provides a second source example, and Splunk CIM provides a second backend reference. These examples are not platform dependencies and do not imply production validation.

## License

Original project contributions are licensed under the [Apache License 2.0](LICENSE). Third-party rules, datasets, schemas, trademarks, and other imported materials may be subject to separate terms; their provenance and applicable license must be reviewed and retained. Do not assume this repository's license overrides upstream terms.

See [interoperability architecture](docs/architecture/interoperability.md), [backend conformance](docs/architecture/backend-conformance.md), [source adapter guidance](sources/README.md), and the [contribution guide](CONTRIBUTING.md).

## Behavioral detection packs

- [Cross-domain behavioral starter pack](docs/detection-packs/cross-domain-behavioral-starter-pack.md) — experimental Windows, identity, cloud, and AI-agent behavioral examples.

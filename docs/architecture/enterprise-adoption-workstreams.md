# Enterprise adoption workstreams

Wardlattice has a reviewed reference workflow from application release lineage through security impact and case attachment. W53–W60 extend that workflow into a deployable read-only pilot and add application, gateway and WAF evidence. The [implementation queue](implementation-queue.md) tracks delivery status.

## W53–W56. Enterprise adoption

| Milestone | Delivery scope | Acceptance evidence |
| --- | --- | --- |
| **W53 · Install and connect** | Provide a versioned container, a namespaced Kubernetes deployment, operator configuration, and a command that checks connectivity, source identity and configured scope. Start with one customer-owned environment using GitHub, Argo CD, EKS and Elastic. Grant the pilot read-only provider access. | A platform operator installs the pilot and onboards three applications using documented settings. The connection check identifies denied access, wrong account or namespace, and stale or absent evidence. Credentials stay in the operator's secret store. |
| **W54 · Automate evidence intake** | Adapt Elastic findings and windowed telemetry receipts to the existing application security contracts. Supply independently signed build, deployment and runtime receipts to the W50–W51 release workflow. Preserve source attribution, checkpoints, replay and delivery errors. Elastic retains raw events and executes high-volume detections. | An authorized pilot rollout produces an application and environment-scoped release report. A deliberately missing signal in the test environment becomes a review item. Duplicate delivery and intake restart preserve one evidence record and a recoverable checkpoint. |
| **W55 · Give reviewers a work queue** | Add an authenticated, tenant-scoped application review view with enterprise sign-in, application and case role mapping, owner assignment, evidence freshness, release lineage and case handoff. Reuse exact signed capability, approval and journal checks for case writes. | A reviewer can find a changed application, inspect the evidence, assign follow-up and attach the approved report to its case. Cross-tenant reads, revoked access and unapproved case writes fail closed. |
| **W56 · Qualify scale and recovery** | Partition durable intake and review work by tenant and environment. Recompute affected applications, keeping shared-asset relationships attributable. Add retention, backup and restore, observable backlog and documented recovery. | Exercise a 300-application workload with uneven change bursts, shared assets, late receipts and worker restarts. Record throughput, change-to-review latency, backlog, utilization, recovery time and missing or duplicate evidence against agreed pilot targets. |

The first pilot should let an operator see the exact deployed image, identify a telemetry gap and send it to the accountable owner. Qualify the deployment path before expanding backend and provider coverage. Existing entry points include [release impact review](../../defense/release-lineage.md), [adopter SIEM conformance](adopter-siem-conformance.md) and [local incident metrics](../../defense/incident-dashboard.md).

## W57. Automatic structured application logging

Start with a Spring Boot starter and deployment-configurable Logback and Log4j2 integration. Existing supported logger calls should emit structured records through JSON or an OpenTelemetry appender without rewriting individual log statements. Capture service identity, version, environment, timestamp and severity. Include trace and span IDs when trace context exists. Application owners define explicit audit events for business operations and security decisions.

Send full application logs to the adopter's OpenTelemetry collector and Elastic pipeline. Wardlattice receives schema validation and delivery evidence, bounded window counts and selected findings. Set attribute allowlists, redaction and batch limits before export. Keep credentials, sensitive headers, personal data and AI prompt or response content outside default collection. Document how the operator sees dropped, delayed, malformed and duplicate records.

Acceptance requires two sample Spring Boot services using the supported logging frameworks. An existing log call produces a structured record with service and deployment context. A traced request retains correlation fields. A simulated exporter outage leaves application requests functional within the configured policy and exposes delivery failure. Missing service fields, sensitive attributes and excessive cardinality are visible in the appropriate tests. [OpenTelemetry log data model](https://opentelemetry.io/docs/specs/otel/logs/data-model/) · [OpenTelemetry Java logging support](https://opentelemetry.io/docs/zero-code/java/agent/supported-libraries/) · [Wardlattice telemetry contracts](telemetry-contracts.md)

## W58. AI attack signals at Envoy and Spring Cloud Gateway

Build one event contract and two adapters. Start with an Envoy integration using route metadata or scoped external processing. Add a Spring Cloud Gateway Server WebFlux filter using the same contract. Start in observation mode on explicitly enrolled AI routes. Match requests to trusted application and route configuration and keep source, tenant, environment, policy version, event ID and confidence in the resulting evidence.

Use bounded indicators for suspected prompt injection, anomalous route behavior and tool-policy violations. Join gateway observations to application and model runtime audit evidence when available. The gateway's visibility and the evidence source determine which signals can be assessed. AoF is a requested use case. Its specific adapter mapping requires a concrete description or a representative sanitized signal. Use existing AI and edge fixtures as the initial regression inputs. [Envoy external processing](https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_filters/ext_proc_filter) · [Spring Cloud Gateway filtering](https://docs.spring.io/spring-cloud-gateway/reference/spring-cloud-gateway-server-webflux/global-filters.html) · [Agent tool signal](../../ai/agents/mcp/sensitive_agent_tool_invocation.yml) · [Gateway behavior profile](../../behavioral/detectors/edge/gateway_route_class_shift/detector.yaml)

Acceptance requires supported-version fixtures for both adapters, equivalent normalized reports for equivalent evidence, benign examples, unknown and ambiguous classifications, privacy checks, and measured route latency. Exercise oversize input, processor outage and retry behavior. Payload inspection requires a separately approved configuration with enforceable size and retention limits.

## W59. Isolated AI gateway decoys

Add a company-owned decoy route with synthetic prompts, tools and responses. First support a dedicated test or canary endpoint. Add conditional diversion for explicitly enrolled routes only after an operator approves the tenant, decision policy and rollback procedure. Bind the decision to the exact request scope and route policy. Capture the minimum security metadata needed to audit detection, diversion and decoy interaction separately.

Give the decoy a separate identity and workload boundary. Use deny-all outbound access and synthetic data, credentials and tools. Independently enforce isolation from production services and control planes. Maintain an operator-controlled stop, failure behavior, route reversal and local evidence review.

Acceptance starts with authorized synthetic traffic and checks route isolation, egress denial, access separation, bounded capacity, rapid disablement and reliable return to normal routing. Include false-positive and cross-tenant denial cases. W59 uses the W58 gateway signal contract and the existing [independent approval](../../defense/incident-autonomy.md) and [isolation evidence](../../defense/soc-workload-isolation.md) contracts.

## W60. WAF evidence integration

Start with AWS WAF and publish a provider-neutral adapter contract for other WAFs. Read authorized WAF log exports and policy metadata to retain normalized rule identifiers, declared actions or dispositions, labels, policy revisions, timestamps and scoped application or route bindings. Distinguish terminating action, count-only observation and absent action evidence. Redact sensitive headers and request content at intake. Correlate WAF events with gateway and application observations only when an independently trusted identifier or mapping is available.

Acceptance requires fixtures for allow, count, block and challenge observations, authenticated scope and replay checks, mapping drift, and missing correlation identifiers. The first pilot is read-only. A later WAF configuration path requires a separately approved exact policy diff, scoped credentials, verification, rollback, and a distinct enforcement gate. [AWS WAF log fields](https://docs.aws.amazon.com/waf/latest/developerguide/logging-fields.html) · [Existing WAF rule fixture](../../edge/waf/waf/waf_request_blocked_for_exploit_signature.yml)

## Dependencies

Begin with W53 and W54 so adopter inputs and evidence delivery can be exercised. W55 and W56 build on that pilot. W57 establishes application logging and evidence semantics that W58 can reuse. W59 follows gateway observation and independent approval. W60 can adopt the shared event and identity contracts when defined. Cross-source correlation preserves provenance and represents incomplete or disputed evidence explicitly.

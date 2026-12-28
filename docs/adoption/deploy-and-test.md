# Deploy, test and contribute to Wardlattice

Start locally with a fictional release. Then install the review service on EKS and connect the collectors and integrations your environment needs. The [implementation queue](../architecture/implementation-queue.md) tracks the exact delivery and verification scope of W01–W60.

## 1. Run a local walkthrough

From a checkout of the repository root, use Python 3.12, the version used in CI. These Bash commands create an isolated environment and keep the demo output in a temporary directory.

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install --requirement requirements-ci.txt

DEMO_DIR="$(mktemp -d)"
python scripts/run_enterprise_pilot.py demo > "$DEMO_DIR/release-case.json"

python - "$DEMO_DIR/release-case.json" <<'PYTHON'
import json
from pathlib import Path
import sys

result = json.loads(Path(sys.argv[1]).read_text())
impact = result["release_impact"]
attachment = result["attachment"]
print("Release review:", impact["status"])
print("Telemetry coverage changes:", len(impact["coverage_delta"]["telemetry"]["changes"]))
print("Case:", attachment["case_id"])
print("Case journal anchor:", attachment["journal_anchor"])
assert impact["status"] == "artifact_changed"
assert any(change["after"] and change["after"]["delivery"] == "no_delivery_evidence"
           for change in impact["coverage_delta"]["telemetry"]["changes"])
assert impact["review_digest"] == attachment["impact_digest"]
assert attachment["live_authorization"] is False
PYTHON
```

You should see a changed artifact, a telemetry coverage change, a fictional case and its journal anchor. Open the JSON to trace the missing workload-audit receipt through the release impact and independently approved case attachment. Run `python scripts/run_synthetic_release_review.py` to compare the changed release, conflicting runtime observation and rollback. The conflict should be `review_required`. All inputs and signers in this walkthrough are fixtures for local use. [Lineage and release review](../../defense/release-lineage.md)

If you already use Docker, follow the [container walkthrough](../../deploy/pilot/README.md) to run the same release and case demo with a read-only filesystem and networking disabled at runtime.

## 2. Choose what to run

The [EKS platform chart](../../deploy/eks/workloads/README.md) packages the private reviewer, structured-log collector, isolated staging canary and 49 CLI entry points as optional services and suspended Job templates. Each row points to the component's setup, input contract or test procedure. Keep a separate operator-owned workspace for policies, signed evidence, SQLite state and outputs.

| Capability | How to run it today | What to verify |
| --- | --- | --- |
| Detection content and SIEM compatibility | Run the local [detection replay](../detection-testing.md) and [backend compilation](../architecture/backend-conformance.md). Deploy reviewed content through your own SIEM pipeline and collect [runtime evidence](../architecture/adopter-siem-conformance.md). | Positive cases match, negative cases stay quiet, and the target SIEM reproduces expected outcomes on its configured schema. |
| App inventory, context and change review (W01–W06) | Use [read-only inventory](../../defense/live-inventory.md), [AWS API and ACK collection](../../defense/aws-environment.md), [GitHub changes](../../defense/github-changes.md), and [Argo CD and Terraform change intake](../../defense/deployment-changes.md) as applicable. Feed scoped inputs to [application security orchestration](../../defense/security-orchestration.md). | The correct app receives the change and reevaluation. Unmapped, missing, conflicting or stale evidence stays visible. |
| Behavioral analytics and governed learning (W07–W15) | Replay [behavioral detectors](../architecture/behavioral-detections.md) with separate training and evaluation windows. Use the [runtime validation guide](../architecture/behavioral-runtime-validation.md) and [learning registry](../../defense/learning-registry.md) for scoped offline tests. | Check event-time behavior, late records, candidate-versus-champion results, and the independent promotion gate. |
| Incident operations and open SOC/MDR (W16–W42) | Run the [five-role SOC agent demo](../../defense/soc-agents.md) or [synthetic incident validation](../../defense/incident-validation.md), [provider exchange](../../defense/mdr-provider-exchange.md), [agent interoperability](../../defense/soc-agent-interop.md), and [recovery rehearsal](../../defense/soc-recovery.md) as local references. | Check tenant and participant scope, evidence anchors, handoff, and restoration of case history. |
| Defensive validation and follow-up (W43–W49) | Use [runtime exposure evidence](../../defense/runtime-exposure.md), [authorized defensive fixtures](../../defense/soc-fixture-lab.md), [evidence exchange](../../defense/soc-validation-exchange.md), and [independent remediation retesting](../../defense/soc-remediation-retest.md). Keep fixture execution in the authorized isolated environment. | Check independent authorization, isolation evidence, fixture-to-detection correlation, and the retest decision. |
| Release review and case attachment (W50–W52) | Use the local walkthrough, then supply independently signed source, build, deployment and runtime receipts and two recorded review windows to the [release workflow](../../defense/release-lineage.md). | Verify the exact image digest, scope and lineage, changed security evidence, and the separately approved case link. |
| EKS access checks and review service (W53, W55) | Run the [one-shot provider connection check](../../deploy/pilot/README.md) for its GitHub, Argo CD, EKS and Elastic configuration. Install the separate [private EKS reviewer service](../../deploy/eks/README.md). | Verify source identity and permissions, reviewer sign-in and app scope, assignment, and state after restart. |
| Evidence transport and durable jobs (W54, W56) | Feed [signed JSON evidence pages](../../deploy/pilot/evidence-intake.md) from a file or the scoped Elastic projection index. Run [partitioned review jobs](../../deploy/pilot/application-review-jobs.md) with operator-managed ledger state and scheduling. | Check sequence, freshness, tampered and duplicate pages, interrupted leases, and recovery without duplicate completion. |
| Structured app logging (W57) | Configure the [Spring Boot logging references](../../deploy/pilot/application-logging/README.md) for Logback or Log4j2 and the OpenTelemetry collector. | An existing application log call arrives with service and release identity and trace context when available. Verify configured redaction and bounded buffering. |
| AI gateway observations (W58) | Enable the [Envoy or Spring Cloud Gateway reference](../../deploy/pilot/gateway/README.md) on explicitly enrolled routes in observation mode. | Equivalent scoped signals normalize consistently. Uncorroborated or stale signals remain visible for review. Measure latency and loss on the installed proxy. |
| Isolated gateway canary (W59) | Follow the [staging canary setup](../../deploy/pilot/gateway/decoy/README.md) with independently approved admission and separately enforced isolation. | Check egress denial, dedicated route access, single-use ticket rejection on replay, and the operator stop. |
| AWS WAF evidence (W60) | Review [AWS WAF log exports and policy snapshots](../../deploy/pilot/waf-evidence.md) with the scoped projection, comparison and correlation commands. | Preserve allow, count, challenge and block distinctions. Verify that only independently bound observations correlate to a gateway event. |

## 3. Install and test the EKS pilot

1. **Prepare the target.** Use an authorized EKS environment with enforced network policy and encrypted EBS storage supporting `ReadWriteOncePod`. Prepare the private namespace, operator-owned volume claim, access policy Secret and HTTPS sign-in proxy. Build the pilot image from a reviewed base, publish it to your registry and pin the digest in a Kustomize overlay. [EKS prerequisites and overlay](../../deploy/eks/README.md#prepare-the-cluster)
2. **Apply and verify.** Run the server-side dry run, sync the overlay with Argo CD or kubectl, and check the rollout. The current deployment runs a single reviewer replica. You can enable it in the [platform chart](../../deploy/eks/workloads/README.md#install-the-reviewer-logging-collector-and-staging-canary) or install the standalone Kustomize base. The provider check remains a separate Job and applies to its configured GitHub, Argo CD, EKS and Elastic sources. [EKS rollout](../../deploy/eks/README.md#install) · [Provider check](../../deploy/pilot/README.md#check-the-pilots-provider-scopes)
3. **Onboard a scoped application.** Generate a dossier with your tenant, environment, approved source receipts and review policies. Register it using the operator command, then have a scoped reviewer open `/reviews?format=html` through the proxy and assign it. Verify invalid bearer tokens and out-of-scope application access are denied. [Dossier registration](../../deploy/eks/README.md#load-a-reviewed-dossier) · [Assignment API](../../deploy/pilot/review-queue.md)
4. **Exercise an end-to-end change.** Run an authorized staging rollout and record both the source-to-runtime lineage and two evidence windows. Compare coverage, deliberately withhold a test receipt, and confirm the report identifies the evidence gap. Reprocess an identical input, then restart the reviewer and verify that its item and owner persist. Test that an unrelated pod cannot reach the service. Rehearse restore and rollback with a copy of the pilot state before expanding.
5. **Enable optional components individually.** Follow the logging, gateway, canary and WAF rows above and repeat their negative-path checks before enrolling additional apps. The adopters' collectors, signers and jobs supply reviewed inputs today. Scheduled ingestion and automatic dossier registration remain follow-on work. [Enterprise workstreams](../architecture/enterprise-adoption-workstreams.md)

For Snowflake and Panther, use the [integration plan](snowflake-panther.md). Direct adapters are planned. The signed file path is available for an adopter-produced projection that meets the existing intake contract.

## 4. Run regression tests and share evidence

Install `requirements-ci.txt` as above, then run these checks from the repository root. Run `kubectl kustomize` from a machine with kubectl to render the EKS base without a cluster connection.

```bash
python scripts/run_detection_tests.py
python -m unittest discover -s tests -p 'test_*.py' -v
kubectl kustomize deploy/eks
```

For focused iteration, use `python -m unittest discover -s tests -p 'test_pilot*.py' -v` for the pilot, or select `test_structured_application_logs.py`, `test_ai_gateway_evidence.py`, `test_ai_decoy.py`, or `test_waf_evidence.py` through the same discovery command. The [CI workflow](../../.github/workflows/validate.yml) lists the full checks, including backend compilation, behavioral replay, EKS rendering and the Docker smoke test. Local fixtures, CI and target-environment tests each provide distinct evidence. Record the revision, component version, environment type, command, expected and observed result, and sanitized execution reference.

## 5. Make a first contribution

A good first contribution is a reproducible install fix, a sanitized deployment result, or a positive and negative fixture for a source, rule or backend you use.

1. To report a problem, open an issue with the code revision, relevant versions, a short reproduction and sanitized output. Describe the part that worked and the gap you observed.
2. For a pull request, make the smallest change that closes that gap. Add a test when it catches a regression, run the relevant checks, and state which parts you tested locally or in the target environment.
3. Use the [contribution checklist](contribution-checklist.md). For detector packs, parsers, SIEM backends or deployment improvements, follow the [contribution guide](../../CONTRIBUTING.md) and the [source](add-a-source.md) or [backend](add-a-backend.md) contract. Keep tokens, raw events, case data and identifying environment details in your own systems.

# Wardlattice batch workflows on EKS

Use this Helm chart to run Wardlattice's existing collectors, review commands and defensive references as Kubernetes Jobs or CronJobs. The [private reviewer](../README.md), the OpenTelemetry log collector and the staging canary can also be enabled in the same release. Each workflow names one existing CLI and runs in its own bounded pod. See the [deployment and testing guide](../../../docs/adoption/deploy-and-test.md) for the component-by-component test path.

## Run the bundled demo

Build the pilot image from a reviewed base and push it to your registry. Use the image digest that your registry reports. The demo uses bundled fixtures and starts with no credentials, volume claim or provider network access.

```bash
helm upgrade --install wardlattice deploy/eks/workloads \
  --namespace wardlattice-batch --create-namespace \
  --set-string image.repository=ACCOUNT.dkr.ecr.REGION.amazonaws.com/wardlattice-pilot \
  --set-string image.digest=sha256:REPLACE_WITH_IMAGE_DIGEST

kubectl -n wardlattice-batch create job wardlattice-demo-first --from=cronjob/wardlattice-demo
kubectl -n wardlattice-batch wait --for=condition=complete job/wardlattice-demo-first --timeout=180s
kubectl -n wardlattice-batch logs job/wardlattice-demo-first
```

The output shows a changed release, a missing workload audit receipt and a signed fixture case attachment. Each install creates suspended CronJobs, so an operator can inspect configuration and start individual Jobs before enabling scheduling. The Helm template can also be rendered by Argo CD.

## Install the reviewer, logging collector and staging canary

The [example platform values](examples/platform.values.yaml) enable these three optional services. Copy the example to your GitOps repository. Replace the image repository and digest for each enabled image and configure the namespaces and dependencies described below.

| Service | Prepare before enabling | Verify after rollout |
| --- | --- | --- |
| Reviewer | Install the Helm release into the existing `wardlattice-review` namespace. Prepare the `wardlattice-review-access` Secret, encrypted `wardlattice-review-state` claim and company HTTPS sign-in proxy. Use the same [reviewer prerequisites](../README.md#prepare-the-cluster) as the standalone Kustomize path. | A scoped reviewer sees the registered dossier and its owner after a pod restart. A different application or invalid token receives no access to that dossier. |
| OpenTelemetry log collector | Supply a digest-pinned Collector image that includes OTLP HTTP, transform, memory limiter, batch and OTLP HTTP export components. Put your reviewed `collector.yaml` in the named ConfigMap. Use the provided [mTLS logging reference](../../pilot/application-logging/README.md) for Elastic or a reviewed tenant-owned output config. Supply the named TLS Secret with `tls.crt`, `tls.key` and `client-ca.crt`, plus the optional exporter Secret. Label only approved client pods in `clientNamespace` with `wardlattice.io/logging-client=enrolled`. | A pinned Spring Boot agent sends records over mTLS to the private `wardlattice-logs` service on port 4318. Confirm the output contains configured service attributes and trace context, and that an untrusted client certificate is rejected. |
| Staging canary | Pre-create the `wardlattice-decoy` namespace with the `wardlattice-canary-policy` ConfigMap and `wardlattice-canary-audit` claim. Use a separately authorized synthetic route, trusted signers and the gateway identity in the [canary setup](../../pilot/gateway/decoy/README.md). | Verify deny-all egress, access from the enrolled gateway only, expired and replayed approval rejection, and the operator stop. |

Use one owner for each reviewer and canary deployment. If a standalone installation already owns the resources, migrate through your change process before Helm assumes ownership. The chart allows ingress only for the configured private sources and sets collector and canary egress to deny by default. Supply the authorized log export egress policy for the collector. Keep the canary isolated and outside production request routing.

```bash
helm upgrade --install wardlattice deploy/eks/workloads \
  --namespace wardlattice-review \
  --values path/to/your-platform.values.yaml

kubectl -n wardlattice-review rollout status deployment/wardlattice-review
kubectl -n wardlattice-review rollout status deployment/wardlattice-logs
kubectl -n wardlattice-decoy rollout status deployment/wardlattice-canary
```

The gateway projections run on enrolled Envoy or Spring Cloud Gateway instances under the adopter's control. WAF evidence is supplied through scoped AWS WAF exports. The chart runs their corresponding review jobs. Keep release signers, provider credentials and the company's log storage and SIEM infrastructure under separate administration.

## Add operational workflows

1. **Prepare an authorized workspace.** Use a namespace with enforced NetworkPolicy and restricted Pod Security. Provision and seed an operator-owned volume claim with the required policies and input files. For SQLite state on EBS, use encrypted storage and a claim that allows one pod to mount it at a time. Provision storage independently of the chart so redeployment leaves state under the adopter's control.
2. **Select a profile.** See [profiles.yaml](profiles.yaml) for the 49 available entry points and any packaged arguments. Supply paths under `/workspace` for inputs and databases. The [SOC agent profile](../../../defense/soc-agents.md#run-the-roles-on-eks) mounts signed task and case inputs on a separate read-only claim under `/evidence`. Where a profile requires arguments, pass the existing CLI's flags as an array. The chart accepts a catalog profile and its arguments and invokes the selected Python CLI directly. Enable distinct names and dedicated claims for independent apps or tenants. The chart rejects any other workflow that declares an isolated agent's evidence claim as writable or shares its output claim. Keep the claims dedicated in the namespace and restrict which workloads can mount them across releases.
3. **Scope provider access.** The generated policies deny pod ingress and egress. For an enabled live collector, the cluster administrator supplies a narrowly scoped additional egress policy and the exact provider permissions required for that workflow. Use an explicitly scoped service account for Kubernetes API or AWS workload identity, and set `mountServiceAccountToken` only when the Kubernetes client needs the default API token. Use a dedicated `credentialsSecret` for provider-required keys. That Secret is mounted read-only at `/etc/wardlattice/credentials` and is available as environment variables for CLIs that require them. Keep signing keys with their independent authorities.
4. **Run and inspect.** Use `kubectl create job --from=cronjob/<name>` as in the demo. For non-fixture Jobs, check exit status and the protected output files at `/workspace/results/<workflow>/<pod-uid>/stdout` and `stderr` through your approved storage access. The pod log reports the output directory. The launcher creates a new private directory for each pod and rejects symbolic links in the output path. Treat the files as scoped evidence and enforce retention and cleanup. When ready, set `suspend: false` with an explicit UTC cron schedule. The controller prevents overlapping scheduled Jobs of the same workflow. Coordinate manual and scheduled jobs that share a workspace.
5. **Hand off reviewed results.** The existing reviewer accepts a verified release impact dossier through its [operator registration command](../README.md#load-a-reviewed-dossier). Supply results from an operator-controlled workflow. This chart runs individual jobs and preserves their results. A managed cross-job evidence-to-review pipeline and native Snowflake and Panther connectors remain follow-on work. [Snowflake and Panther integration plan](../../../docs/adoption/snowflake-panther.md)

For provider profiles marked `collector: true`, build the collector variant. Use a reviewed base image and set `collectorImage.repository` and `collectorImage.digest` in the same adopter values. The variant includes pinned AWS and Kubernetes SDKs.

```bash
docker build --target collectors -f deploy/pilot/Dockerfile -t wardlattice-collectors:local .
```

### Example values for an operator-owned orchestration inbox

```yaml
workflows:
  app-review:
    profile: orchestration
    workspaceClaim: wardlattice-orchestration-state
    suspend: true
    schedule: "*/5 * * * *"
  log-projection:
    profile: structured-logs
    workspaceClaim: wardlattice-log-projection-state
    suspend: true
  release-review:
    profile: release-impact
    workspaceClaim: wardlattice-release-state
    suspend: true
    args:
      - --config
      - /workspace/orchestration.json
      - --database
      - /workspace/orchestration.db
      - --policy
      - /workspace/release-policy.json
      - --before
      - rollout-before
      - --after
      - rollout-after
      - --before-evidence
      - /workspace/before.json
      - --after-evidence
      - /workspace/after.json
```

Set the release input names to actual committed cycle IDs. Use the orchestration workspace or a consistent operator-provided copy of its ledger for release review. The default orchestration profile consumes previously prepared JSON files under `/workspace/inbox`. Inspect a successful producer's output before placing it in the consumer inbox. Use a temporary file and rename it into the inbox after the complete file is written. The structured logs profile projects previously collected OTLP JSON. Use the optional services above for OpenTelemetry and the canary. Configure [gateway adapters](../../pilot/gateway/README.md) and the [AWS WAF export](../../pilot/waf-evidence.md) in the adopter environment. Use the [backend conformance guide](../../../docs/architecture/backend-conformance.md) for deploying detection content through your SIEM.

Before broader use, validate the pod identities, storage access and egress rules in your EKS cluster. Re-run one workflow after replacing its pod and verify that the retained ledger produces the expected replay result. Local fixture success and chart rendering cover repository behavior and manifest generation. [Deployment acceptance walkthrough](../../../docs/adoption/deploy-and-test.md#3-install-and-test-the-eks-pilot)

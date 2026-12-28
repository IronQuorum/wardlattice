# Wardlattice SOC agents

The five role runners process independently authorized, case-scoped tasks. They reuse the existing incident evidence engines and return a digest-bound report that can be given to a human reviewer. Start with the credential-free fixture using the pilot dependencies.

```bash
python scripts/run_soc_agent.py demo > soc-agent-demo.json
```

The demo walks one fictional case through all five roles and checks that its journal is unchanged. It uses public fixture signing keys and disposable stores.

| Role | Input beyond the common case evidence | Result |
| --- | --- | --- |
| Triage Agent | Empty role inputs | Prioritized review brief, related evidence and scoped review tasks |
| Investigation Agent | Empty role inputs | Case evidence graph and chronological timeline |
| Hunting Agent | A reviewed hunt template policy, a bounded hunt request and scoped offline telemetry references | Matching evidence references and explicit coverage limits |
| Response Agent | An approved versioned playbook, its policy and initial simulation state, plus independent human approval on the exact signed task | Simulated response steps and rollback markers |
| Recovery Agent | The same playbook and initial state, the exact simulation receipt, the applied simulation state and a separately collected recovery readback | Whether the supplied readback matches the expected simulated rollback |

The recovery result evaluates supplied simulation evidence. Qualifying real service recovery requires independently collected health and control evidence from the target environment.

## Authorize a task

Keep the case and participant stores under the operator's custody. Prepare an operator-owned `soc_agent_policy` with `contract_version: "1.0"`, `tenant_id`, `autonomy_policy_digest` and a `bindings` array. Each binding maps one registered `participant_id` to exactly one `role` from `triage`, `investigation`, `hunting`, `response` and `recovery`. Bind each participant to its active human owner using the [participant registry](incident-participants.md). Give the worker a read-only copy of the case files and the pinned policy.

Create a `soc_agent_task` containing `contract_version: "1.0"`, `tenant_id`, `case_id`, `case_anchor`, `role`, `agent_policy_digest`, `evidence` and `inputs`. The `evidence` object contains `bundle`, `discovery_profile`, `discovery_at`, `correlation_policy`, `alerts`, `identity_policy`, `identity_claims`, `context_policy`, `context_claims` and `evaluated_at` from the [case triage workflow](incident-triage.md). Set `inputs` using the role contract:

- Triage and investigation use `{}`.
- Hunting uses `hunt_policy`, `hunt_request` and `telemetry`. Use approved predicates and evidence references from the selected case, asset, source and window. [Hunt contracts](incident-hunting.md)
- Response uses `playbook_policy`, `playbook` and `initial`. Recovery uses the same inputs plus `simulation`, `applied_state` and `observed_state`. [Playbook and rollback contracts](incident-playbooks.md)

Have your independent task authority produce the `authorization.json` envelope with `request`, `auth`, `grant` and `approval`. Use Wardlattice's existing [capability signing contract](incident-capabilities.md) and set `request.payload_digest` to the canonical digest of the entire task. The request uses `case.read` for triage, investigation, hunting and recovery and `case.review.recommend` for response. Supply `approval: null` when policy allows a read within scope. Response simulation always requires independent approval under the [autonomy policy](incident-autonomy.md), even if a policy allows recommendations within scope for other callers. Keep issuer, capability grant and approval keys outside the worker.

```bash
python scripts/run_soc_agent.py run \
  --cases /evidence/cases.db \
  --participants /evidence/participants.db \
  --policy /evidence/agent-policy.json \
  --capability-policy /evidence/capability-policy.json \
  --autonomy-policy /evidence/autonomy-policy.json \
  --task /evidence/task.json \
  --authorization /evidence/authorization.json
```

The runner checks the exact policy, participant role, tenant, case anchor and signed inputs before dispatch. It rechecks expiry and current case and participant access before releasing the result. Case stores are read through their existing read-only inspectors. The available operations are fixed Python functions that produce evidence reviews or a playbook simulation.

## Run model-backed triage and investigation

Triage and Investigation can use a local Ollama model to choose which evidence sections to inspect and draft cited findings. Triage reviews priority, alerts and coverage gaps. Investigation reviews the timeline, evidence nodes and their relationships. The original deterministic report is returned alongside the draft. Hunting, Response and Recovery continue to use fixed workflows.

Run an operator-controlled Ollama server on loopback with cloud features disabled. Preload a tool-capable local model, such as `qwen2.5:7b`, and keep model-server egress disabled during case reviews. The fixture demo uses fictional case data and public fixture signers.

```bash
OLLAMA_NO_CLOUD=1 ollama serve
```

```bash
ollama pull qwen2.5:7b
python scripts/run_soc_agent.py ai-demo --model qwen2.5:7b > soc-ai-demo.json
```

For case work, configure your tenant's [model routing policy](soc-model-routing.md) for `summarize_triage`, `draft_evidence_review`, or both. This runner requires the selected route to use provider `ollama`, exposure `local`, and retention `none`. The worker connects directly to `127.0.0.1:11434`. An operator can select a different loopback port with `--ollama-port`.

Authorize the case task using the procedure above with `contract_version: "1.1"` and a `model_review` object containing the canonical `policy_digest` of the routing policy, the case `classification` and the route `region`. Include those fields before signing the task. Run the same `run` command with `--model-policy /evidence/model-policy.json`. Version 1.0 tasks still use the deterministic path.

The model can call only `inspect_case_evidence`. The runner exposes bounded case projections with explicit field allowlists, checks authorization before each model call and before returning the result, and rejects citations to evidence sections the model did not read. The draft lists digests of the sections supplied to the model. A citation identifies the section the model read. A human reviewer assesses whether it supports the finding. The AI option runs on the operator's host. The existing EKS profiles run the deterministic jobs.

## Run the roles on EKS

Add either or both profiles to your [EKS chart values](../deploy/eks/workloads/README.md). Start the demo as a one-off Job, or use the signed task profile for an authorized case review.

```yaml
workflows:
  agent-demo:
    profile: soc-agent-demo
    suspend: true
  case-agent:
    profile: soc-agent
    workspaceClaim: wardlattice-agent-results
    evidenceClaim: wardlattice-agent-inputs
    suspend: true
```

For the signed task, provision separate input and output claims. Put the case snapshot, directory, policies and signed task in the input claim using the filenames above. The chart mounts the input claim read-only, uses a dedicated service account with its token mount disabled, and captures output on the separate protected claim. The agent profile has a 60-second deadline and the chart's deny-by-default network policy. Apply it on nodes with policy enforcement and keep the input claim and workload configuration in operator custody. Use the [same one-off Job procedure](../deploy/eks/workloads/README.md#run-the-bundled-demo) with your workflow name.

An adopter supplies signed tasks and receives review artifacts. Central task routing and live service recovery qualification are follow-on work.

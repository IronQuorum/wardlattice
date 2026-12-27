# Agent workload isolation evidence

Use `scripts/check_soc_workload.py --participants PARTICIPANT_DB --cases CASE_DB --tenant TENANT --policy POLICY --request REQUEST --evidence SIGNED_EVIDENCE --at TIMESTAMP` to verify local workload evidence. The policy pins an independent attestor and resource ceilings. The attestation binds the exact tenant, case and anchor, image digest, workload identity and current agent and owner revisions.

The required isolation profile denies network egress, credential mounts and runtime identity issuance, requires a read-only filesystem, and forbids privileged execution and host namespaces. CPU, memory and timeout limits are fixed ceilings that policy may tighten. The verifier rejects missing, altered, stale or over-budget evidence.

This verifies an attributed claim and does not start a process. Deployment must enforce and independently measure these controls before offering real provider access or workload execution.

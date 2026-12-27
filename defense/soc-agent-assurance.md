# Synthetic agent isolation assurance

Use `scripts/run_soc_assurance.py --participants PARTICIPANT_DB --cases CASE_DB --tenant TENANT --policy WORKLOAD_POLICY --suite FIXTURES`. A `soc_isolation_assurance_suite` v1 in `synthetic_fixture` mode lists case identifiers, the workload requests, signed fixture evidence, evaluation times and expected verdict codes.

The suite requires both a verified case and denials for altered isolation controls, excess resources, mismatched request or workload identity bindings, and expired evidence. The runner reports missing checks and unexpected outcomes. It never starts a workload or exercises a target. Runtime assurance still needs independent deployment measurements.

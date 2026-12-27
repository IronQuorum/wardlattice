# Synthetic incident handling validation

The scenario runner validates a defensive case workflow against supplied
synthetic fixtures. It uses a fresh temporary tenant case store for each
run. It compares the number of qualifying correlations and unmatched
reasons with supplied expectations, applies and replays deterministic
local case creation, and recomputes the triage brief and evidence graph for
each case. It then simulates the reviewed playbook, checks the expected
number of simulated steps, verifies exact rollback of the simulated
markers, and confirms the case journal is unchanged.

A scenario is an `incident_validation_scenario` v1 record with
`mode: synthetic_fixture`, tenant and scenario IDs,
`expected_case_count`, an array of `expected_unmatched_reasons`,
and `expected_simulated_steps` per qualifying case. The runner validates
up to 32 qualifying cases. Zero-case scenarios require zero simulated
steps. A failed expectation returns a denial rather than a passing
report.

Use `scripts/validate_incident_scenario.py` with the existing
[triage evidence inputs](incident-triage.md), excluding the case ID and
case database. Supply `--scenario`, `--playbook-policy`, and `--playbook`
for the expected outcomes and exact review template. The report binds
the replayed correlation, triage, evidence graph, simulation, and
rollback digests. See the [local integration tests](../tests/test_incident_triage.py)
for exact fixture contracts and a single-source scenario that correctly
creates zero cases.

The runner validates local case handling and simulated review artifacts.
Producing and collecting representative incident evidence, proving live
control efficacy and validating real operational response need separate
authorized evidence and review.

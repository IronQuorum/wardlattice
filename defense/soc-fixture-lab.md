# Authorized defensive fixture validation

`defense.soc_fixture_lab.review_fixture` gates the existing W29 incident scenario evaluator. Tenant-controlled configuration pins each allowed synthetic fixture by digest. A scoped agent's signed request covers the plan, case journal anchor, fixture inputs and workload review inputs. W25 verifies independent human approval for the case review. W34 verifies separate isolation evidence for that same agent, case and workload. Removing a fixture from the current allowlist or disabling the policy blocks a new review.

An approved run uses W29's temporary SQLite store to compare correlation, triage, evidence and rollback outcomes from synthetic inputs. It does not invoke a workload, generate attack content or exercise live systems. The isolation record is independently supplied evidence. Use authenticated tenant configuration and do not reuse this evaluator for arbitrary lab code.

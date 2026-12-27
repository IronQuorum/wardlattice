# Independent remediation retest

`defense.soc_remediation_retest.review_retest` checks an existing local visibility repair intent, approved W14 follow-up receipts and before-and-after W48 fixture reports. The case journal binds both reports. The visibility evidence must address the same asset, signal and failing sources. The synthetic replay must preserve the scenario, detection and fixture identity. The evaluator recomputes the local readback and the existing follow-up check.

A current independent human reviewer configured under W30 signs the case anchor, two fixture report digests and follow-up digest using `REMEDIATION_RETEST_DOMAIN`. The reviewer must be separate from the case participants, repair proposer and original approver. The result can produce an advisory detection mapping candidate for separate review. Its inputs are existing local evidence and static defensive fixtures.

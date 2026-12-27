# WAF evidence and gateway review

Use the AWS WAF adapter with tenant-controlled log exports from one protected web ACL and one configured HTTP source. The policy explicitly maps method and path to a known route, application and environment. The adapter retains WAF disposition, terminating rule, non-terminating count or challenge observations, labels and bounded request identity. Values such as headers, matched content, query strings and client addresses stay outside the review output. An unmapped route remains unresolved. [AWS WAF log fields](https://docs.aws.amazon.com/waf/latest/developerguide/logging-fields.html)

```bash
python scripts/review_waf_evidence.py project --policy waf-policy.json --batch waf-export.json --at TIMESTAMP
python scripts/review_waf_evidence.py compare --policy waf-policy.json --before baseline.json --after current.json
python scripts/review_waf_evidence.py correlate --waf waf-review.json --gateway gateway-review.json \
  --bindings approved-links.json --max-skew-seconds 5
```

Take rule snapshots through an independently administered read-only exporter. A snapshot binds tenant, ACL, observation time, provider revision and per-rule identity, priority, action and statement digest. The comparison records added, changed and removed observations by rule ID and fails on reused revisions with conflicting content.

Correlation consumes independently supplied binding references. Each links an exact WAF evidence digest and gateway request ID to an evidence ID, then checks the same application and environment and the observation window. Neither a WAF block nor a correlation proves mitigation effectiveness. The interface accepts normalized AWS WAF source data and supports additional providers through their own attributed adapters. Live ACL changes require a separately governed actuator and independent readback.

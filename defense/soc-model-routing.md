# Bring-your-own model routing

Use `scripts/route_soc_model.py --cases CASE_DB --tenant TENANT --policy POLICY --request REQUEST` to review eligible model routes. A tenant's `soc_model_policy` v1 lists provider and model identifiers, region, allowed tasks and classifications, priority, exposure and retention. The request binds the current case anchor and review task, classification and region.

Lower priority numbers win. Every fallback is checked against the same restrictions as the primary route. Confidential and restricted cases require a local route with no retention, even if a policy lists a remote model. Unknown scope or ineligible routes yield a denial or an explicit no-route result. The read-only result contains route metadata. Provider credentials, prompt handling and invocation are deployment responsibilities.

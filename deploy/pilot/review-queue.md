# Authenticated application review queue

Register an operator-controlled release impact dossier, then make the queue available through a company-managed sign-in proxy.

```bash
python scripts/run_pilot_review_queue.py --database reviews.db --access-policy access.json register --dossier impact.json
python scripts/run_pilot_review_queue.py --database reviews.db --access-policy access.json serve
```

The local service binds to loopback. Put it behind an HTTPS proxy that supplies an enterprise-issued API access token with a dedicated audience and delegated review scope. Configure one tenant and issuer in a `pilot_review_access` policy. Pin the issuer's RSA public keys as the `kid`, `kty`, `alg`, `n` and `e` fields from the current issuer keys. The policy also identifies the external tenant claim and scope claim, the expected external tenant and scope, the maximum token age, and explicit local participant and application permissions. Roles are `analyst` and `lead`. Update the trusted key configuration through the operator's change process.

`GET /reviews` returns only applications in the signed-in reviewer's local scope. `GET /reviews?format=html` renders the same rows. `POST /reviews/<digest>/assignment` accepts an owner participant ID and current `expected_revision`. Analysts can claim an unassigned in-scope item. An authorized lead can route it to another permitted reviewer. The assignment history retains the actor and revision.

Use the [existing case attachment workflow](../../defense/release-lineage.md#walk-through-a-reviewed-case-attachment) for case writes. `link-case` accepts the resulting case ID and journal anchor only when the journal independently connects that case to the exact dossier. The queue displays the reference and retains the separate application follow-up owner.

The pilot closes each connection after a ten-second total deadline. Configure request deadlines and rate limits at the HTTPS proxy as well. The service requires external sign-in and durable infrastructure for broader rollout. Keep the review database and operator registration command in tenant-controlled custody. [JWT validation contract](https://pyjwt.readthedocs.io/en/2.15.1/api.html)

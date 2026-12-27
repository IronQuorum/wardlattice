# Automated incident triage and investigation brief

The offline triage command reads a local incident and recomputes the
correlation plan, application context and threat model from their original
inputs. It joins them by the tenant, discovery graph, asset ID and the exact
case creation record. It rejects missing correlation, inconsistent
inventory bindings, and case changes dated after evaluation. Retain the
discovery, policy and alert references used to create the case so the
inputs can be reproduced. The correlation freshness limits still apply
when preparing the brief.

The brief points to source alert digests, the directly associated
application when known, and the asset's adjacent inventory relationships
and reported flows. It lists asset-scoped threat hypotheses, their
configured signal requirements, and missing or conflicting context. It
prioritizes analyst review when the case severity or independently
reported asset criticality is high, or the asset is reported to handle
restricted data. An already closed case is routed to retrospective
disposition review. These are deterministic recommendations based on the
supplied evidence and do not change the case or confer action permissions.

```bash
python scripts/run_incident_triage.py \
  --database cases.sqlite --tenant demo-tenant --case CASE_ID \
  --bundle discovery.json --profile discovery-profile.json \
  --correlation-policy correlation-policy.json --alerts alert-references.json \
  --identity-policy identity-policy.json --identity-claims identity-claims.json \
  --context-policy context-policy.json --context-claims context-claims.json \
  --discovery-at 2026-12-25T12:00:30Z --at 2026-12-25T12:06:00Z
```

The report contains the case revision and audit anchor, plan and threat-model
digests, and bounded direct context links. Related hypotheses and telemetry
requirements are leads for an investigator, with evidence support and
operational delivery still to be reviewed. Automated actions, live
collection, and case evidence history are separate concerns.

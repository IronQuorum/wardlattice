# Incident evidence graph and timeline

The evidence graph rebuilds the local incident triage brief. It verifies
that the case journal has the same anchor at graph assembly as at triage.
A concurrent transition requires another read. The graph binds the tenant,
case ID and revision, journal anchor, discovery graph and triage digest.

Nodes represent the exact case, correlation group, matched asset, any
resolved application, scoped threat hypotheses, source alert references,
case journal events and evidence digests. Edges preserve reported asset
membership, alert provenance, the journal's previous-event chain, and
references recorded by case transitions. A shared digest identifies the
same evidence node even if multiple records reference it. The journal's
references and source evidence references stay distinct from modeled
hypotheses.

The timeline distinguishes source observation timestamps from local case
event timestamps. It sorts observations by UTC time and orders same-time
case transitions by revision. Actor attribution and request identifiers
come from the case journal. The output omits case summaries, rationale,
raw source events and evidence payloads.

Use `scripts/run_incident_evidence_graph.py` with the same arguments as
[incident triage](incident-triage.md#automated-incident-triage-and-investigation-brief).
The CLI produces a deterministic JSON graph and timeline. Preserve the
evidence graph digest and case anchor alongside externally retained
evidence. The graph provides reference-level provenance and custody
history from reviewed inputs. External artifact retention and content
verification, trusted evidence collection, independently authorized
custody transfers and live investigation require separate controls.

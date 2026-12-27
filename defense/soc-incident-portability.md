# Incident and provider portability

Call `defense.soc_incident_portability.prepare_export` with the tenant-owned case journal and a fresh opaque exchange ID. Give only the package to the designated recipient after disclosure review. Keep the case ID, tenant, journal anchor and package digest in the internal binding. The package includes status, severity, revision and evidence counts. It omits notes, identities and the evidence itself.

`verify_readback` verifies exact projection equality and recomputes the tenant-owned binding against the current journal. It fails on drift and leaves the journal untouched. Use separate authenticated transport and evidence custody. Readback comparison alone cannot establish who produced it or what the destination retained.

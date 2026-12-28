# Release review ontology

Wardlattice uses a typed evidence graph to answer which detection prerequisites need review when a release loses evidence for an expected signal. The graph is an optional projection of the same verified windows used by the [release impact reviewer](release-lineage.md). The [versioned vocabulary](ontology/release-review.v1.json) defines the entity kinds, allowed relationship endpoints and what each relationship means. The result pins that vocabulary by digest.

## Try the synthetic release

With the pilot dependencies installed, run this from the repository root.

```bash
python scripts/run_synthetic_release_review.py --with-ontology > release-ontology.json
```

Open `release.ontology.gap_paths`. The fixture shows that `workload_audit` had usable delivery evidence before the rollout and has no delivery evidence afterward. The path names the mapped detection and links to the event and field prerequisites that depend on that signal. Open `release.ontology.edges` and follow the referenced dependency edge to the exact committed report digest.

The conflicting rollout retains its observed facts and reports `review_required`. It supplies no derived paths and creates no confirmed artifact edge for the disputed window. The rollback fixture returns to the original immutable artifact and regains usable delivery evidence.

## Generate a projection from retained reports

Add `--with-ontology` to [the release impact command](release-lineage.md#compare-application-security-evidence). The command still opens the orchestration ledger read-only, revalidates both lineage bundles and recomputes the full review. It returns two fields. The original `release_impact` dossier keeps its existing schema and digest. The new `ontology` field contains typed nodes, provenance-bearing edges and the derived gap paths. Use the existing dossier for case attachments and the ontology for explaining relationships.

| Relationship | Evidence it represents |
| --- | --- |
| Window reviews workload | The scoped release policy identifies the tenant, application, workload and environment. |
| Workload belongs to application | Current membership and environment came from the named committed report. |
| Window observed artifact | Signed lineage agrees on the immutable artifact presented for that window. |
| Window records signal or detection observation | The scoped orchestration report supplied the signal delivery or mapped detection state. |
| Detection observation requires signal | The report explicitly maps an event or field prerequisite to that workload signal. |

A gap path requires the same expectation and signal in both comparable windows, usable delivery before, and a non-usable delivery status afterward. An expectation that disappears or changes identity remains visible in the original impact delta. Detections come from the after window's full scoped map, so a linked detection can appear even if its own status has stayed the same. IDs hash the versioned vocabulary namespace and exact release scope. Each edge records whether its basis is the release policy scope, a confirmed lineage review or a committed orchestration report.

A path prioritizes evidence review. Detection runtime status remains visible, causal attribution stays unresolved, and authorization stays with the existing case controls.

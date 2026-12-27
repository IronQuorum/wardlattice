# Runtime vulnerability evidence

`defense.runtime_exposure.review_observations` extends the continuous risk review and the existing exposure-to-asset mapping. It requires a current asset, exact mapped exposure and immutable deployment digest. The component and network observers independently sign the case binding, evidence ID and timestamp with their configured public keys. The network receipt also names a directed, current incoming flow from the existing environment graph. Observer IDs and evidence references must come from independently managed telemetry and custody.

A matched result records a reported component load and delivered connection within the configured interval. The graph provides context for that single connection. Missing or uncorrelated evidence stays incomplete. A successful result does not establish vulnerable function invocation, an exploitable path or mitigation. It consumes existing observations without sending traffic or executing a validation action.

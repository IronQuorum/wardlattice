# Threat-model driven fixture coordination

`defense.soc_fixture_coordination.coordinate_reviews` associates pre-approved defensive fixture runs with scenarios in the current threat model. The tenant pins a plan digest. Each ordered step names a scenario, an assigned registered agent, one exact W45 plan digest, a run ID and prerequisites. The review checks the current case anchor, threat-model digest, agent and owner revisions, source report integrity and evidence age.

The board reports pending prerequisites and reviewed evidence from static fixtures under internal custody. The interface reads reports and returns dependency and evidence status. Agent or owner revocation invalidates new reviews of the affected evidence.

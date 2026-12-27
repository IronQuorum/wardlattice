# Independent MDR provider assurance

`defense.soc_provider_assurance.review_provider` evaluates a signed control assessment under tenant-maintained reviewer configuration and the existing offline MDR exchange policy. A reviewer with a separate configured identity and key signs control outcomes, observation times and evidence digests using `MDR_ASSURANCE_DOMAIN`. The report identifies missing and failed controls across access revocation, tenant isolation, evidence custody, retention, handoff and escalation.

The tenant supplies trusted configuration and evidence custody. The signature authenticates the configured reviewer and the submitted claims. Operational independence and control effectiveness require their own verification. This review grants no provider access.

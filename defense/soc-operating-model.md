# SOC operating models and ownership

Use `scripts/review_soc_ownership.py --cases CASE_DB --participants PARTICIPANT_DB --tenant TENANT --case CASE_ID --model MODEL` to review an independently managed model against local case and participant records. The `soc_operating_model` v1 record contains `tenant_id`, `model_id`, `mode` and an array of role and participant ID assignments. Modes are internal, co-managed and provider-assisted.

Assign an active human as case lead, evidence custodian, independent response reviewer and escalation owner. The lead must match the case's current assignment. The reviewer must differ from the lead and escalation owner. The report identifies missing or ineligible roles and binds its results to the current case anchor. An operating model records accountability. Provider access and action authorization are separate controls.

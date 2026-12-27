# Enterprise resilience and recovery rehearsal

Use a transactionally consistent, standalone SQLite backup produced through SQLite's backup API or a consistent export. Keep the snapshot encrypted and maintain a trusted manifest in separate custody. Bind the tenant, exact SQLite file digest, capture timestamp and complete case-to-journal-anchor inventory. Copying a live SQLite main file without its committed WAL can discard changes.

`defense.soc_recovery.rehearse_restore` copies the supplied bytes to a private temporary workspace, checks SQLite consistency, verifies tenant and case inventory and replays each case hash chain. It relates snapshot age to the supplied incident time and measures the selected local validation steps. The caller supplies trusted times and recovery objectives. The source is unchanged and the rehearsal copy is removed on exit.

An enterprise deployment needs separately authorized restore and failover drills, redundant storage, documented ownership and tested recovery for provider state, keys, tenant access, detection and audit dependencies. Local journal timing covers one bounded SQLite backup and cannot establish production service RPO or RTO.

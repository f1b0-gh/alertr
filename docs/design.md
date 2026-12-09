# How Alertr builds an alert revision

## Evidence from the Windows event

For each Detectr finding, `alertr process` checks the registered tenant and site binding, the raw object version and checksum, the matched rule, and the observation time. It locates the exact occurrence using a source ID derived from the tenant, endpoint, receipt digest and one-based line number. Two identical lines in the same object have distinct occurrence IDs. [Site binding](raw-bucket-site.md) · [Evidence checks](../src/assessment.rs)

The resulting alert keeps Detectr’s publication ID in `event.id`. For a Windows Security 4697 record it includes the host, service name and registered executable. The sample records an installation of `AshLogRotate`. Its direct-evidence authorization is `unresolved`. [Sample alert](../qualification/alert-example.json)

## Optional ticket suggestion

The caller supplies the tickets. Alertr filters by tenant, site and availability, and accepts at most four eligible ticket IDs. BM25 and the CPU worker use the time of the observed event. The CUDA worker uses the evidence cutoff. A suggested ticket contributes its ID, revision, text digest and an exact quotation. An abstention leaves the observation available without a suggestion. Invalid output, timeout, unavailability or an indeterminate metered call produces a partial revision. [Ticket checks](../src/assessment/ticket.rs) · [Profiles and capability statuses](foundation-executor.md)

## Publishing an LSASS access assessment

A trusted caller can attach a Detectr policy decision using the admitted decision file and its SHA-256. Alertr checks the tenant, site, finding, rule, package digest, source occurrence and evaluation cutoff. It stores the complete decision in `alertr.guarded_decision` and includes it in the revision digest. [Command and handoff format](first-processing.md#attach-a-guarded-decision)

The integration test submits a Sysmon access to `lsass.exe`. Detectr returns `dismiss` with citations to the process, binary, asset and activity records. Alertr preserves the four citations and the finding ID. The test also supplies a decision for an identical line at a different position in the raw object. Alertr rejects it because the cited occurrence differs. [Executable example](../tests/guarded_decision.rs)

## Publication and replay

A changed alert names its predecessor. PostgreSQL commits a workflow’s alerts and receipt in one transaction. Elasticsearch records the selected revisions before applying the batch and can finish an interrupted batch on retry. An identical completed handoff returns its original acknowledgment even after a newer revision becomes current. The investigation commands can read the original revision by ID. [Publication contract](first-processing.md#publish-findings-from-detectr) · [Read a revision](investigation.md)

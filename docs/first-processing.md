# The canonical alert

The consuming application orchestrates the workflow. Detectr matches events and emits native findings. Alertr checks the findings against the ingest-bound raw evidence, runs enabled capabilities and publishes the consolidated alerts. Only Alertr opens a connection to the selected SIEM. The application verifies acknowledgments and retains the references needed to recover an interrupted job. [Example canonical alert](../qualification/alert-example.json) · [End-to-end qualification](../qualification/workflow-delivery-result.json)

For a first publication, choose the [PostgreSQL or Elasticsearch destination](#choose-the-deployment-siem), register the [tenant and site binding](raw-bucket-site.md), then [submit the exact Detectr inputs](#publish-findings-from-detectr). When the `process --workflow-handoff` reply arrives, compare its handoff ID and finding-file digest with the request and record the committed count. A valid empty batch acknowledges zero. If the reply is lost, keep the same handoff ID, inputs and evidence cutoff for recovery.

## Object and identity

The root fields `@timestamp`, `ecspect`, `event` and `rule` come directly from the native Detectr finding. The ECSpect selection is `sigma_match` in dataset `detectr.matches`, with class `detection`, activity `alert`, and profile `response/detection_rule`. Its ECS `event.kind` is `alert`, the value Elastic Security uses for external detection alerts. A Kibana detection rule covering the destination index can promote these events to its Security Alerts table. [Elastic external-alert fields](https://www.elastic.co/docs/reference/security/fields-and-object-schemas/siem-field-reference) · [External Alerts rule](https://www.elastic.co/docs/reference/security/prebuilt-rules/rules/promotions/external_alerts)

| JSON field | Meaning |
| --- | --- |
| `event.id` | Original Detectr finding publication ID. This is the Elasticsearch document ID across revisions. Lookout can join on `(tenant, event.id)`. |
| `tenant`, `site.id` | The tenant and site from the registered binding for the versioned S3 object. |
| `@timestamp`, `rule.id`, `host.name`, `message` | Native observation time, matched rule, observed host and a readable statement of the source evidence. |
| `alertr.evidence` | The versioned object and mapping, raw line and checksum, native source event, match receipt and package hashes. For a Security 4697 observation the facts include the registered service name and executable. |
| `alertr.capabilities` | Each capability’s outcome. A verified ticket nomination carries a candidate ID, revision, source digest and verbatim passage. |
| `alertr.guarded_decision`, `alertr.guarded_decisions_sha256` | Optional complete Detectr decision, including its citations and remaining requests, and the digest of the admitted handoff that supplied it. |
| `alertr.authorization` | The direct-evidence assessment reports `unresolved`. A separately admitted policy disposition appears in `alertr.guarded_decision`. |
| `alertr.evidence_cutoff`, `alertr.policy`, `alertr.outcome` | Latest eligible evidence time, consolidation policy, and whether processing was complete or partial. |
| `alertr.format`, `alertr.revision` | Contract `alertr.alert/1` and SHA-256 of compact, sorted-key, UTF-8 alert JSON before adding the revision field. |

`alertr.*` belongs to the application. Detectr's candidate identity includes the tenant. Both destinations preserve finding IDs, assign increasing generations and check the predecessor before advancing a finding. Lookout can join PostgreSQL results on `(tenant, event.id)`. In Elasticsearch the document ID is `event.id`.

### Attach a guarded decision

Pass `--guarded-decisions FILE --guarded-decisions-sha256 PIN` to `alertr process` to attach decisions supplied by a trusted caller. Alertr compares the bundle bytes with the SHA-256 from the independent admission record before checking each decision’s scope.

The JSON file has `format` equal to `alertr.guarded-decisions/1`, the ingest-bound `tenant` and `site_id`, and a `decisions` object keyed by Detectr finding publication ID. Each value is the complete `detectr.guarded-decision/1` object. A bundle can cover a subset of a finding batch. Alertr checks the tenant, site, publication, rule, package digest, single source occurrence and evaluation cutoff before publishing. Version 1 accepts cutoffs exactly representable in Detectr's whole Unix seconds. A workflow replay also binds the bundle digest. Deliver a changed decision as a successor with the current revision as predecessor. Run `cargo test --locked --test guarded_decision` to exercise the LSASS guard and occurrence binding locally. [Worked LSASS example](design.md#publishing-an-lsass-access-assessment)

## Choose the deployment SIEM

Install one private, operator-managed file at `/etc/alertr/alerts.json`. It selects the backend for the deployment. PostgreSQL host, database and write credentials, or the Elasticsearch endpoint, index prefix and API key, belong in this file. Callers may pass an alternate **path** to Alertr. Only Alertr reads its contents. To migrate the earlier `/etc/pipelinr/alerts.json` installation, move the file or specify its existing path explicitly.

| Destination | Alertr stores |
| --- | --- |
| PostgreSQL 19 | The complete JSONB alert and its revision history in `alertr.alert`. Lookout’s native projection and the canonical alert commit together. Read the current revision via `alertr.current_alert`. |
| Elasticsearch | The complete alert as stored `_source` in `<index>-alertr`. Alertr uses companion indices for revision state and trusted site bindings. |

Choose one profile. This PostgreSQL example uses a protected local Unix socket.

```json
{"destination":"postgresql","connection_string":"host=/run/postgresql dbname=lookout user=alertr sslmode=disable","timeout_ms":5000,"max_in_flight":4}
```

This Elasticsearch example uses an authenticated HTTPS endpoint. Supply the encoded API key through the privately installed file.

```json
{"destination":"elasticsearch","endpoint":"https://elastic.example.org:9200","index":"security","api_key":"<encoded-api-key>","timeout_ms":5000,"max_in_flight":4}
```

### PostgreSQL service profiles

For a standalone command on a host without an installed SIEM destination, `alertr --pg-service NAME` selects a section in `PGSERVICEFILE` or `~/.pg_service.conf`. The system fallback is `$PGSYSCONFDIR/pg_service.conf`, with `/etc/postgresql-common` as the default directory. The optional Elasticsearch mirror also accepts a service name, or reads `PGSERVICE` and the connection environment when the flag is omitted. Service values take precedence over their environment defaults. [PostgreSQL service file format](https://www.postgresql.org/docs/19/libpq-pgservice.html)

Use `host` or `hostaddr`, `port`, `dbname`, `user` and either `password` or a private `passfile` (`PGPASSFILE` or `~/.pgpass`). A multi-host service requires the same credential for every host. Separate services let each host select its own password. The driver accepts connection and TCP timeouts, keepalive settings, `application_name`, `options`, `channel_binding`, `load_balance_hosts`, and `target_session_attrs` values `any`, `read-write` and `read-only`. [PostgreSQL password file format](https://www.postgresql.org/docs/19/libpq-pgpass.html)

TLS accepts `sslmode` values `disable`, `allow`, `prefer`, `require`, `verify-ca` and `verify-full`. Supply PEM CA certificates with `sslrootcert`, or use `system` for operating-system roots with hostname verification. A client certificate uses `sslcert` and a private, unencrypted PKCS#8 PEM `sslkey`. Unsupported service parameters, including GSSAPI, LDAP lookup, certificate revocation lists and peer-user checks, stop the command before publication.

<a id="process-a-pipelinr-delivery"></a>

## Publish findings from Detectr

Install Alertr’s locked dependencies and provision its chosen backend. PostgreSQL deployments also need Lookout’s schema, an active tenant binding and permission for Alertr to call `lookout.project_detectr(text,text,text)`. Register the trusted S3 binding at acquisition with the registrar identity.

```sh
cargo install --locked --path . --bin alertr
alertr init
alertr register-binding --binding binding.json
```

Run `init` once when upgrading an existing deployment. It provisions the PostgreSQL workflow receipt table or verifies the Elasticsearch indices.

After Detectr produces the match receipt and finding array, persist the exact inputs, a stable handoff ID (64 lowercase hexadecimal characters) and the evidence cutoff. Submit them to Alertr from the application that owns the workflow.

```sh
alertr process --workflow-handoff --handoff-id "$handoff_id" \
  --findings findings.json --match-receipt match-receipt.json \
  --binding binding.json --raw raw.jsonl --raw-receipt raw-receipt.json \
  --cutoff "$evidence_cutoff"
```

Alertr verifies the findings against the evidence and returns the handoff ID, finding-file SHA-256 and committed count. Empty batches acknowledge zero. If the reply is lost, retry the same handoff ID with the original inputs. Mark the handoff complete only after the receipt matches the submission.

The terminal `alertr.workflow-ack/1` contains `handoff_id`, `findings_sha256` and `committed`. PostgreSQL stores the acknowledgment and selected revisions in `alertr.workflow_receipt` in the same transaction as the alerts. Elasticsearch retains the selected outcomes in its state index before applying the batch. On retry it can finish a committed prefix from those outcomes. A completed handoff can be acknowledged again without running the optional provider a second time.

The trusted binding export contains the tenant, site, S3 endpoint, bucket, key, immutable version, mapping revision and raw receipt digest. This first adapter consumes Windows envelopes with `kind` and `fields`. Its pre-match source event ID is SHA-256 of compact JSON `["alertr.raw-record/1", tenant, endpoint, raw_receipt_sha256, one_based_line]`. This ties the finding to a source occurrence even when the same bytes arrive in two buckets. Older publications require a verified source binding before processing. [Acquisition and replay](raw-bucket-site.md) · [Qualified native input generator](../src/bin/alertr-qualify/native.rs)

Supply `--predecessors previous.json` when changing an alert, mapping each finding ID to its expected current revision. PostgreSQL rolls back the batch on a stale predecessor. Elasticsearch commits per finding. A failing batch can have a committed prefix, so retry the same input and predecessor map. An exact historical replay preserves the newer head. Readers need tenant/site authorization in the consuming service. On PostgreSQL the processor needs schema USAGE, SELECT on the ingest binding and current view, SELECT/INSERT on history, and SELECT/INSERT/UPDATE on the head table. For workflow receipts, grant SELECT and INSERT on `alertr.workflow_receipt`. Grant the writer USAGE on the Lookout schema and EXECUTE on its native projection function. The orchestrated handoff reads the original Detectr envelope from the producer artifact.

Structural checks on the Detectr contract and custody checks run for every alert. For an additional native ECSpect catalogue check, stage the complete catalogue from the sibling checkout into a new directory. Pass the same CLI and catalogue directory and a writable scratch directory to `process` using `--ecspect`, `--catalogue` and `--scratch` together.

```sh
alertr prepare-catalogue ../ecspect-next "$catalogue" --ecspect "$ecspect_cli"
```

The native CLI compiles the catalogue once per submitted batch. The cold check of the full 1,230-entry catalogue took 30 minutes on the shared qualification host. Its separate `--validation-timeout` defaults to 3,600 seconds. [Catalogue qualification](../qualification/catalogue-validation.json) A newly committed revision records which check ran. Requesting the catalogue check on an existing revision revalidates the submitted alert and preserves the original publication receipt. A failed requested check stops publication. ECSpect's structural validation does not grade the security significance of a match.

## Enable optional change-ticket lookup

Add `--foundation-executor foundation.json --tickets tickets.json` to the process command. An omitted executor or `{"enabled":false}` disables the lookup. The file `{"enabled":true,"profile":"bm25"}` selects local lexical ranking. The `cpu` profile calls a quantized Foundation-Sec worker. The `cuda` profile calls the qualified GPU worker. [Executor setup and model pins](foundation-executor.md)

Each ticket carries `id`, `revision`, `text`, `tenant`, `site_id` and `available_at`. Supply up to four eligible tickets. Alertr filters by tenant, site and availability. BM25 and CPU use the event time. CUDA uses the evidence cutoff. The ranker receives the observed host, service and executable, and each eligible ticket’s ID and text. A verified citation appears as a possible related change for human review. Failure of an optional inference produces a partial revision with verified evidence and unresolved authorization.

## Read and deliver

```sql
SELECT finding_id, generation, alert
FROM alertr.current_alert
WHERE tenant = 'acme' AND site_id = 'north';
```

An Elasticsearch deployment can search the canonical index directly after refresh. A PostgreSQL deployment can also run the existing optional mirror from committed PostgreSQL heads. [Elasticsearch delivery](elasticsearch.md) · [Scenar inputs and qualification method](../qualification/README.md)

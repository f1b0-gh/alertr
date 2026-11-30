# The canonical alert

Alertr prepares an existing Detectr alert for investigation. Pipelinr retains the original Detectr publication. Alertr reads that publication, its match receipt and its ingest-bound raw evidence, runs enabled capabilities, and consolidates their results into one alert. The deployment SIEM stores the complete alert as PostgreSQL JSONB or an Elasticsearch document. Both paths use the same consolidation code.

The qualification includes a retrieved example with the raw-storage coordinates excluded for sharing. Both stores retain the complete object. The end-to-end comparison checked both the initial and revised alerts with each backend selected independently. [Example alert](../qualification/alert-example.json) · [Full-document equality checks](../qualification/siem-destination-result.json)

## Object and identity

The root fields `@timestamp`, `ecspect`, `event` and `rule` come directly from the native Detectr finding. The ECSpect selection is `sigma_match` in dataset `detectr.matches`, with class `detection`, activity `alert`, and profile `response/detection_rule`. Its ECS `event.kind` is `alert`, the value Elastic Security uses for external detection alerts. A Kibana detection rule covering the destination index can promote these events to its Security Alerts table. [Elastic external-alert fields](https://www.elastic.co/docs/reference/security/fields-and-object-schemas/siem-field-reference) · [External Alerts rule](https://www.elastic.co/docs/reference/security/prebuilt-rules/rules/promotions/external_alerts)

| JSON field | Meaning |
| --- | --- |
| `event.id` | Original Detectr finding publication ID. This is the Elasticsearch document ID across revisions. Lookout can join on `(tenant, event.id)`. |
| `tenant`, `site.id` | The site fixed at acquisition from the incoming S3 bucket in the tenant’s endpoint. |
| `@timestamp`, `rule.id`, `host.name`, `message` | Native observation time, matched rule, observed host and a readable statement of the source evidence. |
| `alertr.evidence` | The versioned object and mapping, raw line and checksum, native source event, match receipt and package hashes. For a Security 4697 observation the facts include the registered service name and executable. |
| `alertr.capabilities` | Each capability’s outcome. A verified ticket nomination carries a candidate ID, revision, source digest and verbatim passage. |
| `alertr.authorization` | `unresolved`. An installation record and a possible related change are insufficient to establish approval. |
| `alertr.evidence_cutoff`, `alertr.policy`, `alertr.outcome` | Latest eligible evidence time, consolidation policy, and whether processing was complete or partial. |
| `alertr.format`, `alertr.revision` | Contract `alertr.alert/1` and SHA-256 of compact, sorted-key, UTF-8 alert JSON before adding the revision field. |

`alertr.*` belongs to the application. Detectr's candidate identity includes the tenant. Both destinations preserve finding IDs, assign increasing generations and check the predecessor before advancing a finding. Lookout can join PostgreSQL results on `(tenant, event.id)`. In Elasticsearch the document ID is `event.id`.

## Choose the deployment SIEM

Install a single operator-managed destination file at `/etc/pipelinr/alerts.json` for both commands. The native Pipelinr publisher and Alertr accept the same JSON and default to that path. To use a different installation path, give **both** commands the same `--destination FILE`. Restrict access to the file because it can contain credentials. An unreadable or invalid profile stops processing. The Foundation-Sec capability is configured separately.

| Deployment | Pipelinr retains the native publication in | Alertr publishes to |
| --- | --- | --- |
| PostgreSQL / Lookout | `public.pipelinr_alerts` and the existing Lookout projection | `alertr.alert` (history) and `alertr.current_alert` (current revision) |
| Elasticsearch / Elastic Security | The concrete index named by `index`, keyed by `tenant:publication_id` | `<index>-alertr`, keyed by `event.id`. Revision state and trusted ingest bindings use separate indices. |

This PostgreSQL example uses a local Unix socket and explicitly names the database and user.

```json
{"destination":"postgresql","connection_string":"host=/run/postgresql dbname=lookout user=pipelinr sslmode=disable","timeout_ms":5000,"max_in_flight":4}
```

This Elasticsearch example uses a protected local endpoint.

```json
{"destination":"elasticsearch","endpoint":"http://127.0.0.1:9200","index":"pipelinr-alerts","api_key":null,"timeout_ms":5000,"max_in_flight":4}
```

Alertr processes each batch sequentially. `max_in_flight` bounds Pipelinr's delivery concurrency. For PostgreSQL use a protected local connection or an authenticated tunnel. Elasticsearch API keys require HTTPS. The legacy `--pg-service` option is available to Alertr installations without a global destination file.

## Process a Pipelinr delivery

Provision Pipelinr's destination first. The PostgreSQL path requires its raw table plus the Lookout migrations and tenant registration. The Elasticsearch path requires Pipelinr's concrete custody index with its tenant, ID and payload mapping. Use a Pipelinr publisher supporting `publish-detectr` with the selected destination. Alertr setup and binding registration then use the same commands for either deployment.

```sh
uv sync --locked --python 3.12
uv run --locked --no-env-file python dispatch.py init
uv run --locked --no-env-file python dispatch.py register-binding --binding binding.json

pipelinr-alerts publish-detectr --tenant acme --input findings.json \
  --sha256 "$accepted_artifact_sha256"
uv run --locked --no-env-file python dispatch.py process \
  --pipelinr-findings publication-ids.json --binding binding.json \
  --raw raw.ndjson --raw-receipt raw-receipt.json --match-receipt match-receipt.json \
  --cutoff 2025-05-12T10:00:00Z
```

Run `init` with the provisioning identity. Register trusted bindings at acquisition. Invoke `process` after the finite Pipelinr publish succeeds. A deployment selects its SIEM independently of the alert contents.

`publication-ids.json` is a JSON array of the finding IDs in the accepted batch. Alertr reads those exact IDs under the trusted tenant from the selected custody table or index and verifies the retained envelope before consolidation. `--findings findings.json` accepts the same native publication array directly. Both paths check the complete match set, observation time, publication and candidate IDs, original versioned raw receipt, exact bytes and record occurrence. Standard output contains one committed alert per line. An empty native match set produces zero lines.

The trusted binding export contains the tenant, site, S3 endpoint, bucket, key, immutable version, mapping revision and raw receipt digest. This first adapter consumes Windows envelopes with `kind` and `fields`. Its pre-match source event ID is SHA-256 of compact JSON `["alertr.raw-record/1", tenant, endpoint, raw_receipt_sha256, one_based_line]`. This ties the finding to a source occurrence even when the same bytes arrive in two buckets. Older publications require a verified source binding before processing. [Acquisition and replay](raw-bucket-site.md) · [Qualified native input generator](../qualification/native_findings.py)

Supply `--predecessors previous.json` when changing an alert, mapping each finding ID to its expected current revision. PostgreSQL rolls back the batch on a stale predecessor. Elasticsearch commits per finding. A failing batch can have a committed prefix, so retry the same input and predecessor map. An exact historical replay returns the original revision without moving the head. Readers need tenant/site authorization in the consuming service. On PostgreSQL the processor needs schema USAGE, SELECT on the ingest binding and current view, SELECT/INSERT on history, and SELECT/INSERT/UPDATE on the head table. The Pipelinr path also needs SELECT on its raw delivery table.

Structural checks on the Detectr contract and custody checks run for every alert. For an additional native ECSpect catalogue check, stage the complete catalogue from the sibling checkout into a new directory. Pass the same CLI and catalogue directory and a writable scratch directory to `process` using `--ecspect`, `--catalogue` and `--scratch` together.

```sh
uv run --locked --no-env-file python prepare_catalogue.py ../ecspect-next "$catalogue" --ecspect "$ecspect_cli"
```

The native CLI compiles the catalogue once per submitted batch. The cold check of the full 1,230-entry catalogue took 30 minutes on the shared qualification host. Its separate `--validation-timeout` defaults to 3,600 seconds. [Catalogue qualification](../qualification/catalogue-validation.json) A newly committed revision records which check ran. Requesting the catalogue check on an existing revision revalidates the submitted alert and preserves the original publication receipt. A failed requested check stops publication. ECSpect's structural validation does not grade the security significance of a match.

## Enable the optional GPU capability

The deterministic processor runs with Foundation-Sec disabled by default. An explicit configuration with `{"enabled":false}` has the same behavior. Enabling the capability requires a trusted configuration, the WASI component, and a reachable private GPU service. [Executor setup](foundation-executor.md)

The caller supplies up to four decision-time eligible tickets from authorized sources. Each has `id`, `revision`, `text`, `tenant`, `site_id` and `available_at`. Only service-installation facts and the eligible candidate IDs/texts enter the GPU request. Add `--foundation-executor foundation.json --tickets tickets.json` to the process command. An invalid reply, timeout, or unavailable service produces a partial revision with verified evidence and unresolved authorization. A valid cited nomination is a possible related change for human review.

## Read and deliver

```sql
SELECT finding_id, generation, alert
FROM alertr.current_alert
WHERE tenant = 'acme' AND site_id = 'north';
```

An Elasticsearch deployment can search the canonical index directly after refresh. A PostgreSQL deployment can also run the existing optional mirror from committed PostgreSQL heads. [Elasticsearch delivery](elasticsearch.md) · [Scenar inputs and qualification method](../qualification/README.md)

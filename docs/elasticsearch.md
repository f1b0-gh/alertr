# Elasticsearch as the deployment SIEM

Set `destination` to `elasticsearch` in the same deployment file used by Pipelinr. Run `dispatch.py init`, `register-binding` and `process`. This path reads and writes Elasticsearch directly and works with PostgreSQL offline. [Global configuration and commands](first-processing.md#choose-the-deployment-siem)

For a custody index named `pipelinr-alerts`, configure the Elastic Security rule or data view to read `pipelinr-alerts-alertr`. This index contains the complete ECSpect alert as `_source`, with `event.kind: alert`, the native finding ID, tenant and site. A search refresh makes a newly indexed alert visible. Pipelinr's custody index retains the immutable producer envelopes. Restrict SIEM search to the canonical index to avoid counting custody or revision records as alerts.

Alertr stores its per-finding head and previous revisions in `pipelinr-alerts-alertr-state` and trusted assignments in `pipelinr-alerts-alertr-bindings`. Keep these indices and the canonical index together across retention, backup and restore. Provisioning needs index creation and mapping inspection. Grant the trusted acquisition importer write access to bindings. The processor needs to read bindings and custody, inspect its indices, and read and write state and canonical alerts. A retry reconciles the searchable alert with the committed head after an interrupted write.

## What Elasticsearch indexes

The ECSpect SDK builds a native Elasticsearch mapping for `detectr.matches`. Its complete mapping contained 5,151 fields in the qualified catalogue. Elasticsearch rejected it under the default 1,000-field limit. Alertr installs a smaller static mapping. It uses the SDK definitions for ten search fields covering the event, rule, host, message and ECSpect classification. It indexes the observation time as `date_nanos` to preserve Detectr's sub-millisecond timestamps and adds tenant, site and revision fields for scoped searches. All remaining alert fields, including the complete evidence, are retrievable from stored `_source`. [Search mapping](../schema/elastic-siem-index.json) · [SDK field comparison](../qualification/ecspect-elastic/result.json)

The qualification used the SDK to prepare immutable creates and reconcile each retrieved alert. In production, Alertr also needs to advance findings when new evidence arrives. Its publisher checks the previous revision and uses Elasticsearch concurrency controls to preserve the newest accepted alert across retries. [SDK reproduction](../qualification/ecspect-elastic/README.md) · [Two-revision comparison with PostgreSQL](../qualification/siem-destination-result.json)

## Optional mirror for a PostgreSQL deployment

When PostgreSQL is the selected publication authority, after processing findings, run the sink once for each tenant and site to copy their committed heads from `alertr.current_alert`. The sink sends the complete `alert` JSON object as the document source. The stable Detectr finding ID in `event.id` becomes the Elasticsearch document ID.

Store the client configuration in an operator-owned file outside version control with permissions `0600`. Set `endpoint` to the Elasticsearch origin. For an authenticated cluster, set `api_key` to the encoded Elasticsearch API key and, for a private certificate authority, set `ca_file` to its PEM path. API keys require HTTPS. The local disposable trial uses a loopback HTTP endpoint with authentication disabled.

```json
{"endpoint":"https://elastic.example.org:9200","ca_file":"/etc/alertr/elastic-ca.pem"}
```

Use a dedicated concrete index. The sync creates it on first use with the checked-in mapping. The Elasticsearch identity needs `view_index_metadata`, `index`, and `read` on that index, plus `create_index` when provisioning it. The PostgreSQL identity needs schema usage and read access to the view. Omit `--pg-service` to use the standard libpq environment. [Index mapping](../schema/elastic-index.json)

```sh
uv run --locked --no-env-file python elastic_sink.py \
  --pg-service alertr-read --config "$elastic_client_json" \
  --index alertr-alerts --tenant acme --site north
```

Each document write uses the PostgreSQL generation as a strict external version. A repeat run counts identical content at the same generation as `replayed`, a head already overtaken by a higher generation as `stale`, and successful writes as `indexed`. Different content at the same generation fails the run. If a run stops partway through, rerun the same command. Search observes successful writes after the index refresh. [Elasticsearch external versioning](https://www.elastic.co/docs/api/elasticsearch/operation/operation-index)

To query alert documents, send the following body to `POST /pipelinr-alerts-alertr/_search` for the direct deployment or to the index configured for the mirror. The mapped keyword fields support exact tenant, site and event-kind filters. The original arrays and evidence remain available in each hit’s `_source`.

```json
{"query":{"bool":{"filter":[{"term":{"tenant":"acme"}},{"term":{"site.id":"north"}},{"term":{"event.kind":"alert"}}]}}}
```

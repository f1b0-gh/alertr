# Synchronize alerts to Elasticsearch

PostgreSQL is the publication authority. After processing findings, run the sink once for each tenant and site to copy their committed heads from `alertr.current_alert`. The sink sends the complete `alert` JSON object as the document source. The stable Detectr finding ID in `event.id` becomes the Elasticsearch document ID.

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

To query alert documents, send the following body to `POST /alertr-alerts/_search`. The mapped keyword fields support exact tenant, site and event-kind filters. The original arrays and evidence remain available in each hit’s `_source`.

```json
{"query":{"bool":{"filter":[{"term":{"tenant":"acme"}},{"term":{"site.id":"north"}},{"term":{"event.kind":"alert"}}]}}}
```

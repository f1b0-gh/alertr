# Immutable stream delivery

Alertr stores one stream message under its tenant and ID. The payload is a UTF-8 string. Its bytes, including whitespace, participate in equality and in the acknowledgment's SHA-256. A changed payload requires a new ID. The calling application retains its outbox and decides whether to retry after reconciling the original delivery.

Use the deployment destination profile in `/etc/alertr/alerts.json`, or pass `--destination FILE` before the command. With a provisioning identity, run `alertr init --stream` once. The existing PostgreSQL storage is `public.pipelinr_alerts`, keyed by `(tenant,id)`. The Elasticsearch profile's concrete `index` holds documents keyed by `tenant:id`, with exactly `tenant`, `id` and `payload` in the envelope. Keep stored source and the index throughout the replay horizon. The raw store and its initialization are separate from the consolidated Detectr findings. [PostgreSQL definition](../schema/stream-postgres.sql) · [Elasticsearch definition](../schema/stream-elasticsearch.json)

The delivery identity needs PostgreSQL INSERT and SELECT, or Elasticsearch `create_doc` and `read`. Obtain the binding for the outbox with `alertr stream-delivery identity`. Its stdout contains `format` set to `alertr.stream-identity/1` and the lowercase SHA-256 `binding`. This digest uses the original Pipelinr destination identity, so existing outbox bindings remain valid. Credential rotation and delivery limit changes preserve it. Elasticsearch API keys require HTTPS.

For `alertr stream-delivery publish` and `alertr stream-delivery reconcile`, supply one JSON object on stdin and close the stream. Supply exactly `format` set to `alertr.stream-request/1`, `binding`, `tenant`, `id` and `payload`. Tenant and ID each permit 1 to 128 ASCII letters, digits, dashes, underscores and dots. Payloads allow up to 1 MiB of UTF-8 and exclude NUL. The destination timeout bounds input transfer and the storage operation independently.

Each success writes a single `alertr.stream-ack/1` JSON object with `binding`, `tenant`, `id`, `payload_sha256` and `status`. Publish returns `created` or `already_present`. Reconcile returns `present` or `absent`. A conflict with different content fails. If the process exits unsuccessfully or the reply is lost, retain the obligation and reconcile its exact payload before retrying publication.

## Storage qualification

Provision dedicated loopback PostgreSQL and HTTP Elasticsearch profiles with `alertr --destination FILE init --stream`. Set `ALERTR_TEST_STREAM_PG_PROFILE` and `ALERTR_TEST_STREAM_ES_PROFILE` to those paths, then run `cargo test --locked --lib stream::service_tests -- --ignored --test-threads=1`. The tests write uniquely named records, including a 1 MiB payload. Local proxies drop each backend’s confirmed write reply and reject the first connection in separate cases. Reconciliation checks the retained payload before replay.

The stream transport, storage definitions and associated fixtures were adapted from the Apache-2.0-licensed `pipelinr-alerts` crate. [Original adapter](https://github.com/f1b0-gh/pipelinr/tree/79b41a26/crates/pipelinr-alerts) · [License](../src/stream/LICENSE)

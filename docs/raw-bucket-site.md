# How Alertr verifies the site of an alert

A trusted registrar supplies the site for each acquired S3 object. The binding contains `tenant`, `site_id`, `endpoint`, `bucket`, `object_key`, `version_id`, `mapping_revision` and `receipt_sha256`. The last two fields are SHA-256 digests. Register the binding in the configured PostgreSQL or Elasticsearch destination before processing its findings. [Binding type and raw receipt checks](../src/assessment.rs)

```sh
alertr register-binding --binding binding.json
```

Submit that same binding to `alertr process --binding binding.json` with the findings and source evidence. Alertr checks the complete binding against the registered value. It verifies the digest of the raw receipt, the versioned S3 source named in it, and the length and SHA-256 of the supplied raw bytes. The alert takes `site.id` from the binding. A different `site.id` in the Windows record causes processing to fail. [Publication command](first-processing.md#publish-findings-from-detectr) · [Evidence tests](../tests/assessment.rs)

On replay, use the binding for the original object version. Registration accepts an identical binding again. It rejects a conflicting assignment for an already registered object version. PostgreSQL enforces this with the ingest binding table and Elasticsearch verifies the object and receipt records in its bindings index. [PostgreSQL schema](../schema/postgres.sql) · [Elasticsearch binding store](../src/store/elastic.rs)

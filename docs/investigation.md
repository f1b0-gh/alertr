# Investigating a published Alertr revision

A trusted local launcher can export a read-only evidence view from either configured SIEM. Give the launcher its own mode-0600 scope file, written by the operator. Its JSON has three required strings, for example `{"tenant":"acme","site":"north","audience":"analysts"}`. The host selects the destination and scope file. An analyst-facing service must derive that selection from its authenticated user and configured audience grants.

```sh
umask 077
alertr --destination /etc/alertr/alerts.json investigation export \
  --scope-file /etc/alertr/scopes/north-analysts.json \
  --finding-id "$finding_id" --source-revision "$revision" > investigation.json
```

The `alertr.investigation-input/1` manifest contains the original finding and revision IDs, tenant, site, cutoff, the `alert-facts/1` projection, an exact UTF-8 snapshot string, and the SHA-256 of that string. Hash the decoded string bytes directly. Each citation pairs the original fact’s JSON pointer with its field and value. The projection includes the source record references, rule ID, observation time, registered ECSpect class and activity, validation provenance when present, and capability statuses. The full record’s canonical revision is verified before projection. Ingest coordinates, ticket text and model replies stay in the source store.

A trusted local Ladyness host opens the manifest under the same audience, records a cited proposal, and supplies a review file. Display that review with the Alertr host command below. Supply the original trusted Ladyness output from a host-controlled location. The envelope is a local review record whose authenticity comes from its producer and transport.

```sh
alertr --destination /etc/alertr/alerts.json investigation inspect \
  --scope-file /etc/alertr/scopes/north-analysts.json --review review.json
```

The response shows the original review document, cited source facts and the revision status observed by the read. A successor makes the earlier revision superseded. Both commands only read SIEM state. The public wire vectors in `tests/fixtures/investigation-alert.json` and `tests/fixtures/investigation-input.json` describe a sanitized AshLogRotate alert with a recomputed full revision.

## Find the metered calls for this revision

The host can retrieve the original `related_change` consultation IDs and request hashes from the full verified alert. Use the same scope file and exact revision as the investigation export.

```sh
alertr --destination /etc/alertr/alerts.json investigation cost-links \
  --scope-file /etc/alertr/scopes/north-analysts.json \
  --finding-id "$finding_id" --source-revision "$revision"
```

The result identifies the audience-specific Ladyness view and projected snapshot. A historical revision retains its own links after a successor is published. An empty `consultations` array means that this revision records no metered consultation ID. Use each logical call ID to find the corresponding Costr supplier spans in the site's authorized OTLP trace backend. Sum known cost per distinct attempt span and report unknown attempts separately.

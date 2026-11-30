# Qualify native ECSpect creates in Elasticsearch

Run this control from the Alertr repository with a sibling ECSpect checkout, Rust 1.99.1, jq, curl and a disposable Elasticsearch instance. `events` is the canonical alert NDJSON emitted by `dispatch.py process`. The control accepts 1–64 distinct findings, up to 256 KiB per alert and 16 MiB per batch. Use a private directory for the retained bodies. [Dispatch and catalogue preparation](../../docs/first-processing.md)

The probe links to `ecspect-sdk-core` built with the SDK checkout's Cargo.lock. Set `target` to an existing SDK build directory to reuse compiled dependencies. Set `catalogue` to the root staged by Alertr's `prepare_catalogue.py`. For a single public input, run `jq -c . qualification/alert-example.json > "$work/alerts.ndjson"` and set `events="$work/alerts.ndjson"`.

```sh
set -eu
umask 077
work=$(mktemp -d)
sdk=$(realpath ../ecspect-next)
target="$work/target"
cargo +1.99.1 build --locked --manifest-path "$sdk/Cargo.toml" --target-dir "$target" -p ecspect-sdk-core --lib
rustc +1.99.1 --edition=2024 -D warnings -L "dependency=$target/debug/deps" \
  --extern "ecspect_sdk_core=$target/debug/libecspect_sdk_core.rlib" \
  qualification/ecspect-elastic/probe.rs -o "$work/probe"

index="alertr-sdk-$(date +%s)-$$"
capture="$work/control"
"$work/probe" prepare "$index" "$events" "$capture" "$catalogue"
```

Preparation compiles the release's `datasets/detect/native_matches`, exports its native mapping to `mapping.json` and asks the SDK to prepare immutable creates for the `sigma_match` selection. Each action retains the original `event.id`. The probe writes `bulk.ndjson`, ordered IDs and one SDK preparation receipt per alert.

The generated full mapping has 5,151 mapped fields in the qualified catalogue. Elasticsearch 9.5.6 refused to install it under the default 1,000-field limit. The live control installs Alertr's compact search mapping on a fresh index, then sends the SDK-prepared bytes. Set `origin` to the HTTP origin of the disposable cluster. [Alertr search mapping](../../schema/elastic-siem-index.json)

```sh
capture_http() {
  output=$1
  shift
  code=$(curl -q --silent --show-error --max-time 60 --max-filesize 1048576 \
    --output "$output" --write-out '%{http_code}' "$@")
  test "$code" = 200
}

capture_http "$capture/install.json" -X PUT -H 'Content-Type: application/json' \
  --data-binary @schema/elastic-siem-index.json "$origin/$index"
for pass in first replay; do
  capture_http "$capture/$pass.json" -H 'Content-Type: application/x-ndjson' \
    --data-binary "@$capture/bulk.ndjson" "$origin/_bulk?pipeline=_none"
done
while IFS= read -r id; do
  capture_http "$capture/get-$id.json" "$origin/$index/_doc/$id"
done < "$capture/ids.txt"
"$work/probe" verify "$index" "$events" "$capture"
```

The verifier calls `assess_bulk_raw` on both responses and requires a successful create and an item-level replay conflict for every ID. It calls `reconcile_raw` on each real-time GET to compare the original alert with the stored source, including exact numeric values and array order. A successful run prints the number of verified creates, conflicts and sources. The control leaves its disposable index available for inspection.

use super::common::*;
use percent_encoding::percent_decode_str;
use serde::{Deserialize, Serialize};

const TENANT: &str = "acme";
const ENDPOINT: &str = "qualified-s3";
const RULE: &str = "windows-service-install";
const RULE_TEXT: &str = "title: Windows service installation\nid: windows-service-install\nlogsource: {product: windows, service: security}\ndetection:\n  selection:\n    EventID: '4697'\n  condition: selection\n";
#[derive(Serialize, Deserialize)]
struct Mapping {
    rules: Vec<Assignment>,
}
#[derive(Serialize, Deserialize)]
struct Assignment {
    bucket: String,
    site_id: String,
}

fn find_blob(dir: &Path, name: &str) -> Result<PathBuf> {
    let mut dirs = vec![dir.to_owned()];
    let mut found = None;
    while let Some(dir) = dirs.pop() {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let ty = entry.file_type()?;
            if ty.is_dir() {
                dirs.push(entry.path());
            } else if ty.is_file() && entry.file_name() == name {
                ensure!(
                    found.replace(entry.path()).is_none(),
                    "ambiguous source blob"
                );
            }
        }
    }
    found.context("source blob missing")
}
fn nanos(date: &Value) -> Result<i64> {
    let date = string(date)?;
    let (_, frac) = date
        .split_once('.')
        .context("timestamp missing fractional seconds")?;
    let frac = frac.strip_suffix('Z').context("timestamp must use UTC")?;
    ensure!(
        (1..=9).contains(&frac.len()) && frac.bytes().all(|b| b.is_ascii_digit()),
        "invalid nanosecond timestamp"
    );
    chrono::DateTime::parse_from_rfc3339(date)?
        .timestamp_nanos_opt()
        .context("timestamp out of range")
}
pub(crate) fn run(archive_run: &Path, detectr: &Path, out: &Path) -> Result<Value> {
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(out)?;
    let original = report("native-result.json")?;
    let acquired = archive_run.join("run-v2");
    let evidence = archive_run.join("measured-v2.json");
    ensure!(
        hash(&evidence)? == string(&original["measured_sha256"])?,
        "unexpected acquisition evidence"
    );
    let measured = load(evidence)?;
    let archive = archive_run.join("archive");
    ensure!(
        hash(&archive)? == string(&measured["raw_archive_executable_sha256"])?,
        "archive verifier digest mismatch"
    );
    let receipt_file = acquired.join("receipt-1.json");
    let collection = acquired.join("raw-collection");
    let verified = parse(&output(
        child(&archive, 180)
            .arg("verify")
            .arg(&collection)
            .arg(&receipt_file),
        "verify collection",
    )?)?;
    let receipt = &verified["receipt"];
    let receipt_hash = string(&original["raw_receipt_sha256"])?;
    ensure!(
        verified["receipt_sha256"] == receipt_hash,
        "unexpected acquired object"
    );
    let raw_hash = string(&receipt["input_sha256"])?;
    let raw = alertr::codec::read(&find_blob(&collection.join(".sources"), raw_hash)?, LIMIT)?;
    ensure!(
        raw == alertr::codec::read(&acquired.join("raw.ndjson"), LIMIT)? && sha(&raw) == raw_hash,
        "raw custody mismatch"
    );
    let source = url::Url::parse(string(&receipt["source"])?)?;
    let bucket = source.host_str().context("missing bucket")?;
    let versions: Vec<_> = source
        .query_pairs()
        .filter(|(k, _)| k == "versionId")
        .map(|(_, v)| v)
        .collect();
    let [version] = versions.as_slice() else {
        anyhow::bail!("expected exactly one version")
    };
    let mapping: Mapping = serde_json::from_value(load(
        archive_run.join("workspace/experiments/bucket-site/buckets-v1.json"),
    )?)?;
    let revision = sha(&serde_json::to_vec(&mapping)?);
    let sites: Vec<_> = mapping
        .rules
        .iter()
        .filter(|r| r.bucket == bucket)
        .map(|r| r.site_id.as_str())
        .collect();
    let [site] = sites.as_slice() else {
        anyhow::bail!("expected exactly one site")
    };
    ensure!(
        array(&measured["mapping_assignments"])?.contains(&json!([bucket, site, revision]))
            && measured["original_version_bound_to"] == *site,
        "acquisition binding mismatch"
    );
    let binding = json!({
        "tenant": TENANT,
        "endpoint": ENDPOINT,
        "bucket": bucket,
        "object_key": percent_decode_str(source.path().trim_start_matches('/')).decode_utf8()?,
        "version_id": version,
        "site_id": site,
        "mapping_revision": revision,
        "receipt_sha256": receipt_hash
    });
    save(out.join("binding.json"), &binding)?;
    fs::write(out.join("raw.ndjson"), &raw)?;
    fs::copy(receipt_file, out.join("raw-receipt.json"))?;
    let (events, findings) = publish(detectr, out, &raw, &binding, 4)?;
    let tickets = json!([
        {
            "id": "CHG-LAB-01",
            "text": r"Install the AshLogRotate service on FILE-01.office.example using C:\Windows\System32\ashlogrotate.exe."
        },
        {
            "id": "CHG-LAB-02",
            "text": r"Install the AshAccountBridge service on FILE-01.office.example using C:\Program Files\Office\ashaccountbridge.exe."
        }
    ]);
    let mut scoped = tickets.clone();
    for ticket in scoped.as_array_mut().context("invalid tickets")? {
        ticket["tenant"] = json!(TENANT);
        ticket["site_id"] = json!(site);
        ticket["revision"] = json!("v1");
        ticket["available_at"] = json!("2025-05-12T08:00:00Z");
    }
    save(out.join("tickets.json"), &scoped)?;
    for (i, e) in events.iter().take(2).enumerate() {
        let f = &e["fields"];
        save(
            out.join(format!("worker-request-{}.json", i + 1)),
            &json!({
                "alert": {
                    "host": f["Computer"],
                    "service": f["ServiceName"],
                    "executable": f["ServiceFileName"]
                },
                "tickets": tickets
            }),
        )?;
    }
    let mut files = json!({});
    for name in object(&original["files"])?.keys() {
        files[name] = json!(hash(out.join(name))?);
    }
    Ok(json!({
        "archive_sha256": hash(archive)?,
        "detectr_sha256": hash(detectr)?,
        "raw_receipt_sha256": receipt_hash,
        "measured_sha256": original["measured_sha256"],
        "records": events.len(),
        "findings": array(&findings)?.len(),
        "files": files
    }))
}

/// Publish the first two matching Windows service records in a native qualification batch.
pub(super) fn publish(
    detectr: &Path,
    out: &Path,
    raw: &[u8],
    binding: &Value,
    records: usize,
) -> Result<(Vec<Value>, Value)> {
    let tenant = string(&binding["tenant"])?;
    let endpoint = string(&binding["endpoint"])?;
    let receipt_hash = string(&binding["receipt_sha256"])?;
    let mut events = Vec::new();
    let mut ids = Vec::new();
    let mut latest = None;
    let occurrences = alertr::assessment::RawOccurrenceIds::new(tenant, endpoint, receipt_hash)?;
    for (offset, row) in ndjson(raw)?.into_iter().enumerate() {
        let line = offset + 1;
        let id = occurrences.for_line(line);
        let kind = string(&row["kind"])?;
        let category = match kind {
            "security" => "service_installation",
            "sysmon" => "process_creation",
            _ => anyhow::bail!("unknown source kind"),
        };
        let mut fields = row["fields"].clone();
        ensure!(
            object(&fields)?.values().all(Value::is_string),
            "invalid source field"
        );
        let ts = nanos(&fields["SystemTime"])?;
        fields["detectr.timestamp_ns"] = json!(ts);
        let at = ts.div_euclid(1_000_000_000);
        latest = Some(latest.map_or(at, |n: i64| n.max(at)));
        events.push(json!({
            "id": id,
            "at": at,
            "logsource": {"product": "windows", "category": category, "service": kind},
            "fields": fields
        }));
        ids.push(json!({"line": line, "source_event_id": id, "timestamp_ns": ts}));
    }
    save(out.join("lines.json"), &json!(ids))?;
    let batch = out.join("batch.json");
    let package = out.join("package.json");
    save(
        &batch,
        &json!({
            "format": "detectr.batch/1",
            "tenant": tenant,
            "evaluated_at": latest.context("empty batch")?+1,
            "events": events
        }),
    )?;
    save(
        &package,
        &json!({
            "format": "detectr.package/1",
            "id": RULE,
            "revision": "v1",
            "mode": "streaming",
            "rules": RULE_TEXT,
            "checks": []
        }),
    )?;
    let matched = output(
        child(detectr, 180).arg("match").arg(&package).arg(&batch),
        "detectr match",
    )?;
    let matched_path = out.join("match-receipt.json");
    fs::write(&matched_path, &matched)?;
    let published = output(
        child(detectr, 180)
            .arg("finding-publications")
            .arg(matched_path)
            .arg(sha(&matched))
            .arg(&batch),
        "finding-publications",
    )?;
    let findings = parse(&published)?;
    let expected = by_id(&ids[..ids.len().min(2)], "/source_event_id")?;
    let actual = by_id(array(&findings)?, "/source_event_id")?;
    ensure!(
        parse(&matched)?["processed"] == records
            && events.len() == records
            && object(&actual)?.len() == 2
            && object(&expected)?.len() == 2,
        "unexpected record or finding count"
    );
    for (id, f) in object(&actual)? {
        ensure!(
            expected[id]["timestamp_ns"] == nanos(&f["observed_at"])?,
            "native observation timestamp changed"
        );
    }
    fs::write(out.join("findings.json"), published)?;
    Ok((events, findings))
}

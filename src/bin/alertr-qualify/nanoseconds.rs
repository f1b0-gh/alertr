use super::{common::*, native, siem::Dispatch};

const START: &str = "2026-10-09T10:00:00.123456789Z";
const END: &str = "2026-10-09T10:00:00.123456790Z";
const FIRST_NS: i64 = 1_791_540_000_123_456_789;
const TENANT: &str = "ns-fixture";
const SITE: &str = "north";

pub(super) fn run(detectr: &Path, postgres: &Path, elastic: &Path) -> Result<Value> {
    let temp = tempfile::tempdir()?;
    let dir = temp.path();
    let mut raw = Vec::new();
    let mut lines = Vec::new();
    for (offset, time) in [START, END].into_iter().enumerate() {
        let line = serde_json::to_vec(&json!({"kind":"security","fields":{
            "SystemTime":time,"Computer":"lab","EventID":"4697","EventRecordID":offset.to_string(),
            "ServiceName":"test","ServiceFileName":"test.exe"
        }}))?;
        lines.push(sha(&line));
        raw.extend(line);
        raw.push(b'\n');
    }
    let source = "s3://input/windows.ndjson?versionId=v1";
    let raw_sha = sha(&raw);
    let receipt = json!({"version":"normalizr.raw/1",
        "id":sha(&serde_json::to_vec(&("normalizr.raw/1",source,&raw_sha,raw.len(),"envelope"))?),
        "source":source,"input_sha256":raw_sha,"input_bytes":raw.len(),"format":"envelope"});
    let receipt_sha = sha(&serde_json::to_vec(&receipt)?);
    let binding = json!({"tenant":TENANT,"site_id":SITE,"endpoint":"synthetic-s3",
        "bucket":"input","object_key":"windows.ndjson","version_id":"v1",
        "mapping_revision":sha(b"ns fixture"),"receipt_sha256":receipt_sha});
    let binding_file = dir.join("binding.json");
    save(&binding_file, &binding)?;
    save(
        dir.join("raw-receipt.json"),
        &json!({"receipt":receipt,"receipt_sha256":receipt_sha}),
    )?;
    fs::write(dir.join("raw.ndjson"), &raw)?;
    let (events, publications) = native::publish(detectr, dir, &raw, &binding, 2)?;
    let findings = by_id(array(&publications)?, "/source_event_id")?;
    let pg_profile = load(postgres)?;
    let es_profile = load(elastic)?;
    ensure!(
        pg_profile["destination"] == "postgresql" && es_profile["destination"] == "elasticsearch",
        "incorrect destination profiles"
    );
    let es = Elastic::new(&es_profile, string(&es_profile["index"])?.into())?;
    let es_version = es.request("GET", "/", None)?["version"]["number"].clone();
    let pg_version: String = pg(&pg_profile)?
        .query_one("SHOW server_version", &[])?
        .try_get(0)?;
    let read = |destination: &Path, target: &Target| -> Result<Value> {
        let dispatch = Dispatch {
            native: dir,
            destination,
            bin: binary()?,
            environment: None,
        };
        dispatch.init()?;
        let mut process = dispatch.process(END, &binding_file);
        process.arg("--findings").arg(dir.join("findings.json"));
        let emitted = by_id(
            &ndjson(&output(&mut process, "process native findings")?)?,
            "/event/id",
        )?;
        ensure!(
            emitted
                == by_id(
                    &ndjson(&output(&mut process, "replay native findings")?)?,
                    "/event/id"
                )?,
            "replay changed canonical alerts"
        );
        let stored = target.search(TENANT, SITE, Some(1))?;
        ensure!(
            stored == emitted && object(&stored)?.len() == 2,
            "readback changed alerts"
        );
        if let Target::Es(es) = target {
            let index = format!("{}-alertr", es.index);
            let result = es.request(
                "POST",
                &format!("/{index}/_search"),
                Some(json!({"query":{"bool":{"filter":[
                {"term":{"tenant":TENANT}},{"term":{"site.id":SITE}},
                {"range":{"@timestamp":{"gte":START,"lt":END}}}]}}})),
            )?;
            let hits = &result["hits"];
            ensure!(
                hits["total"] == json!({"value":1,"relation":"eq"})
                    && hits["hits"][0]["_id"]
                        == findings
                            [string(&events.first().context("missing first observation")?["id"])?]
                            ["publication_id"],
                "date_nanos one-nanosecond range changed"
            );
        }
        Ok(stored)
    };
    let stored = read(postgres, &Target::Pg(pg_profile))?;
    ensure!(
        read(elastic, &Target::Es(es))? == stored,
        "SIEM destinations differ"
    );
    let mut observations = Vec::new();
    for (i, (event, line_hash)) in events.iter().zip(lines).enumerate() {
        let finding = &findings[string(&event["id"])?];
        let id = string(&finding["publication_id"])?;
        let doc = &stored[id];
        native_events(doc, &finding["event"], &binding)?;
        let evidence = &doc["alertr"]["evidence"];
        let ns = FIRST_NS + i64::try_from(i)?;
        ensure!(
            doc["event"]["id"] == id
                && doc["@timestamp"] == finding["observed_at"]
                && alertr::assessment::instant(string(&doc["@timestamp"])?)? == i128::from(ns)
                && evidence["raw_line"] == i + 1
                && evidence["raw_line_sha256"] == line_hash
                && evidence["source_event_id"] == event["id"]
                && evidence["match_receipt_sha256"] == finding["receipt_sha256"],
            "occurrence, timestamp or evidence changed"
        );
        observations.push(json!({
            "timestamp_ns": ns.to_string(),
            "observed_at": doc["@timestamp"],
            "publication_id": id,
            "candidate_id": finding["candidate_id"],
            "source_event_id": event["id"],
            "raw_line": i + 1,
            "raw_line_sha256": line_hash,
            "alert_sha256": sha(&canonical(doc)?)
        }));
    }
    Ok(json!({
        "postgres_version": pg_version,
        "elasticsearch_version": es_version,
        "detectr_sha256": hash(detectr)?,
        "alertr_sha256": hash(binary()?)?,
        "observations": observations,
        "range_hit_count": 1,
        "match_receipt_sha256": hash(dir.join("match-receipt.json"))?
    }))
}

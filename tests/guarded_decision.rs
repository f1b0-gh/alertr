use std::{collections::BTreeSet, env, fs, path::PathBuf, process::Command};

use alertr::{
    assessment::{
        Binding, Finding, GuardedDecisions, RawOccurrenceIds, consolidate, prepare_matches,
        verified_records,
    },
    codec::{canonical, parse, sha},
};
use anyhow::{Context, Result, ensure};
use detectr::{
    Batch, DecisionDisposition, DecisionPolicy, Package, RetainedDecisionEvidence,
    contracts::codec::encode, decide, evaluate, finding_publications,
};
use serde_json::{Value, json};

const PACKAGE: &[u8] = include_bytes!("../../detectr/examples/process-pivot-package.json");
const POLICY: &[u8] = include_bytes!("../../detectr/examples/process-pivot-policy.json");
const SNAPSHOTS: &[u8] = include_bytes!("../../detectr/examples/decision-snapshots.json");
const CUTOFF: &str = "1970-01-01T00:00:20Z";
const ENDPOINT: &str = "synthetic-ingest";

struct Capture {
    raw: Vec<u8>,
    milestone: Value,
    binding: Binding,
    batch: Batch,
}

fn capture(endpoint: &str) -> Result<Capture> {
    let fields = json!({
        "SystemTime": "1970-01-01T00:00:15Z", "Computer": "asset-1",
        "EventID": "10", "EventRecordID": "731",
        "TargetImage": r"C:\Windows\System32\lsass.exe",
        "process.id": "process-1", "host.id": "asset-1"
    });
    // Two copies of the same captured line must have different occurrence IDs.
    let line = serde_json::to_string(&json!({"kind":"sysmon","fields":fields}))?;
    let raw = format!("{line}\r\n{line}\r\n").into_bytes();
    let source = "s3://input/sysmon.ndjson?versionId=v1";
    let raw_sha = sha(&raw);
    let receipt_id = sha(&encode(&(
        "normalizr.raw/1",
        source,
        &raw_sha,
        raw.len(),
        "envelope",
    ))?);
    let receipt = json!({"version":"normalizr.raw/1","id":receipt_id,"source":source,
        "input_sha256":raw_sha,"input_bytes":raw.len(),"format":"envelope"});
    let receipt_sha = sha(&encode(&receipt)?);
    let binding = Binding {
        tenant: "acme".into(),
        site_id: "north".into(),
        endpoint: endpoint.into(),
        bucket: "input".into(),
        object_key: "sysmon.ndjson".into(),
        version_id: "v1".into(),
        mapping_revision: sha(b"synthetic mapping"),
        receipt_sha256: receipt_sha.clone(),
    };
    let mut events = Vec::new();
    let ids = RawOccurrenceIds::new(&binding.tenant, &binding.endpoint, &binding.receipt_sha256)?;
    for (offset, line) in std::str::from_utf8(&raw)?.lines().enumerate() {
        let occurrence = ids.for_line(offset + 1);
        let mut projected = parse(line.as_bytes())?["fields"].clone();
        projected["activity.id"] = json!(occurrence);
        events.push(json!({"id":occurrence,"at":15,
            "logsource":{"product":"windows","category":"process_access"},"fields":projected}));
    }
    let batch = serde_json::from_value(json!({"format":"detectr.batch/1","tenant":binding.tenant,
        "evaluated_at":20,"events":events}))?;
    Ok(Capture {
        raw,
        binding,
        batch,
        milestone: json!({"receipt":receipt,"receipt_sha256":receipt_sha}),
    })
}

fn retained_evidence(batch: &Batch) -> Result<Vec<RetainedDecisionEvidence>> {
    let mut snapshots: Vec<Value> = serde_json::from_slice(SNAPSHOTS)?;
    let activity = snapshots
        .iter_mut()
        .find(|s| s["source"] == "activity")
        .context("activity fixture")?;
    let template = activity["records"][0].clone();
    activity["records"] = Value::Array(
        batch
            .events
            .iter()
            .enumerate()
            .map(|(i, event)| {
                let mut record = template.clone();
                record["id"] = json!(format!("activity-record-{}", i + 1));
                record["subject"]["value"] = json!(event.id);
                record
            })
            .collect(),
    );
    snapshots
        .iter()
        .map(|snapshot| {
            let bytes = serde_json::to_vec_pretty(snapshot)?;
            Ok(RetainedDecisionEvidence::admit(&bytes, &sha(&bytes))?)
        })
        .collect()
}

struct Publications {
    capture: Capture,
    receipt: Vec<u8>,
    finding_bytes: Vec<u8>,
    findings: Vec<Finding>,
    decisions: Vec<Value>,
}

impl Publications {
    fn new(endpoint: &str) -> Result<Self> {
        let capture = capture(endpoint)?;
        let package = Package::admit(PACKAGE)?;
        let policy = DecisionPolicy::admit(&package, POLICY, &sha(POLICY))?;
        let sources = retained_evidence(&capture.batch)?;
        let matched = evaluate(&package, &capture.batch)?;
        let receipt = encode(&matched)?;
        let finding_bytes = encode(&finding_publications(
            &receipt,
            &sha(&receipt),
            &capture.batch,
        )?)?;
        let findings: Vec<Finding> = serde_json::from_slice(&finding_bytes)?;
        assert_eq!(findings.len(), 2);
        let mut decisions = Vec::new();
        for observation in &matched.matches {
            let decision = decide(&package, &capture.batch, observation, &policy, &sources)?;
            assert_eq!(decision.disposition(), DecisionDisposition::Dismiss);
            decisions.push(serde_json::to_value(decision)?);
        }
        Ok(Self {
            capture,
            receipt,
            finding_bytes,
            findings,
            decisions,
        })
    }

    fn alert(&self, index: usize, cutoff: &str) -> Result<Value> {
        let Capture {
            raw,
            binding,
            milestone,
            ..
        } = &self.capture;
        let records = verified_records(binding, milestone, raw)?;
        consolidate(
            &self.findings[index],
            binding,
            &records,
            &prepare_matches(&self.receipt)?,
            cutoff,
            &[],
            None,
            1,
        )
    }

    fn envelope(&self, decision: &Value) -> Value {
        json!({"format":"alertr.guarded-decisions/1","tenant":self.capture.binding.tenant,
            "site_id":self.capture.binding.site_id,"decisions":{(self.findings[0].publication_id.clone()):decision}})
    }
}

fn admit(envelope: &Value) -> Result<GuardedDecisions> {
    let bytes = encode(envelope)?;
    GuardedDecisions::admit(&bytes, &sha(&bytes))
}

#[test]
fn lsass_alert_retains_detectrs_full_decision_and_four_citations_on_replay() -> Result<()> {
    let docs = Publications::new(ENDPOINT)?;
    let decision = &docs.decisions[0];
    let envelope = docs.envelope(decision);
    let admitted = admit(&envelope)?;
    let original = docs.alert(0, CUTOFF)?;
    assert!(original["alertr"].get("guarded_decision").is_none());
    let mut alert = original.clone();
    admitted.attach(&mut alert)?;
    let assessment = &alert["alertr"];
    assert_eq!(alert["event"]["id"], docs.findings[0].publication_id);
    assert_eq!(assessment["evidence"], original["alertr"]["evidence"]);
    assert_eq!(assessment["authorization"], "unresolved");
    assert_eq!(
        assessment["guarded_decisions_sha256"],
        sha(&encode(&envelope)?)
    );
    let retained = &assessment["guarded_decision"];
    assert_eq!(retained, decision);
    assert_eq!(retained["disposition"], "dismiss");
    let obligations = retained["obligations"]
        .as_array()
        .context("missing obligations")?;
    assert_eq!(obligations.len(), 4);
    let mut records = BTreeSet::new();
    for obligation in obligations {
        assert_eq!(obligation["event_id"], docs.findings[0].source_event_id);
        assert_eq!(obligation["status"], "satisfied");
        let citations = obligation["citations"]
            .as_array()
            .context("missing citations")?;
        assert_eq!(citations.len(), 1);
        records.insert(
            citations[0]["record_id"]
                .as_str()
                .context("missing record ID")?,
        );
    }
    assert_eq!(
        records,
        BTreeSet::from([
            "activity-record-1",
            "asset-record",
            "binary-record",
            "process-record"
        ])
    );
    let bytes = canonical(&alert)?;
    let revision = assessment["revision"].clone();
    assert_ne!(revision, original["alertr"]["revision"]);
    let mut unsigned = alert.clone();
    unsigned["alertr"]
        .as_object_mut()
        .context("alert object")?
        .remove("revision");
    assert_eq!(revision, sha(&canonical(&unsigned)?));
    let mut replay = docs.alert(0, CUTOFF)?;
    admit(&envelope)?.attach(&mut replay)?;
    assert_eq!(canonical(&replay)?, bytes);
    Ok(())
}

#[test]
fn decision_from_the_other_identical_raw_line_is_refused() -> Result<()> {
    let docs = Publications::new(ENDPOINT)?;
    let mut first = docs.alert(0, CUTOFF)?;
    let original = first.clone();
    let second = docs.alert(1, CUTOFF)?;
    for alert in [&first, &second] {
        assert_eq!(alert["rule"]["id"], "lsass");
    }
    let a = &first["alertr"]["evidence"];
    let b = &second["alertr"]["evidence"];
    assert_eq!(a["raw_line_sha256"], b["raw_line_sha256"]);
    assert_ne!(a["source_event_id"], b["source_event_id"]);
    assert_eq!((&a["raw_line"], &b["raw_line"]), (&json!(1), &json!(2)));
    let substituted = admit(&docs.envelope(&docs.decisions[1]))?;
    assert!(substituted.attach(&mut first).is_err());
    assert_eq!(first, original);
    Ok(())
}

#[test]
fn trusted_decision_must_match_publication_scope_and_cutoff() -> Result<()> {
    let docs = Publications::new(ENDPOINT)?;
    let envelope = docs.envelope(&docs.decisions[0]);
    let original = docs.alert(0, CUTOFF)?;
    let id = &docs.findings[0].publication_id;
    for (pointer, replacement) in [
        ("/site_id".to_owned(), json!("other-site")),
        ("/tenant".to_owned(), json!("other-tenant")),
        (format!("/decisions/{id}/tenant"), json!("other-tenant")),
        (format!("/decisions/{id}/rule_id"), json!("other-rule")),
        (
            format!("/decisions/{id}/package_sha256"),
            json!(sha(b"other package")),
        ),
    ] {
        let mut changed = envelope.clone();
        *changed.pointer_mut(&pointer).context("fixture field")? = replacement;
        let mut alert = original.clone();
        assert!(
            admit(&changed).and_then(|d| d.attach(&mut alert)).is_err(),
            "{pointer}"
        );
        assert_eq!(alert, original, "{pointer}");
    }
    let admitted = admit(&envelope)?;
    let mut unrelated = docs.alert(1, CUTOFF)?;
    assert!(admitted.attach(&mut unrelated).is_err());
    for cutoff in [
        "1970-01-01T00:00:19Z",
        "1970-01-01T00:00:21Z",
        "1970-01-01T00:00:20.000000001Z",
    ] {
        let mut alert = docs.alert(0, cutoff)?;
        assert!(admitted.attach(&mut alert).is_err(), "{cutoff}");
    }
    let mut bytes = encode(&envelope)?;
    let accepted = sha(&bytes);
    bytes.push(b'\n');
    assert!(GuardedDecisions::admit(&bytes, &accepted).is_err());
    Ok(())
}

#[test]
#[ignore = "requires ALERTR_TEST_PG_DESTINATION pointing to a disposable database"]
fn process_replays_the_complete_lsass_decision_in_postgresql() -> Result<()> {
    let destination = PathBuf::from(env::var("ALERTR_TEST_PG_DESTINATION")?).canonicalize()?;
    let temp = tempfile::tempdir()?;
    let dir = temp.path();
    let docs = Publications::new(&sha(dir.as_os_str().as_encoded_bytes()))?;
    let cli = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_alertr"))
            .arg("--destination")
            .arg(&destination)
            .current_dir(dir)
            .args(args)
            .output()
    };
    let run = |args: &[&str]| -> Result<Vec<u8>> {
        let output = cli(args)?;
        ensure!(
            output.status.success(),
            "alertr failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(output.stdout)
    };
    fs::write(dir.join("binding.json"), encode(&docs.capture.binding)?)?;
    fs::write(dir.join("raw.ndjson"), &docs.capture.raw)?;
    fs::write(dir.join("milestone.json"), encode(&docs.capture.milestone)?)?;
    fs::write(dir.join("matches.json"), &docs.receipt)?;
    fs::write(dir.join("findings.json"), &docs.finding_bytes)?;
    run(&["init"])?;
    run(&["register-binding", "--binding", "binding.json"])?;
    fn process(pin: &str) -> [&str; 17] {
        [
            "process",
            "--binding",
            "binding.json",
            "--raw",
            "raw.ndjson",
            "--raw-receipt",
            "milestone.json",
            "--match-receipt",
            "matches.json",
            "--findings",
            "findings.json",
            "--cutoff",
            CUTOFF,
            "--guarded-decisions",
            "decisions.json",
            "--guarded-decisions-sha256",
            pin,
        ]
    }
    let write = |envelope: &Value| -> Result<String> {
        let bytes = encode(envelope)?;
        fs::write(dir.join("decisions.json"), &bytes)?;
        Ok(sha(&bytes))
    };
    let envelope = docs.envelope(&docs.decisions[0]);
    let mut bad = envelope.clone();
    let second_id = &docs.findings[1].publication_id;
    bad["decisions"][second_id] = docs.decisions[0].clone();
    assert!(!cli(&process(&write(&bad)?))?.status.success());

    let profile = parse(&fs::read(&destination)?)?;
    let conn = profile["connection_string"]
        .as_str()
        .context("missing PostgreSQL connection string")?;
    let mut db = postgres::Client::connect(conn, postgres::NoTls)?;
    let first_id = &docs.findings[0].publication_id;
    let ids = [first_id.as_str(), second_id.as_str()].to_vec();
    let count = db.query_one(
        "SELECT count(*) FROM alertr.alert WHERE finding_id = ANY($1)",
        &[&ids],
    )?;
    assert_eq!(count.try_get::<_, i64>(0)?, 0);

    let pin = write(&envelope)?;
    let output = run(&process(&pin))?;
    assert_eq!(run(&process(&pin))?, output);
    let alerts = std::str::from_utf8(&output)?
        .lines()
        .map(|line| parse(line.as_bytes()))
        .collect::<Result<Vec<_>>>()?;
    assert_eq!(alerts.len(), 2);
    assert_eq!(alerts[0]["alertr"]["guarded_decision"], docs.decisions[0]);
    assert_eq!(alerts[1], docs.alert(1, CUTOFF)?);
    for (finding, alert) in docs.findings.iter().zip(alerts) {
        let head = db.query_one(
            "SELECT generation, alert FROM alertr.current_alert WHERE tenant=$1 AND finding_id=$2",
            &[&finding.tenant, &finding.publication_id],
        )?;
        assert_eq!(head.try_get::<_, i64>(0)?, 1);
        assert_eq!(head.try_get::<_, Value>(1)?, alert);
    }
    if env::var("ALERTR_TEST_LOOKOUT_PROJECTION").as_deref() == Ok("1") {
        let job = sha(first_id.as_bytes());
        let handoff = |pin: &str| {
            let mut args = process(pin).to_vec();
            args.extend(["--workflow-handoff", "--handoff-id", &job]);
            cli(&args)
        };
        let original = handoff(&pin)?;
        ensure!(
            original.status.success(),
            "handoff failed: {}",
            String::from_utf8_lossy(&original.stderr)
        );
        assert_eq!(
            parse(&original.stdout)?,
            json!({"format":"alertr.workflow-ack/1","handoff_id":job,
                "findings_sha256":sha(&docs.finding_bytes), "committed":2})
        );
        let replay = handoff(&pin)?;
        assert!(replay.status.success());
        assert_eq!(replay.stdout, original.stdout);

        // Independently admitted bytes encode exactly the same decisions.
        let changed = serde_json::to_vec_pretty(&envelope)?;
        let changed_pin = sha(&changed);
        assert_ne!(changed_pin, pin);
        GuardedDecisions::admit(&changed, &changed_pin)?;
        fs::write(dir.join("decisions.json"), changed)?;
        let rejected = handoff(&changed_pin)?;
        assert!(!rejected.status.success());
        assert!(String::from_utf8_lossy(&rejected.stderr).contains("handoff identity"));

        let restored = handoff(&write(&envelope)?)?;
        assert!(restored.status.success());
        assert_eq!(restored.stdout, original.stdout);
    }
    Ok(())
}

use super::common::*;
use alertr::{
    assessment::{Ticket, ticket_result},
    executor::parse_executor,
};
use std::io::{BufRead, BufReader};
use std::process::{Child, Stdio};

fn fixture() -> Result<Command> {
    let python = std::env::var_os("ALERTR_WORKER_PYTHON").unwrap_or_else(|| "python3".into());
    let mut cmd = Command::new(python);
    cmd.arg(root()?.join("capabilities/change-ticket/tests/fixture.py"));
    Ok(cmd)
}
struct Service(Child);
impl Drop for Service {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

pub(crate) fn wasi(runtime: &Path, component: &Path) -> Result<Value> {
    let tmp = tempfile::tempdir()?;
    let log = tmp.path().join("requests.ndjson");
    fs::write(&log, [])?;
    let mut server = Service(
        fixture()?
            .arg("serve")
            .arg(&log)
            .stdout(Stdio::piped())
            .spawn()?,
    );
    let mut ready = String::new();
    BufReader::new(server.0.stdout.take().context("missing worker stdout")?)
        .read_line(&mut ready)?;
    let ready = parse(ready.as_bytes())?;
    let port = ready["port"].as_u64().context("invalid worker port")?;
    let config = json!({
        "enabled": true,
        "endpoint": format!("http://127.0.0.1:{port}/v1/change-ticket"),
        "runtime": runtime.canonicalize()?,
        "runtime_sha256": hash(runtime)?,
        "component": component.canonicalize()?,
        "component_sha256": hash(component)?
    });
    let ticket: Ticket = serde_json::from_value(json!({
        "id": "T1",
        "revision": "v3",
        "text": "Install the scheduled service.",
        "tenant": "acme",
        "site_id": "north",
        "available_at": "2025-05-12T09:00:00Z"
    }))?;
    let facts = json!({"host": "FILE-01", "service": "Updater", "executable": "update.exe"});
    let tickets = &[ticket];
    for disabled in [None, parse_executor(br#"{"enabled":false}"#)?] {
        ensure!(
            ticket_result(disabled.as_ref(), &facts, tickets, 30)?["status"] == "disabled",
            "expected disabled executor"
        );
    }
    let executor =
        parse_executor(&serde_json::to_vec(&config)?)?.context("enabled executor expected")?;
    ensure!(
        ticket_result(Some(&executor), &facts, &[], 30)?["status"] == "inapplicable",
        "empty candidate set admitted"
    );
    let mut bad = config.clone();
    bad["component_sha256"] = json!("0".repeat(64));
    let bad = parse_executor(&serde_json::to_vec(&bad)?)?;
    ensure!(
        ticket_result(bad.as_ref(), &facts, tickets, 30)?["status"] == "unavailable"
            && fs::metadata(&log)?.len() == 0,
        "pin mismatch reached the worker"
    );
    let statuses = ["suggested", "abstained", "invalid", "unavailable"];
    for expected in statuses {
        let r = ticket_result(Some(&executor), &facts, tickets, 60)?;
        ensure!(
            r["status"] == expected,
            "expected {expected}, received {}",
            r["status"]
        );
        if matches!(expected, "suggested" | "abstained") {
            ensure!(
                r["execution"] == ready["execution"],
                "execution metadata changed"
            );
        }
        if expected == "suggested" {
            ensure!(
                r["possible_related_change"]["quote"] == "scheduled service",
                "citation changed"
            );
        }
    }
    let requests = ndjson(&fs::read(log)?)?;
    let expected = json!({
        "alert": facts,
        "tickets": [{"id": "T1", "text": "Install the scheduled service."}]
    });
    ensure!(
        requests.len() == 4 && requests.iter().all(|r| *r == expected),
        "worker requests differ"
    );
    Ok(json!({
        "runtime_sha256": config["runtime_sha256"],
        "component_sha256": config["component_sha256"],
        "eligible_requests_received": requests.len(),
        "disabled_requests": 0,
        "statuses": statuses,
        "model_generations": 0,
        "response_source": "controlled transport fixture"
    }))
}
pub(crate) fn replay(packets: &Path, generations: &Path) -> Result<Value> {
    let expected = report("native-result.json")?["prior_reply_parser_replay"].clone();
    let sealed = |path: &Path, key: &str| -> Result<Vec<Value>> {
        let data = alertr::codec::read(path, LIMIT)?;
        ensure!(
            sha(&data) == string(&expected[key])?,
            "historical replay input digest mismatch"
        );
        ndjson(&data)
    };
    let inputs = by_id(&sealed(packets, "packets_sha256")?, "/id")?;
    let outputs = by_id(&sealed(generations, "generations_sha256")?, "/id")?;
    ensure!(
        object(&inputs)?.len() == object(&outputs)?.len(),
        "historical request count mismatch"
    );
    let mut cases = Vec::new();
    for (id, r) in object(&outputs)? {
        let row = inputs.get(id).context("missing historical request")?;
        let mut tickets = json!({});
        for t in array(&row["packet"]["tickets"])? {
            tickets[string(&t["id"])?] = json!(string(&t["text"])?);
        }
        ensure!(r["ended_eos"] == true, "incomplete sealed generation");
        cases.push(json!({"text": string(&r["text"])?, "tickets": tickets}));
    }
    let tmp = tempfile::tempdir()?;
    let path = tmp.path().join("cases.json");
    save(&path, &json!(cases))?;
    let decoded = parse(&output(
        fixture()?.arg("decode").arg(path),
        "GPU citation parser",
    )?)?;
    let rows = array(&decoded)?;
    ensure!(
        rows.len() == cases.len(),
        "worker returned incomplete replay"
    );
    let mut counts = std::collections::BTreeMap::new();
    for row in rows {
        let status = string(row)?;
        ensure!(
            matches!(status, "invalid" | "verbatim_nomination" | "abstained"),
            "unknown replay status"
        );
        *counts.entry(status).or_insert(0_u64) += 1;
    }
    Ok(json!({
        "rows": rows.len(),
        "statuses": counts,
        "packets_sha256": expected["packets_sha256"],
        "generations_sha256": expected["generations_sha256"]
    }))
}

pub(crate) fn ticket_bm25() -> Result<Value> {
    use std::io::Read;
    let mut raw = Vec::new();
    std::io::stdin().lock().take(65537).read_to_end(&mut raw)?;
    ensure!(raw.len() <= 65536, "oversized ticket request");
    let request = parse(&raw)?;
    let slate = request["tickets"]
        .as_array()
        .context("missing ticket candidates")?;
    let tickets: Vec<Ticket> = slate
        .iter()
        .map(|t| {
            serde_json::from_value(json!({
                "id":t["id"], "text":t["text"], "revision":"replay", "tenant":"replay",
                "site_id":"replay", "available_at":"1970-01-01T00:00:00Z"
            }))
        })
        .collect::<serde_json::Result<_>>()?;
    let executor = parse_executor(br#"{"enabled":true,"profile":"bm25"}"#)?;
    ticket_result(executor.as_ref(), &request["alert"], &tickets, 1)
}

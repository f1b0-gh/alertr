use alertr::codec::sha;
use anyhow::{Context, Result};
use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Output, Stdio},
};
use tempfile::tempdir;

fn run(profile: &Path, op: &str, input: &[u8]) -> Result<Output> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_alertr"))
        .arg("--destination")
        .arg(profile)
        .args(["stream-delivery", op])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if !input.is_empty() {
        child
            .stdin
            .take()
            .context("missing stdin")?
            .write_all(input)?;
    }
    Ok(child.wait_with_output()?)
}

#[test]
fn legacy_journal_bindings_ignore_rotated_credentials_and_limits() -> Result<()> {
    let dir = tempdir()?;
    let path = dir.path().join("profile.json");
    for (bytes, expected) in [
        (
            include_bytes!("fixtures/stream/elasticsearch.json").as_slice(),
            "e8e1dfd76fb414d9c756dc7317aea3475a64397bc97f193fa310f384ac66dcbc",
        ),
        (
            include_bytes!("fixtures/stream/postgresql.json").as_slice(),
            "cd4c898352ec4fcfaa1b9c9cdb4ee6cae14271d25c16340417d8f0ee1e1acfa9",
        ),
    ] {
        let mut config: Value = serde_json::from_slice(bytes)?;
        for timeout in [5, 120000] {
            config["timeout_ms"] = json!(timeout);
            if let Some(dsn) = config["connection_string"].as_str() {
                config["connection_string"] =
                    json!(dsn.replace("password=fixture", "password=sensitive-new-value"));
            }
            fs::write(&path, serde_json::to_vec(&config)?)?;
            let got = run(&path, "identity", &[])?;
            assert!(got.status.success());
            assert!(got.stderr.is_empty());
            assert_eq!(
                serde_json::from_slice::<Value>(&got.stdout)?,
                json!({"format":"alertr.stream-identity/1","binding":expected})
            );
        }
    }
    Ok(())
}

#[test]
fn refuses_malformed_and_misbound_input_before_storage_io() -> Result<()> {
    let dir = tempdir()?;
    let path = dir.path().join("profile.json");
    fs::write(&path, include_bytes!("fixtures/stream/postgresql.json"))?;
    let identity = run(&path, "identity", &[])?;
    let binding = serde_json::from_slice::<Value>(&identity.stdout)?["binding"].clone();
    let base = json!({"format":"alertr.stream-request/1","binding":binding,"tenant":"acme","id":"i","payload":"sensitive Δ\n"});
    for (key, bad) in [
        ("binding", json!(sha(b"wrong"))),
        ("format", json!("unknown")),
        ("extra", json!(1)),
        ("payload", json!("x\u{0}")),
        ("id", json!(":")),
    ] {
        let mut req = base.clone();
        req[key] = bad;
        let output = run(&path, "publish", &serde_json::to_vec(&req)?)?;
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        let diagnostic = std::str::from_utf8(&output.stderr)?;
        assert!(!diagnostic.contains("uncertain"));
        assert!(!diagnostic.contains("sensitive"));
    }
    let raw = serde_json::to_string(&base)?.replacen('{', r#"{"id":"other","#, 1);
    let output = run(&path, "reconcile", raw.as_bytes())?;
    assert!(!output.status.success());
    assert!(std::str::from_utf8(&output.stderr)?.contains("invalid stream request"));
    Ok(())
}

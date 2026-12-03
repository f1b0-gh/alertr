use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::Path,
    time::{Duration, Instant},
};

use alertr::{
    assessment::{Ticket, ticket_result},
    codec::sha,
    executor::{Executor, parse_executor},
};
use anyhow::{Context, Result};
use serde_json::{Value, json};

const HEADER: &[u8] = b"\0asm\x0d\0\x01\0";
const ENDPOINT: &str = "http://127.0.0.1:8765/v1/change-ticket";

fn config(runtime: &Path, component: &Path) -> Result<Value> {
    Ok(json!({
        "enabled":true, "runtime":runtime,"runtime_sha256":sha(&fs::read(runtime)?),
        "component":component,"component_sha256":sha(&fs::read(component)?),"endpoint":ENDPOINT,
    }))
}

fn parse_enabled(config: &Value) -> Result<Executor> {
    parse_executor(&serde_json::to_vec(config)?)?.context("expected enabled executor")
}

fn script(dir: &Path, commands: &str) -> Result<Value> {
    let runtime = dir.join("runtime");
    let component = dir.join("component");
    fs::write(&runtime, format!("#!/bin/sh\n{commands}\n"))?;
    fs::set_permissions(&runtime, fs::Permissions::from_mode(0o700))?;
    fs::write(&component, HEADER)?;
    config(&runtime, &component)
}

fn candidates() -> Result<Vec<Ticket>> {
    Ok(vec![serde_json::from_value(
        json!({"id":"T-é","revision":"v2","text":"install scheduled service","tenant":"acme","site_id":"north","available_at":"2025-01-01T00:00:00Z"}),
    )?])
}

fn call(config: &Value, timeout: u64) -> Result<Value> {
    ticket_result(
        Some(&parse_enabled(config)?),
        &json!({"host":"h","service":"s","executable":"e"}),
        &candidates()?,
        timeout,
    )
}

#[test]
fn config_requires_boolean_exact_fields_pins_and_private_http() -> Result<()> {
    assert!(parse_executor(br#"{"enabled":false}"#)?.is_none());
    for bytes in [
        br#"{}"#.as_slice(),
        br#"{"enabled":0}"#,
        br#"{"enabled":true}"#,
        br#"{"enabled":false,"token":"secret"}"#,
        br#"{"enabled":false,"enabled":false}"#,
    ] {
        assert!(parse_executor(bytes).is_err());
    }
    let dir = tempfile::tempdir()?;
    let config = script(dir.path(), "exit 0")?;
    for (field, bad) in [
        ("runtime", "relative"),
        ("component_sha256", "no pin"),
        ("endpoint", "https://secret:passwd@example.org/x"),
        ("endpoint", "http://example.org/x"),
        ("endpoint", "http://192.0.2.1/x"),
        ("endpoint", "http://localhost:bad/x"),
        ("endpoint", "http://localhost:0/x"),
        ("endpoint", "https://site"),
        ("endpoint", "http://2130706433/x"),
        ("endpoint", "http://loc%61lhost/x"),
        ("endpoint", "http://[::2]/x"),
        ("endpoint", "https://x/y?q=secret"),
    ] {
        let mut candidate = config.clone();
        candidate[field] = json!(bad);
        let error = parse_enabled(&candidate)
            .err()
            .context("configuration should have failed")?;
        assert!(!format!("{error:#}").contains("secret"));
    }
    for endpoint in [
        "https://service.example/x",
        "http://[::1]:8080/x",
        "http://localhost/x",
        "http://127.0.0.2/x",
        "HTTP://Localhost/x",
        "http://[::ffff:127.0.0.1]/x",
    ] {
        let mut candidate = config.clone();
        candidate["endpoint"] = json!(endpoint);
        parse_enabled(&candidate)?;
    }
    Ok(())
}

#[test]
fn timeout_nonzero_exit_bad_pin_component_and_oversize_remain_distinct() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let start = Instant::now();
    // A descendant retains stdout after the leader exits, while ignoring stdin.
    assert_eq!(
        call(&script(dir.path(), "sleep 30 &\nexit 0")?, 1)?["status"],
        "timeout"
    );
    assert!(start.elapsed() < Duration::from_secs(8));
    let failure = script(dir.path(), "exit 7")?;
    assert_eq!(call(&failure, 2)?["status"], "unavailable");
    let entered = dir.path().join("entered-runtime");
    let mut broken = script(dir.path(), &format!("touch '{}'", entered.display()))?;
    broken["runtime_sha256"] = json!("0".repeat(64));
    assert_eq!(call(&broken, 2)?["status"], "unavailable");
    assert!(!entered.try_exists()?);
    let invalid = script(dir.path(), "printf 'bad JSON'")?;
    assert_eq!(call(&invalid, 2)?["status"], "invalid");
    fs::write(dir.path().join("component"), b"\0asm\x01\0\0\0")?;
    let bad_component = config(&dir.path().join("runtime"), &dir.path().join("component"))?;
    assert_eq!(call(&bad_component, 2)?["status"], "unavailable");
    let large = script(dir.path(), "yes 123456789012345678901234567890")?;
    assert_eq!(call(&large, 2)?["status"], "invalid");
    Ok(())
}

#[test]
fn executor_transmits_exact_request_and_checks_citations_and_gpu_metadata() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let request=r#"{"alert":{"host":"h","service":"s","executable":"e"},"tickets":[{"id":"T-é","text":"install scheduled service"}]}"#.as_bytes();
    let execution = json!({"model":"fdtn-ai/Foundation-Sec-1.1-8B-Instruct","revision":"243b27655e01c87cc04fdb88632be7cd9e55ac1f","device":"cuda:0","gpu":"fixture","cuda":"fixture","weight_updates":0,"prompt_sha256":sha(include_bytes!("../capabilities/change-ticket/prompt.txt"))});
    for (status, nomination, device) in [
        (
            "suggested",
            json!({"ticket":"T-é","quote":"scheduled service"}),
            "cuda:0",
        ),
        ("abstained", json!({"ticket":null,"quote":null}), "cuda:0"),
        (
            "invalid",
            json!({"ticket":"T-é","quote":"scheduled elsewhere"}),
            "cuda:0",
        ),
        (
            "invalid",
            json!({"ticket":"T-other","quote":"scheduled service"}),
            "cuda:0",
        ),
        (
            "invalid",
            json!({"ticket":"T-é","quote":"scheduled service"}),
            "cpu",
        ),
        ("invalid", json!({"ticket":null}), "cuda:0"),
    ] {
        let mut metadata = execution.clone();
        metadata["device"] = json!(device);
        let answer = json!({"status":"ok","answer":{"nomination":nomination,"execution":metadata}});
        let commands = format!(
            "test \"$1 $2 $3 $4\" = 'run -Scli -Shttp -Sp3' && test -r \"$5\" && test \"$6\" = '{ENDPOINT}' || exit 3\ncat > '{}'\nprintf '%s' '{}'",
            dir.path().join("request").display(),
            answer
        );
        let result = call(&script(dir.path(), &commands)?, 2)?;
        assert_eq!(result["status"], status);
        assert_eq!(fs::read(dir.path().join("request"))?, request);
        assert_eq!(result["request_sha256"], sha(request));
        match status {
            "suggested" => assert_eq!(
                result["possible_related_change"],
                json!({"id":"T-é","revision":"v2","quote":"scheduled service","text_sha256":sha(b"install scheduled service")})
            ),
            "invalid" => assert!(result.get("execution").is_none()),
            _ => assert_eq!(result["execution"], execution),
        }
    }
    Ok(())
}

#[test]
fn pumps_stdin_and_stdout_together_at_the_response_byte_boundary() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let suffix = r#"{"status":"unavailable"}"#;
    let padding = 32768 - suffix.len();
    let count = dir.path().join("input-length");
    let commands = format!(
        "head -c 32769 /dev/zero >&2\nhead -c {padding} /dev/zero | tr '\\000' ' '\nwc -c > '{}'\nprintf '%s' '{suffix}'",
        count.display()
    );
    let executor = parse_enabled(&script(dir.path(), &commands)?)?;
    let mut tickets = candidates()?;
    tickets[0].text = "🦀".repeat(8192);
    for n in 2..=4 {
        let mut next = tickets[0].clone();
        next.id = n.to_string();
        tickets.push(next);
    }
    let facts = json!({"host":"h","service":"s","executable":"e"});
    assert_eq!(
        ticket_result(Some(&executor), &facts, &tickets, 2)?["status"],
        "unavailable"
    );
    assert!(fs::read_to_string(count)?.trim().parse::<usize>()? > 65536);
    Ok(())
}

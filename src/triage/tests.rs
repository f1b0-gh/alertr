use super::*;
use anyhow::{Context, Result as TestResult};
use std::os::unix::fs::symlink;
use std::process::Command;
use std::time::Duration;

fn task() -> Value {
    json!({"format":"detectr.triage-step/1","request_sha256":"a".repeat(64),"candidate_ids":["b".repeat(64)],"advice_status":"pending","advice_result_sha256":null})
}

fn confined() -> TestResult<tempfile::TempDir> {
    use std::os::unix::fs::DirBuilderExt;
    match fs::DirBuilder::new().mode(0o700).create(SCRATCH_ROOT) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e.into()),
    }
    Ok(tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(owned_parent(Path::new(SCRATCH_ROOT))?)?)
}

fn refusal<T>(result: Result<T>) -> TestResult<&'static str> {
    Ok(result.err().context("missing refusal")?.code())
}

#[test]
fn task_and_proposal_scope_are_closed() -> TestResult<()> {
    let valid = task();
    validate_task(&valid)?;
    let ids = (0..128)
        .map(|i| json!(format!("{i:064x}")))
        .collect::<Vec<_>>();
    let mut many = valid.clone();
    many["candidate_ids"] = json!(ids);
    validate_task(&many)?;
    many["candidate_ids"]
        .as_array_mut()
        .context("test candidates")?
        .push(json!("a".repeat(64)));
    assert_eq!(refusal(validate_task(&many))?, "candidate_ids");
    for (field, v, code) in [
        (
            "candidate_ids",
            json!(["b".repeat(64), "b".repeat(64)]),
            "candidate_ids",
        ),
        ("candidate_ids", json!(["x"]), "candidate_ids"),
        ("request_sha256", json!(""), "task_identity"),
        ("advice_status", json!("dismissed"), "advice_state"),
        (
            "advice_result_sha256",
            json!("d".repeat(64)),
            "advice_state",
        ),
        ("command", json!("sh"), "shape"),
    ] {
        let mut bad = valid.clone();
        bad[field] = v;
        assert_eq!(refusal(validate_task(&bad))?, code);
    }
    let proposal = json!({"format":"detectr.triage-proposal/1","request_sha256":valid["request_sha256"],"candidate_ids":valid["candidate_ids"],"action":"request_advice"});
    validate_proposal(&proposal, &valid)?;
    for (field, v, code) in [
        ("action", json!("shell"), "proposal_action"),
        ("candidate_ids", json!([]), "proposal_binding"),
        ("request_sha256", json!("d".repeat(64)), "proposal_binding"),
        ("url", json!("https://example.invalid"), "shape"),
        ("action", json!("dismiss"), "proposal_action"),
    ] {
        let mut bad = proposal.clone();
        bad[field] = v;
        assert_eq!(refusal(validate_proposal(&bad, &valid))?, code);
    }
    let mut scored = valid;
    scored["advice_status"] = json!("scored");
    scored["advice_result_sha256"] = json!("c".repeat(64));
    assert_eq!(
        refusal(validate_proposal(&proposal, &scored))?,
        "proposal_action"
    );
    let mut complete = proposal;
    complete["action"] = json!("complete");
    validate_proposal(&complete, &scored)?;
    Ok(())
}

#[test]
fn bounded_json_and_artifact_paths() -> TestResult<()> {
    for (data, code) in [
        (br#"{"a":1,"a":2}"#.to_vec(), "duplicate_key"),
        (
            [vec![b'['; 17], b"0".to_vec(), vec![b']'; 17]].concat(),
            "json_depth",
        ),
        (vec![b'x'; MAX_TASK + 1], "input_limit"),
        (br#"{"x":NaN}"#.to_vec(), "nonfinite_json"),
        (b"-Infinity".to_vec(), "nonfinite_json"),
        (vec![255], "json"),
    ] {
        assert_eq!(refusal(decode(&data, MAX_TASK))?, code);
    }
    assert_eq!(decode(br#""[NaN]" "#, MAX_TASK)?, json!("[NaN]"));
    for path in ["/absolute/\0x", "relative", "/absolute/\nx"] {
        assert_eq!(
            refusal(Artifact::parse(
                &json!({"path":path,"sha256":"a".repeat(64)})
            ))?,
            "artifact_reference"
        );
    }
    assert!(decode(br#"{"path":"\ud800"}"#, MAX_CONFIG).is_err());
    Ok(())
}

#[test]
fn owned_scratch_checks_ancestors_and_creation_failure() -> TestResult<()> {
    let dir = confined()?;
    let scratch = private_scratch(dir.path())?;
    assert_eq!(fs::metadata(scratch.path())?.mode() & 0o777, 0o700);
    scratch.close()?;
    let child = dir.path().join("child");
    fs::create_dir(&child)?;
    fs::set_permissions(&child, fs::Permissions::from_mode(0o700))?;
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o777))?;
    assert_eq!(refusal(owned_parent(&child))?, "scratch_owner");
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
    let link = dir.path().join("alias");
    symlink(&child, &link)?;
    assert_eq!(refusal(owned_parent(&link))?, "scratch_symlink");
    assert_eq!(
        refusal(owned_parent(&child.join("../child")))?,
        "scratch_path"
    );
    assert_eq!(refusal(owned_parent(Path::new("/tmp")))?, "scratch_path");
    if !rustix::process::getuid().is_root() {
        let artifact = json!({"path":"/unused","sha256":"a".repeat(64)});
        let config = serde_json::to_vec(
            &json!({"format":"detectr.triage-config/1","enabled":true,"component":artifact,"inspector":artifact,"runtime":artifact,"limits":{"fuel":100,"memory_bytes":65536,"timeout_ms":1000}}),
        )?;
        let data = serde_json::to_vec(&task())?;
        let cfg = dir.path().join("config");
        let task_path = dir.path().join("task");
        fs::write(&cfg, &config)?;
        fs::write(&task_path, &data)?;
        let args = Args {
            config: cfg,
            config_sha256: sha(&config),
            task: Some(task_path),
            task_sha256: Some(sha(&data)),
            scratch_parent: child.clone(),
        };
        fs::set_permissions(&child, fs::Permissions::from_mode(0o500))?;
        let result = run(&args);
        fs::set_permissions(&child, fs::Permissions::from_mode(0o700))?;
        let error = result
            .err()
            .context("private scratch creation should fail")?;
        assert_eq!(error.code(), "scratch_unavailable");
        assert_eq!(
            error
                .source
                .as_ref()
                .and_then(|e| e.downcast_ref::<io::Error>())
                .map(io::Error::kind),
            Some(io::ErrorKind::PermissionDenied)
        );
    }
    Ok(())
}

#[test]
fn snapshots_deliver_verified_bytes_and_refuse_changed_symlinks_and_pipes() -> TestResult<()> {
    let dir = confined()?;
    let source = dir.path().join("source");
    let copy = dir.path().join("copy");
    let pin = sha(b"wasm");
    let reference = Artifact {
        path: &source,
        pin: &pin,
    };
    let deadline = Instant::now() + Duration::from_secs(3);
    fs::write(&source, b"wasm")?;
    snapshot(&reference, &copy, 8, false, deadline)?;
    fs::write(&source, b"evil")?;
    assert_eq!(fs::read(&copy)?, b"wasm");
    assert_eq!(
        refusal(snapshot(
            &reference,
            &dir.path().join("bad"),
            8,
            false,
            deadline
        ))?,
        "digest"
    );
    fs::remove_file(&source)?;
    symlink(&copy, &source)?;
    assert_eq!(
        refusal(snapshot(
            &reference,
            &dir.path().join("alias"),
            8,
            false,
            deadline
        ))?,
        "artifact_unavailable"
    );
    fs::remove_file(&source)?;
    rustix::fs::mknodat(
        rustix::fs::CWD,
        &source,
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::RUSR,
        0,
    )?;
    assert_eq!(
        refusal(snapshot(
            &reference,
            &dir.path().join("fifo"),
            8,
            false,
            deadline
        ))?,
        "artifact_limit"
    );
    assert_eq!(refusal(read_file(&source, 8))?, "input_file");
    Ok(())
}

#[test]
fn bounded_combined_pipes_deadline_and_descendant_cleanup() -> TestResult<()> {
    let dir = confined()?;
    let run = |script: &str, input: &[u8], ms: u64, cap| {
        let mut cmd = Command::new("/bin/sh");
        cmd.arg("-c").arg(script);
        process::capture(
            cmd,
            input,
            dir.path(),
            Instant::now() + Duration::from_millis(ms),
            cap,
        )
    };
    assert_eq!(run("cat", b"hello", 1000, 64)?, b"hello");
    for (ending, expected) in [("exit 7", 7), ("kill -TERM $$", -15)] {
        let script = format!("printf out; printf err >&2; {ending}");
        let error = run(&script, b"", 1000, 6)
            .err()
            .context("expected runtime failure")?;
        assert_eq!(error.code(), "runtime_failed");
        let failure = error
            .source
            .as_ref()
            .and_then(|cause| cause.downcast_ref::<RuntimeFailure>())
            .context("missing runtime diagnostics")?;
        assert_eq!(failure.status, expected);
        assert_eq!(failure.stderr(), b"err");
    }
    assert_eq!(
        refusal(run("printf 'abcd'; printf 'efgh' >&2", b"", 1000, 7))?,
        "output_limit"
    );
    assert_eq!(
        refusal(run("sleep 30", &[1; 100_000], 100, 64))?,
        "deadline"
    );
    assert_eq!(
        refusal(run("exec 0<&- 1>&- 2>&-; sleep 30", b"", 100, 64))?,
        "deadline"
    );
    assert_eq!(refusal(run("sleep 30 & exit 0", b"", 100, 64))?, "deadline");
    // A descendant closing all three standard streams must still die when the
    // leader succeeds. An escaped descendant would write this late marker.
    run(
        "(sleep .2; touch leaked) </dev/null >/dev/null 2>&1 & exit 0",
        b"",
        1000,
        64,
    )?;
    std::thread::sleep(Duration::from_millis(300));
    assert!(!dir.path().join("leaked").try_exists()?);
    Ok(())
}

use std::{
    env, fs, io,
    net::TcpListener,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Command,
};

use alertr::{
    codec::{canonical, sha},
    triage::{self, Args, RuntimeFailure, TriageError},
};
use anyhow::{Context, Result};
use serde_json::{Value, json};

fn scratch() -> Result<tempfile::TempDir> {
    let root = Path::new("/tmp/alertr");
    match fs::DirBuilder::new().mode(0o700).create(root) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e.into()),
    }
    Ok(tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .prefix("test-triage-")
        .tempdir_in(root)?)
}

fn args(root: &Path, config: &Value, task: Option<&Value>) -> Result<Args> {
    let config_bytes = serde_json::to_vec(config)?;
    let config_path = root.join("config.json");
    fs::write(&config_path, &config_bytes)?;
    let task_path = root.join("task.json");
    let task_pin = if let Some(value) = task {
        let data = serde_json::to_vec(value)?;
        fs::write(&task_path, &data)?;
        Some(sha(&data))
    } else {
        None
    };
    let parent = root.join("scratch");
    fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(&parent)?;
    Ok(Args {
        config: config_path,
        config_sha256: sha(&config_bytes),
        task: task.map(|_| task_path),
        task_sha256: task_pin,
        scratch_parent: parent,
    })
}

#[test]
fn disabled_is_lazy_but_still_checks_schema_and_pin() -> Result<()> {
    let root = scratch()?;
    let mut config = json!({"format":"detectr.triage-config/1","enabled":false});
    let mut cli = args(root.path(), &config, None)?;
    cli.scratch_parent = "/unavailable".into();
    assert_eq!(
        triage::run(&cli)?,
        json!({"format":"detectr.triage-result/1","config_sha256":cli.config_sha256,"outcome":"disabled","execution_authorized":false})
    );
    cli.config_sha256 = "f".repeat(64);
    assert_eq!(
        triage::run(&cli).err().context("missing refusal")?.code(),
        "digest"
    );
    config["native_fallback"] = true.into();
    assert_eq!(
        triage::run(&args(root.path(), &config, None)?)
            .err()
            .context("missing refusal")?
            .code(),
        "shape"
    );
    Ok(())
}

#[test]
fn cli_uses_stable_error_envelope_and_exit_two() -> Result<()> {
    let root = scratch()?;
    let cli = args(
        root.path(),
        &json!({"enabled":false,"format":"detectr.triage-config/1"}),
        None,
    )?;
    let output = Command::new(env!("CARGO_BIN_EXE_alertr"))
        .args(["triage", "--config"])
        .arg(&cli.config)
        .args(["--config-sha256", &"0".repeat(64)])
        .output()?;
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert_eq!(
        serde_json::from_slice::<Value>(&output.stderr)?,
        json!({"format":"detectr.triage-error/1","code":"digest"})
    );
    Ok(())
}

fn task(status: &str) -> Value {
    json!({"format":"detectr.triage-step/1","request_sha256":"a".repeat(64),"candidate_ids":["b".repeat(64)],"advice_status":status,"advice_result_sha256":if status=="pending"{Value::Null}else{json!("c".repeat(64))}})
}

fn reference(path: &Path) -> Result<Value> {
    Ok(json!({"path":path.canonicalize()?,"sha256":sha(&fs::read(path)?)}))
}

struct Live {
    root: tempfile::TempDir,
    config: Value,
    probe: Value,
    inspector: PathBuf,
}
impl Live {
    fn new() -> Result<Self> {
        let path = |name: &str| {
            env::var_os(format!("ALERTR_TRIAGE_{name}"))
                .map(PathBuf::from)
                .with_context(|| format!("provision ALERTR_TRIAGE_{name}"))
        };
        let inspector = path("INSPECTOR")?;
        let config = json!({"format":"detectr.triage-config/1","enabled":true,"component":reference(&path("COMPONENT")?)?,"inspector":reference(&inspector)?,"runtime":reference(&path("RUNTIME")?)?,"limits":{"fuel":100000000,"memory_bytes":67108864,"timeout_ms":30000}});
        let mut probe = config.clone();
        probe["component"] = reference(&path("PROBE")?)?;
        Ok(Self {
            root: scratch()?,
            config,
            probe,
            inspector,
        })
    }
    fn execute(&self, task: &Value, config: &Value) -> Result<Result<Value, TriageError>> {
        let cli = args(self.root.path(), config, Some(task))?;
        let out = triage::run(&cli);
        assert!(
            fs::read_dir(&cli.scratch_parent)?.next().is_none(),
            "private scratch was retained"
        );
        if let Ok(result) = &out {
            assert_eq!(result["outcome"], "proposed");
            assert_eq!(result["execution_authorized"], false);
            assert_eq!(result["sandbox"], "wasi-0.3");
            assert_eq!(result["task_sha256"], cli.task_sha256.context("task pin")?);
            assert_eq!(result["component_sha256"], config["component"]["sha256"]);
            assert_eq!(
                result["proposal_sha256"],
                sha(&canonical(&result["proposal"])?)
            );
        }
        Ok(out)
    }
    fn refuses(&self, wasm: &Path, expected: &str) -> Result<()> {
        let mut config = self.config.clone();
        config["component"] = reference(wasm)?;
        assert_eq!(
            self.execute(&task("pending"), &config)?
                .err()
                .context("unexpected component admission")?
                .code(),
            expected
        );
        Ok(())
    }
    fn tools(&self, args: &[&str], input: &Path, output: &Path) -> Result<()> {
        let status = Command::new(&self.inspector)
            .args(args)
            .arg(input)
            .arg("-o")
            .arg(output)
            .status()?;
        anyhow::ensure!(status.success(), "wasm-tools fixture generation failed");
        Ok(())
    }
}

#[test]
#[ignore = "requires explicit ALERTR_TRIAGE_COMPONENT, PROBE, RUNTIME and INSPECTOR artifacts"]
fn live_reference_policy_preserves_candidates() -> Result<()> {
    let live = Live::new()?;
    for (status, action) in [
        ("pending", "request_advice"),
        ("scored", "complete"),
        ("unavailable", "complete"),
    ] {
        let task = task(status);
        let out = live.execute(&task, &live.config)??;
        assert_eq!(out["proposal"]["action"], action);
        assert_eq!(out["proposal"]["candidate_ids"], task["candidate_ids"]);
    }
    let mut zero = task("pending");
    zero["candidate_ids"] = json!([]);
    assert_eq!(
        live.execute(&zero, &live.config)??["proposal"]["action"],
        "complete"
    );

    Ok(())
}

#[test]
#[ignore = "requires explicit ALERTR_TRIAGE_COMPONENT, PROBE, RUNTIME and INSPECTOR artifacts"]
fn live_denies_filesystem_environment_and_network() -> Result<()> {
    let live = Live::new()?;
    // The guest tries its inherited environment, host filesystem and a listening TCP socket.
    assert!(
        env::vars_os().next().is_some(),
        "run probe from a nonempty host environment"
    );
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    listener.set_nonblocking(true)?;
    let port = listener.local_addr()?.port();
    for case in ["a", "b", "c"] {
        let mut t = task("pending");
        t["request_sha256"] = json!(case.repeat(64));
        t["candidate_ids"] = json!([format!("{port:04x}{}", "b".repeat(60))]);
        assert_eq!(
            live.execute(&t, &live.probe)??["proposal"]["action"],
            "complete"
        );
    }
    assert_eq!(
        listener
            .accept()
            .err()
            .context("guest reached socket")?
            .kind(),
        io::ErrorKind::WouldBlock
    );
    Ok(())
}

fn probe_refusal(case: &str, expected: &str) -> Result<()> {
    let live = Live::new()?;
    let mut config = live.probe.clone();
    match case {
        "d" => config["limits"]["fuel"] = json!(100000),
        "f" => config["limits"]["memory_bytes"] = json!(2 * 1024 * 1024),
        "0" => config["limits"]["timeout_ms"] = json!(1500),
        _ => {}
    }
    let mut t = task("pending");
    t["request_sha256"] = json!(case.repeat(64));
    let error = live
        .execute(&t, &config)?
        .err()
        .context("adversarial proposal admitted")?;
    assert!(
        error.code() == expected || (case == "0" && error.code() == "runtime_failed"),
        "{case}: {}",
        error.code()
    );
    if case == "d" || case == "f" {
        let cause = std::error::Error::source(&error)
            .and_then(|e| e.downcast_ref::<RuntimeFailure>())
            .context("missing runtime failure")?;
        let diagnostic = std::str::from_utf8(cause.stderr())?;
        assert!(
            ["fuel", "memory", "grow"]
                .iter()
                .any(|term| diagnostic.contains(term))
        );
    }
    Ok(())
}

#[test]
#[ignore = "requires explicit ALERTR_TRIAGE_COMPONENT, PROBE, RUNTIME and INSPECTOR artifacts"]
fn live_probe_fuel() -> Result<()> {
    probe_refusal("d", "runtime_failed")
}

#[test]
#[ignore = "requires explicit ALERTR_TRIAGE_COMPONENT, PROBE, RUNTIME and INSPECTOR artifacts"]
fn live_probe_output() -> Result<()> {
    probe_refusal("e", "output_limit")
}

#[test]
#[ignore = "requires explicit ALERTR_TRIAGE_COMPONENT, PROBE, RUNTIME and INSPECTOR artifacts"]
fn live_probe_memory() -> Result<()> {
    probe_refusal("f", "runtime_failed")
}

#[test]
#[ignore = "requires explicit ALERTR_TRIAGE_COMPONENT, PROBE, RUNTIME and INSPECTOR artifacts"]
fn live_probe_deadline() -> Result<()> {
    probe_refusal("0", "deadline")
}

#[test]
#[ignore = "requires explicit ALERTR_TRIAGE_COMPONENT, PROBE, RUNTIME and INSPECTOR artifacts"]
fn live_probe_malformed() -> Result<()> {
    probe_refusal("1", "shape")
}

#[test]
#[ignore = "requires explicit ALERTR_TRIAGE_COMPONENT, PROBE, RUNTIME and INSPECTOR artifacts"]
fn live_missing_or_changed_artifacts_are_refused() -> Result<()> {
    let live = Live::new()?;
    for (name, key, value, expected) in [
        (
            "runtime",
            "path",
            "/no-such-triage-runtime".to_owned(),
            "artifact_unavailable",
        ),
        ("component", "sha256", "f".repeat(64), "digest"),
    ] {
        let mut config = live.config.clone();
        config[name][key] = json!(value);
        assert_eq!(
            live.execute(&task("pending"), &config)?
                .err()
                .context("unbound artifact admitted")?
                .code(),
            expected
        );
    }
    Ok(())
}

#[test]
#[ignore = "requires explicit ALERTR_TRIAGE_COMPONENT, PROBE, RUNTIME and INSPECTOR artifacts"]
fn live_rejects_type_only_and_hidden_imports() -> Result<()> {
    let live = Live::new()?;
    let dir = live.root.path();
    let wit = dir.join("package.wit");
    let wasm = dir.join("input.wasm");
    let wat = dir.join("input.wat");
    fs::write(
        &wit,
        "package root:component; world root { export wasi:cli/run@0.3.0; } package wasi:cli@0.3.0 { interface run { run: async func() -> result; } }",
    )?;
    live.tools(&["component", "wit", "--wasm"], &wit, &wasm)?;
    live.refuses(&wasm, "component_interface")?;
    let component = Path::new(live.config["component"]["path"].as_str().context("path")?);
    live.tools(&["print"], component, &wat)?;
    anyhow::ensure!(
        fs::metadata(&wat)?.len() < 32 * 1024 * 1024,
        "oversized test fixture"
    );
    let mut text = fs::read_to_string(&wat)?;
    let end = text.rfind(')').context("fixture component terminator")?;
    text.insert_str(end, "(import \"foreign\" (core module))\n");
    fs::write(&wat, text)?;
    live.tools(&["parse"], &wat, &wasm)?;
    live.refuses(&wasm, "component_interface")?;
    Ok(())
}

#[test]
#[ignore = "requires explicit ALERTR_TRIAGE_COMPONENT, PROBE, RUNTIME and INSPECTOR artifacts"]
fn live_rejects_core_wrong_interface_and_wasip2() -> Result<()> {
    let live = Live::new()?;
    let wasm = live.root.path().join("input.wasm");
    let wat = live.root.path().join("input.wat");
    for (source, code) in [
        ("(module)", "component_required"),
        (
            "(component (instance $i) (export \"wasi:cli/run@0.3.0\" (instance $i)))",
            "wasi_03_required",
        ),
        (
            "(component (type $run (instance (export \"run\" (func)))) (import \"wasi:cli/run@0.2.0\" (instance $run (type $run))) (export \"wasi:cli/run@0.2.0\" (instance $run)))",
            "wasi_03_required",
        ),
    ] {
        fs::write(&wat, source)?;
        live.tools(&["parse"], &wat, &wasm)?;
        live.refuses(&wasm, code)
            .with_context(|| format!("component fixture: {source}"))?;
    }
    Ok(())
}

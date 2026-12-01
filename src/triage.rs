//! Verify and execute one pinned WASI 0.3 triage proposal.
use crate::codec::{canonical, is_digest, parse, sha};
use clap::Args as ClapArgs;
use rustix::fs::OFlags;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Component, Path, PathBuf},
    time::{Duration, Instant},
};

mod process;
pub use process::RuntimeFailure;
mod component;

const MAX_CONFIG: usize = 16 * 1024;
const MAX_TASK: usize = 64 * 1024;
const MAX_COMPONENT: usize = 8 * 1024 * 1024;
const MAX_TOOL: usize = 128 * 1024 * 1024;
const MAX_OUTPUT: usize = 64 * 1024;
const SCRATCH_ROOT: &str = "/tmp/alertr";

#[derive(ClapArgs)]
pub struct Args {
    #[arg(long)]
    pub config: PathBuf,
    #[arg(long)]
    pub config_sha256: String,
    #[arg(long)]
    pub task: Option<PathBuf>,
    #[arg(long)]
    pub task_sha256: Option<String>,
    #[arg(long,default_value=SCRATCH_ROOT)]
    pub scratch_parent: PathBuf,
}

#[derive(Debug, thiserror::Error)]
#[error("{code}")]
pub struct TriageError {
    code: &'static str,
    #[source]
    source: Option<anyhow::Error>,
}
impl TriageError {
    pub fn code(&self) -> &'static str {
        self.code
    }
    fn new(code: &'static str) -> Self {
        Self { code, source: None }
    }
    fn caused(code: &'static str, err: impl Into<anyhow::Error>) -> Self {
        Self {
            code,
            source: Some(err.into()),
        }
    }
}

type Result<T> = std::result::Result<T, TriageError>;

fn require(condition: bool, code: &'static str) -> Result<()> {
    if condition {
        Ok(())
    } else {
        Err(TriageError::new(code))
    }
}

fn exact(value: &Value, keys: &[&str]) -> Result<()> {
    require(
        value
            .as_object()
            .is_some_and(|o| o.len() == keys.len() && keys.iter().all(|&key| o.contains_key(key))),
        "shape",
    )
}

fn decode(data: &[u8], limit: usize) -> Result<Value> {
    require(data.len() <= limit, "input_limit")?;
    std::str::from_utf8(data).map_err(|e| TriageError::caused("json", e))?;
    let (mut depth, mut quoted, mut escaped) = (0i32, false, false);
    for (i, &byte) in data.iter().enumerate() {
        if quoted {
            if escaped {
                escaped = false
            } else if byte == b'\\' {
                escaped = true
            } else if byte == b'"' {
                quoted = false
            }
        } else {
            match byte {
                b'"' => quoted = true,
                b'[' | b'{' => {
                    depth += 1;
                    require(depth <= 16, "json_depth")?;
                }
                b']' | b'}' => depth -= 1,
                b'N' | b'I' | b'-'
                    if [b"NaN".as_slice(), b"Infinity", b"-Infinity"]
                        .iter()
                        .any(|token| data[i..].starts_with(token)) =>
                {
                    return Err(TriageError::new("nonfinite_json"));
                }
                _ => {}
            }
        }
    }
    parse(data).map_err(|err| {
        // The shared unique-key visitor emits this fixed serde diagnostic.
        let code = if err
            .downcast_ref::<serde_json::Error>()
            .is_some_and(|e| e.to_string().starts_with("duplicate JSON field"))
        {
            "duplicate_key"
        } else {
            "json"
        };
        TriageError::caused(code, err)
    })
}

fn digest(v: &Value) -> bool {
    v.as_str().is_some_and(is_digest)
}

fn verify(bytes: &[u8], pin: &str) -> Result<()> {
    require(is_digest(pin) && sha(bytes) == pin, "digest")
}

fn validate_task(task: &Value) -> Result<()> {
    exact(
        task,
        &[
            "format",
            "request_sha256",
            "candidate_ids",
            "advice_status",
            "advice_result_sha256",
        ],
    )?;
    require(
        task["format"] == "detectr.triage-step/1" && digest(&task["request_sha256"]),
        "task_identity",
    )?;
    let ids = task["candidate_ids"]
        .as_array()
        .ok_or_else(|| TriageError::new("candidate_ids"))?;
    let mut seen = HashSet::new();
    require(
        ids.len() <= 128
            && ids
                .iter()
                .all(|id| id.as_str().is_some_and(|s| is_digest(s) && seen.insert(s))),
        "candidate_ids",
    )?;
    let result = &task["advice_result_sha256"];
    require(
        match task["advice_status"].as_str() {
            Some("pending") => result.is_null(),
            Some("scored" | "unavailable") => digest(result),
            _ => false,
        },
        "advice_state",
    )
}

fn validate_proposal(proposal: &Value, task: &Value) -> Result<()> {
    exact(
        proposal,
        &["format", "request_sha256", "candidate_ids", "action"],
    )?;
    require(
        proposal["format"] == "detectr.triage-proposal/1"
            && proposal["request_sha256"] == task["request_sha256"]
            && proposal["candidate_ids"] == task["candidate_ids"],
        "proposal_binding",
    )?;
    require(
        proposal["action"] == "complete"
            || (proposal["action"] == "request_advice"
                && task["advice_status"] == "pending"
                && task["candidate_ids"]
                    .as_array()
                    .is_some_and(|v| !v.is_empty())),
        "proposal_action",
    )
}

struct Artifact<'a> {
    path: &'a Path,
    pin: &'a str,
}
impl<'a> Artifact<'a> {
    fn parse(value: &'a Value) -> Result<Self> {
        exact(value, &["path", "sha256"])?;
        let path = value["path"]
            .as_str()
            .filter(|s| s.len() <= 4096 && !s.bytes().any(|b| b < 32) && Path::new(s).is_absolute())
            .ok_or_else(|| TriageError::new("artifact_reference"))?;
        let pin = value["sha256"]
            .as_str()
            .filter(|s| is_digest(s))
            .ok_or_else(|| TriageError::new("artifact_reference"))?;
        Ok(Self {
            path: Path::new(path),
            pin,
        })
    }
}
struct Config<'a> {
    component: Artifact<'a>,
    runtime: Artifact<'a>,
    inspector: Artifact<'a>,
    fuel: u64,
    memory: u64,
    timeout_ms: u64,
}

fn configuration(value: &Value) -> Result<Option<Config<'_>>> {
    let enabled = value["enabled"]
        .as_bool()
        .ok_or_else(|| TriageError::new("config"))?;
    if enabled {
        exact(
            value,
            &[
                "format",
                "enabled",
                "component",
                "runtime",
                "inspector",
                "limits",
            ],
        )?;
    } else {
        exact(value, &["format", "enabled"])?;
    }
    require(
        value["format"] == "detectr.triage-config/1",
        "config_format",
    )?;
    if !enabled {
        return Ok(None);
    }
    let component = Artifact::parse(&value["component"])?;
    let runtime = Artifact::parse(&value["runtime"])?;
    let inspector = Artifact::parse(&value["inspector"])?;
    let limits = &value["limits"];
    exact(limits, &["fuel", "memory_bytes", "timeout_ms"])?;
    let limit = |name: &str, min: u64, max: u64| {
        limits[name]
            .as_u64()
            .filter(|n| (min..=max).contains(n))
            .ok_or_else(|| TriageError::new("budget"))
    };
    Ok(Some(Config {
        component,
        runtime,
        inspector,
        fuel: limit("fuel", 1, 100_000_000)?,
        memory: limit("memory_bytes", 65_536, 128 * 1024 * 1024)?,
        timeout_ms: limit("timeout_ms", 100, 30_000)?,
    }))
}

fn regular(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32)
        .open(path)
}

fn read_file(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let io = |e| TriageError::caused("input_unavailable", e);
    let source = regular(path).map_err(io)?;
    require(source.metadata().map_err(io)?.is_file(), "input_file")?;
    let mut data = Vec::new();
    source
        .take(limit as u64 + 1)
        .read_to_end(&mut data)
        .map_err(io)?;
    require(data.len() <= limit, "input_limit")?;
    Ok(data)
}

fn owned_parent(path: &Path) -> Result<PathBuf> {
    let io = |e| TriageError::caused("scratch_unavailable", e);
    let path = std::env::current_dir().map_err(io)?.join(path);
    let root = Path::new(SCRATCH_ROOT);
    require(
        !path.components().any(|c| c == Component::ParentDir) && path.starts_with(root),
        "scratch_path",
    )?;
    for ancestor in path.ancestors() {
        let meta = match fs::symlink_metadata(ancestor) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(TriageError::caused("scratch_owner", e));
            }
            Err(e) => return Err(io(e)),
        };
        require(!meta.is_symlink(), "scratch_symlink")?;
        if ancestor.starts_with(root) {
            require(
                meta.is_dir()
                    && meta.uid() == rustix::process::getuid().as_raw()
                    && meta.mode() & 0o022 == 0,
                "scratch_owner",
            )?;
        }
    }
    Ok(path)
}

fn private_scratch(parent: &Path) -> Result<tempfile::TempDir> {
    let parent = owned_parent(parent)?;
    tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .prefix("triage-")
        .tempdir_in(parent)
        .map_err(|e| TriageError::caused("scratch_unavailable", e))
}

fn snapshot(
    reference: &Artifact<'_>,
    destination: &Path,
    limit: usize,
    executable: bool,
    deadline: Instant,
) -> Result<()> {
    let io = |e| TriageError::caused("artifact_unavailable", e);
    let mut source = regular(reference.path).map_err(io)?;
    let metadata = source.metadata().map_err(io)?;
    require(
        metadata.is_file() && metadata.len() <= limit as u64,
        "artifact_limit",
    )?;
    let mut target = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(destination)
        .map_err(io)?;
    let mut hash = Sha256::new();
    let mut copied = 0;
    let mut chunk = [0; 65536];
    loop {
        require(Instant::now() < deadline, "deadline")?;
        let n = source.read(&mut chunk).map_err(io)?;
        if n == 0 {
            break;
        }
        copied += n;
        require(copied <= limit, "artifact_limit")?;
        hash.update(&chunk[..n]);
        target.write_all(&chunk[..n]).map_err(io)?;
    }
    require(hex::encode(hash.finalize()) == reference.pin, "digest")?;
    target
        .set_permissions(fs::Permissions::from_mode(if executable {
            0o500
        } else {
            0o400
        }))
        .map_err(io)?;
    Ok(())
}

fn execute(config: &Config<'_>, task: &[u8], dir: &Path) -> Result<Vec<u8>> {
    let deadline = Instant::now() + Duration::from_millis(config.timeout_ms);
    let component = dir.join("component");
    let runtime = dir.join("runtime");
    let inspector = dir.join("inspector");
    snapshot(
        &config.component,
        &component,
        MAX_COMPONENT,
        false,
        deadline,
    )?;
    snapshot(&config.runtime, &runtime, MAX_TOOL, true, deadline)?;
    snapshot(&config.inspector, &inspector, MAX_TOOL, true, deadline)?;
    component::inspect(&inspector, &component, dir, deadline)?;
    let limits = format!(
        "fuel={},max-memory-size={},timeout={}ms,max-memories=1,max-tables=8,max-table-elements=16384,max-instances=32,trap-on-grow-failure=y,unknown-imports-trap=n,unknown-imports-default=n",
        config.fuel, config.memory, config.timeout_ms
    );
    const WASI: &str = "p3=y,cli=y,http=n,nn=n,threads=n,config=n,keyvalue=n,tls=n,inherit-network=n,allow-ip-name-lookup=n,tcp=n,udp=n,inherit-env=n,max-resources=128,max-component-handles=256,hostcall-fuel=1048576";
    let mut command = std::process::Command::new(runtime);
    command
        .args([
            "run",
            "-C",
            "cache=n,parallel-compilation=n",
            "-W",
            &limits,
            "-S",
            WASI,
        ])
        .arg(component);
    process::capture(command, task, dir, deadline, MAX_OUTPUT)
}

pub fn run(args: &Args) -> Result<Value> {
    let config_bytes = read_file(&args.config, MAX_CONFIG)?;
    let config = decode(&config_bytes, MAX_CONFIG)?;
    verify(&config_bytes, &args.config_sha256)?;
    let config = configuration(&config)?;
    let mut result = json!({"format":"detectr.triage-result/1","config_sha256":args.config_sha256,"outcome":"disabled","execution_authorized":false});
    let Some(config) = config else {
        return Ok(result);
    };
    require(cfg!(target_os = "linux"), "unsupported_host")?;
    let (path, pin) = args
        .task
        .as_ref()
        .zip(args.task_sha256.as_ref())
        .ok_or_else(|| TriageError::new("task_required"))?;
    let task_bytes = read_file(path, MAX_TASK)?;
    let task = decode(&task_bytes, MAX_TASK)?;
    verify(&task_bytes, pin)?;
    validate_task(&task)?;
    let scratch = private_scratch(&args.scratch_parent)?;
    let output = execute(&config, &task_bytes, scratch.path());
    scratch
        .close()
        .map_err(|e| TriageError::caused("scratch_unavailable", e))?;
    let proposal = decode(&output?, MAX_OUTPUT)?;
    validate_proposal(&proposal, &task)?;
    result["outcome"] = json!("proposed");
    result["task_sha256"] = json!(pin);
    result["component_sha256"] = json!(config.component.pin);
    result["sandbox"] = json!("wasi-0.3");
    result["proposal_sha256"] = json!(sha(
        &canonical(&proposal).map_err(|e| TriageError::caused("json", e))?
    ));
    result["proposal"] = proposal;
    Ok(result)
}

#[cfg(test)]
mod tests;

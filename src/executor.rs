//! Run the pinned WASI guest with one deadline and bounded, full-duplex pipes.
use std::{
    fs::{File, OpenOptions},
    io::{self, Read},
    os::{
        fd::AsRawFd,
        unix::{fs::OpenOptionsExt, process::CommandExt},
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

use anyhow::Result;
use rustix::{
    fs::OFlags,
    process::{Pid, Signal, kill_process_group},
};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use url::{Host, Url};

use crate::{
    codec::{is_digest, parse, require},
    subprocess::{CaptureError, communicate, remaining},
};

const PREAMBLE: &[u8] = b"\0asm\x0d\0\x01\0";
const MAX_OUTPUT: usize = 32768;

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    enabled: bool,
    runtime: PathBuf,
    runtime_sha256: String,
    component: PathBuf,
    component_sha256: String,
    endpoint: String,
    #[serde(default)]
    costr: Option<CostrConfig>,
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct CostrConfig {
    tenant: String,
    site: String,
    bearer_file: PathBuf,
    ca_file: Option<PathBuf>,
}

#[derive(Clone)]
pub struct Executor(Config, Option<Operation>);
#[derive(Clone)]
struct Operation {
    consultation: String,
    inputs: String,
    cutoff: String,
}

fn valid_endpoint(value: &str) -> bool {
    // WHATWG URL parsing can normalize missing slashes, unusual IPv4 spellings,
    // whitespace and backslashes. Reject these before consulting the URL parser.
    let Some((_, rest)) = value.split_once("://") else {
        return false;
    };
    let Some((authority, _)) = rest.split_once('/') else {
        return false;
    };
    if authority.is_empty()
        || authority.contains('@')
        || value.contains('\\')
        || value.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return false;
    }
    let Ok(url) = Url::parse(value) else {
        return false;
    };
    if url.port() == Some(0)
        || url.query().is_some_and(|s| !s.is_empty())
        || url.fragment().is_some_and(|s| !s.is_empty())
    {
        return false;
    }
    match (url.scheme(), url.host()) {
        ("https", Some(_)) => true,
        ("http", Some(Host::Domain("localhost"))) => authority
            .split(':')
            .next()
            .is_some_and(|host| host.eq_ignore_ascii_case("localhost")),
        ("http", Some(Host::Ipv4(addr))) => {
            addr.is_loopback()
                && authority
                    .split(':')
                    .next()
                    .is_some_and(|host| host.parse::<std::net::Ipv4Addr>().is_ok())
        }
        ("http", Some(Host::Ipv6(addr))) => {
            addr.is_loopback() || addr.to_ipv4_mapped().is_some_and(|ip| ip.is_loopback())
        }
        _ => false,
    }
}

pub fn parse_executor(raw: &[u8]) -> Result<Option<Executor>> {
    require(raw.len() <= 8192, "oversized executor configuration")?;
    let data = parse(raw)?;
    if data["enabled"] == false {
        require(
            data.as_object().is_some_and(|m| m.len() == 1),
            "unexpected disabled executor fields",
        )?;
        return Ok(None);
    }
    // Unknown configuration fields and parse errors can carry credentials.
    let config: Config = serde_json::from_value(data)
        .map_err(|_| crate::codec::Refusal("invalid executor configuration"))?;
    require(
        config.enabled
            && config.runtime.is_absolute()
            && config.component.is_absolute()
            && is_digest(&config.runtime_sha256)
            && is_digest(&config.component_sha256)
            && valid_endpoint(&config.endpoint)
            && config.costr.as_ref().is_none_or(|c| {
                [&c.tenant, &c.site]
                    .iter()
                    .all(|s| !s.trim().is_empty() && s.len() <= 256)
                    && c.bearer_file.is_absolute()
                    && c.ca_file.as_ref().is_none_or(|p| p.is_absolute())
                    && Url::parse(&config.endpoint).is_ok_and(|u| {
                        u.path() == "/v1/consultations"
                            && u.query().is_none()
                            && u.fragment().is_none()
                    })
            }),
        "invalid executor configuration",
    )?;
    Ok(Some(Executor(config, None)))
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum Failure {
    #[error("consultation identity already bound to different inputs")]
    Conflict,
    #[error("executor deadline exceeded")]
    Timeout,
    #[error("invalid executor response")]
    Invalid,
    #[error("executor unavailable")]
    Unavailable,
    #[error("executor I/O failed")]
    Io(#[from] io::Error),
}

impl Failure {
    pub(crate) fn status(&self) -> &'static str {
        match self {
            Self::Timeout => "timeout",
            Self::Invalid => "invalid",
            Self::Conflict | Self::Unavailable | Self::Io(_) => "unavailable",
        }
    }
}

type RunResult<T> = Result<T, Failure>;

impl From<CaptureError> for Failure {
    fn from(error: CaptureError) -> Self {
        match error {
            CaptureError::Deadline => Self::Timeout,
            CaptureError::OutputLimit => Self::Invalid,
            CaptureError::Unavailable => Self::Unavailable,
            CaptureError::Io(e) => Self::Io(e),
        }
    }
}

fn pinned(path: &Path, expected: &str, component: bool, deadline: Instant) -> RunResult<File> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(OFlags::NONBLOCK.bits() as i32)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(Failure::Unavailable);
    }
    let mut hash = Sha256::new();
    if component {
        let mut bytes = [0; 8];
        file.read_exact(&mut bytes)?;
        if bytes != PREAMBLE {
            return Err(Failure::Unavailable);
        }
        hash.update(bytes);
    }
    let mut chunk = [0; 64 * 1024];
    loop {
        remaining(deadline)?;
        let n = file.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        hash.update(&chunk[..n]);
    }
    if hex::encode(hash.finalize()) != expected {
        return Err(Failure::Unavailable);
    }
    Ok(file)
}

fn descriptor(file: &File) -> String {
    // The parent owns both descriptors until the guest exits. Reopening these
    // names in the child cannot resolve a replacement at either configured path.
    format!("/proc/{}/fd/{}", std::process::id(), file.as_raw_fd())
}

impl Executor {
    pub fn component_sha256(&self) -> &str {
        &self.0.component_sha256
    }
    pub fn runtime_sha256(&self) -> &str {
        &self.0.runtime_sha256
    }

    pub fn is_metered(&self) -> bool {
        self.0.costr.is_some()
    }

    /// The caller has already checked the ingest binding and durable operation identity.
    #[allow(clippy::too_many_arguments)]
    pub fn for_operation(
        &self,
        tenant: &str,
        site: &str,
        operation: &str,
        finding: &str,
        inputs: &str,
        cutoff: &str,
        attempt: u32,
    ) -> Result<Self> {
        require(
            is_digest(operation) && is_digest(finding) && is_digest(inputs) && attempt > 0,
            "invalid consultation identity",
        )?;
        require(
            self.0
                .costr
                .as_ref()
                .is_some_and(|c| c.tenant == tenant && c.site == site),
            "consultation outside configured scope",
        )?;
        let key = serde_json::json!([
            "alertr.consultation/1",
            tenant,
            site,
            operation,
            finding,
            "related_change",
            attempt
        ]);
        Ok(Self(
            self.0.clone(),
            Some(Operation {
                consultation: crate::codec::sha(&crate::codec::canonical(&key)?),
                inputs: inputs.into(),
                cutoff: cutoff.into(),
            }),
        ))
    }

    pub(crate) fn consultation_id(&self) -> Option<&str> {
        self.1.as_ref().map(|o| o.consultation.as_str())
    }

    fn register(
        &self,
        config: &CostrConfig,
        metadata: &Value,
        request: &[u8],
        deadline: Instant,
    ) -> Result<String> {
        use anyhow::Context;
        use reqwest::blocking::Client;
        let operation = self
            .1
            .as_ref()
            .context("missing admitted consultation operation")?;
        let task = crate::codec::sha(&crate::codec::canonical(&serde_json::json!([
            "alertr.consultation-inputs/1",
            operation.consultation,
            operation.inputs,
            operation.cutoff,
            metadata
        ]))?);
        let token = String::from_utf8(crate::store::trusted_file(&config.bearer_file, 4096)?)?;
        let token = token.strip_suffix('\n').unwrap_or(&token);
        require(
            !token.is_empty() && token.bytes().all(|b| b.is_ascii_graphic()),
            "invalid Costr credential",
        )?;
        let mut client = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never());
        if let Some(path) = &config.ca_file {
            client = client.add_root_certificate(reqwest::Certificate::from_pem(
                &crate::codec::read(path, 65536)?,
            )?);
        }
        let response = client
            .build()?
            .post(&self.0.endpoint)
            .timeout(
                deadline
                    .checked_duration_since(Instant::now())
                    .context("consultation deadline exceeded")?,
            )
            .bearer_auth(token)
            .header("Idempotency-Key", &operation.consultation)
            .header("X-Costr-Task", task)
            .json(&serde_json::json!({"request_sha256":crate::codec::sha(request)}))
            .send()?;
        if response.status() == reqwest::StatusCode::CONFLICT {
            return Err(Failure::Conflict.into());
        }
        require(response.status().is_success(), "consultation unavailable")?;
        let mut body = Vec::new();
        response.take(4097).read_to_end(&mut body)?;
        require(body.len() <= 4096, "oversized consultation registration")?;
        let body = parse(&body)?;
        let endpoint = body["endpoint"]
            .as_str()
            .context("missing consultation handle")?;
        let u = Url::parse(endpoint)?;
        let handle = u.path().strip_prefix("/v1/consultations/").unwrap_or("");
        require(
            valid_endpoint(endpoint)
                && u.origin() == Url::parse(&self.0.endpoint)?.origin()
                && !handle.is_empty()
                && handle.len() <= 256
                && handle
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
                && u.query().is_none()
                && u.fragment().is_none(),
            "invalid consultation handle",
        )?;
        Ok(endpoint.to_owned())
    }

    pub(crate) fn consult(
        &self,
        payload: &[u8],
        metadata: &Value,
        timeout: u64,
    ) -> RunResult<Value> {
        if !(1..=1800).contains(&timeout) {
            return Err(Failure::Timeout);
        }
        let deadline = Instant::now() + Duration::from_secs(timeout);
        let runtime = pinned(&self.0.runtime, &self.0.runtime_sha256, false, deadline)?;
        let component = pinned(&self.0.component, &self.0.component_sha256, true, deadline)?;
        let endpoint = match &self.0.costr {
            Some(config) => self
                .register(config, metadata, payload, deadline)
                .map_err(|err| err.downcast::<Failure>().unwrap_or(Failure::Unavailable))?,
            None => self.0.endpoint.clone(),
        };
        let mut child = Command::new(descriptor(&runtime))
            .args(["run", "-Scli", "-Shttp", "-Sp3"])
            .arg(descriptor(&component))
            .arg(endpoint)
            .env_clear()
            .process_group(0)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let result = communicate(&mut child, payload, deadline, MAX_OUTPUT);
        if result.is_err() {
            // The unreaped leader reserves the group identity while we kill descendants.
            let _signal = kill_process_group(Pid::from_child(&child), Signal::KILL);
            let _fallback = child.kill();
        }
        let status = child.wait()?;
        let output = result?;
        if !status.success() {
            return Err(Failure::Unavailable);
        }
        parse(&output.stdout).map_err(|_| Failure::Invalid)
    }
}

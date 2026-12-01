//! Run the pinned WASI guest with one deadline and bounded, full-duplex pipes.
use std::{
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    os::{
        fd::{AsFd, AsRawFd},
        unix::{fs::OpenOptionsExt, process::CommandExt},
    },
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    time::{Duration, Instant},
};

use anyhow::Result;
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    fs::{OFlags, fcntl_getfl, fcntl_setfl},
    process::{Pid, Signal, kill_process_group},
};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use url::{Host, Url};

use crate::codec::{is_digest, parse, require};

const PREAMBLE: &[u8] = b"\0asm\x0d\0\x01\0";
const MAX_OUTPUT: usize = 32768;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    enabled: bool,
    runtime: PathBuf,
    runtime_sha256: String,
    component: PathBuf,
    component_sha256: String,
    endpoint: String,
}

pub struct Executor(Config);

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
            && valid_endpoint(&config.endpoint),
        "invalid executor configuration",
    )?;
    Ok(Some(Executor(config)))
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum Failure {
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
            Self::Unavailable | Self::Io(_) => "unavailable",
        }
    }
}

type RunResult<T> = Result<T, Failure>;

fn time_left(deadline: Instant) -> RunResult<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or(Failure::Timeout)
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
        time_left(deadline)?;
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

fn nonblocking(fd: impl AsFd) -> io::Result<()> {
    let flags = fcntl_getfl(&fd)?;
    Ok(fcntl_setfl(fd, flags | OFlags::NONBLOCK)?)
}

fn poll_until(fds: &mut [PollFd<'_>], timeout: Duration) -> RunResult<()> {
    let timespec = Timespec::try_from(timeout).map_err(|_| Failure::Unavailable)?;
    match poll(fds, Some(&timespec)) {
        Ok(_) | Err(rustix::io::Errno::INTR) => Ok(()),
        Err(error) => Err(Failure::Io(error.into())),
    }
}

fn communicate(
    child: &mut Child,
    mut payload: &[u8],
    deadline: Instant,
) -> RunResult<(Vec<u8>, ExitStatus)> {
    let mut stdin = child.stdin.take();
    let mut stdout = child.stdout.take();
    nonblocking(stdin.as_ref().ok_or(Failure::Unavailable)?)?;
    nonblocking(stdout.as_ref().ok_or(Failure::Unavailable)?)?;
    let mut bytes = Vec::new();
    let mut buf = [0; 8192];
    loop {
        let left = time_left(deadline)?;
        if payload.is_empty() {
            stdin.take();
        }
        if stdin.is_none() && stdout.is_none() {
            if let Some(status) = child.try_wait()? {
                return Ok((bytes, status));
            }
            poll_until(&mut [], left.min(Duration::from_millis(10)))?;
            continue;
        }
        let mut fds = Vec::with_capacity(2);
        if let Some(pipe) = &stdin {
            fds.push(PollFd::new(pipe, PollFlags::OUT))
        }
        if let Some(pipe) = &stdout {
            fds.push(PollFd::new(pipe, PollFlags::IN))
        }
        poll_until(&mut fds, left)?;
        if let Some(pipe) = &mut stdout {
            match pipe.read(&mut buf) {
                Ok(0) => {
                    stdout.take();
                }
                Ok(n) => {
                    if n > MAX_OUTPUT - bytes.len() {
                        return Err(Failure::Invalid);
                    }
                    bytes.extend_from_slice(&buf[..n]);
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) => {}
                Err(e) => return Err(e.into()),
            }
        }
        if let Some(pipe) = &mut stdin {
            match pipe.write(payload) {
                Ok(0) => return Err(Failure::Unavailable),
                Ok(n) => payload = &payload[n..],
                Err(e) if e.kind() == io::ErrorKind::BrokenPipe => {
                    stdin.take();
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) => {}
                Err(e) => return Err(e.into()),
            }
        }
    }
}

impl Executor {
    pub fn component_sha256(&self) -> &str {
        &self.0.component_sha256
    }
    pub fn runtime_sha256(&self) -> &str {
        &self.0.runtime_sha256
    }

    pub(crate) fn consult(&self, payload: &[u8], timeout: u64) -> RunResult<Value> {
        if !(1..=1800).contains(&timeout) {
            return Err(Failure::Timeout);
        }
        let deadline = Instant::now() + Duration::from_secs(timeout);
        let runtime = pinned(&self.0.runtime, &self.0.runtime_sha256, false, deadline)?;
        let component = pinned(&self.0.component, &self.0.component_sha256, true, deadline)?;
        let mut child = Command::new(descriptor(&runtime))
            .args(["run", "-Scli", "-Shttp", "-Sp3"])
            .arg(descriptor(&component))
            .arg(&self.0.endpoint)
            .env_clear()
            .process_group(0)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let (output, status) = match communicate(&mut child, payload, deadline) {
            Ok(done) => done,
            Err(error) => {
                // The leader is still unreaped on every error path. Its group
                // identity remains reserved while we close descendant-held pipes.
                let _signal = kill_process_group(Pid::from_child(&child), Signal::KILL);
                let _fallback = child.kill();
                child.wait()?;
                return Err(error);
            }
        };
        if !status.success() {
            return Err(Failure::Unavailable);
        }
        parse(&output).map_err(|_| Failure::Invalid)
    }
}

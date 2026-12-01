use std::{
    fmt,
    io::{self, Read, Write},
    os::{fd::AsFd, unix::process::CommandExt},
    path::Path,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

use super::{Result, TriageError, require};
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    fs::{OFlags, fcntl_getfl, fcntl_setfl},
    process::{Pid, Signal, WaitIdOptions, kill_process_group, waitid},
};

#[derive(thiserror::Error)]
#[error("triage subprocess exited with status {status}")]
pub struct RuntimeFailure {
    pub status: i32,
    stderr: Vec<u8>,
}
impl RuntimeFailure {
    /// Bounded native runtime diagnostics. The CLI emits only the stable refusal code.
    pub fn stderr(&self) -> &[u8] {
        &self.stderr
    }
}
impl fmt::Debug for RuntimeFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RuntimeFailure")
            .field("status", &self.status)
            .field("stderr_bytes", &self.stderr.len())
            .finish()
    }
}

fn io_err(e: io::Error) -> TriageError {
    TriageError::caused("runtime_io", e)
}
fn nonblocking(fd: impl AsFd) -> Result<()> {
    let flags = fcntl_getfl(&fd).map_err(|e| io_err(e.into()))?;
    fcntl_setfl(fd, flags | OFlags::NONBLOCK).map_err(|e| io_err(e.into()))
}
fn transient(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    )
}

fn drain<R: Read>(pipe: &mut Option<R>, output: &mut Vec<u8>, available: usize) -> Result<()> {
    let Some(reader) = pipe else { return Ok(()) };
    let mut buf = [0; 4096];
    match reader.read(&mut buf) {
        Ok(0) => {
            pipe.take();
        }
        Ok(n) => {
            require(n <= available, "output_limit")?;
            output.extend_from_slice(&buf[..n]);
        }
        Err(e) if transient(&e) => {}
        Err(e) => return Err(io_err(e)),
    }
    Ok(())
}

fn communicate(
    child: &mut Child,
    mut input: &[u8],
    deadline: Instant,
    limit: usize,
) -> Result<Vec<u8>> {
    let mut stdin = child.stdin.take();
    let mut stdout = child.stdout.take();
    let mut stderr = child.stderr.take();
    for fd in [
        stdin.as_ref().map(AsFd::as_fd),
        stdout.as_ref().map(AsFd::as_fd),
        stderr.as_ref().map(AsFd::as_fd),
    ] {
        nonblocking(fd.ok_or_else(|| TriageError::new("runtime_io"))?)?;
    }
    let (mut output, mut diagnostic) = (Vec::new(), Vec::new());
    let pid = Pid::from_child(child);
    loop {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .filter(|v| !v.is_zero())
            .ok_or_else(|| TriageError::new("deadline"))?;
        if input.is_empty() {
            stdin.take();
        }
        let mut fds = Vec::with_capacity(3);
        if let Some(fd) = &stdout {
            fds.push(PollFd::new(fd, PollFlags::IN));
        }
        if let Some(fd) = &stderr {
            fds.push(PollFd::new(fd, PollFlags::IN));
        }
        if let Some(fd) = &stdin {
            fds.push(PollFd::new(fd, PollFlags::OUT));
        }
        let mut sleep = remaining;
        if fds.is_empty() {
            // NOWAIT reserves the leader's PID and process group through cleanup.
            match waitid(
                rustix::process::WaitId::Pid(pid),
                WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT,
            ) {
                Ok(Some(status)) => {
                    if status.exit_status() == Some(0) {
                        return Ok(output);
                    }
                    let status = status
                        .exit_status()
                        .or_else(|| status.terminating_signal().map(|n| -n))
                        .ok_or_else(|| TriageError::new("runtime_io"))?;
                    return Err(TriageError::caused(
                        "runtime_failed",
                        RuntimeFailure {
                            status,
                            stderr: diagnostic,
                        },
                    ));
                }
                Ok(None) | Err(rustix::io::Errno::INTR) => {}
                Err(e) => return Err(io_err(e.into())),
            }
            sleep = remaining.min(Duration::from_millis(10));
        }
        let wait = Timespec::try_from(sleep).map_err(|e| TriageError::caused("runtime_io", e))?;
        match poll(&mut fds, Some(&wait)) {
            Ok(_) => {}
            Err(rustix::io::Errno::INTR) => continue,
            Err(e) => return Err(io_err(e.into())),
        }
        let left = limit - output.len() - diagnostic.len();
        drain(&mut stdout, &mut output, left)?;
        let left = limit - output.len() - diagnostic.len();
        drain(&mut stderr, &mut diagnostic, left)?;
        if let Some(pipe) = &mut stdin {
            match pipe.write(&input[..input.len().min(4096)]) {
                Ok(0) => return Err(TriageError::new("runtime_io")),
                Ok(n) => input = &input[n..],
                Err(e) if e.kind() == io::ErrorKind::BrokenPipe => {
                    stdin.take();
                }
                Err(e) if transient(&e) => {}
                Err(e) => return Err(io_err(e)),
            }
        }
    }
}

pub(super) fn capture(
    mut cmd: Command,
    input: &[u8],
    dir: &Path,
    deadline: Instant,
    limit: usize,
) -> Result<Vec<u8>> {
    require(Instant::now() < deadline, "deadline")?;
    let mut child = cmd
        .env_clear()
        .current_dir(dir)
        .process_group(0)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| TriageError::caused("runtime_unavailable", e))?;
    let result = communicate(&mut child, input, deadline, limit);
    let signal = kill_process_group(Pid::from_child(&child), Signal::KILL);
    if signal.is_err() {
        let _leader = child.kill();
    }
    child.wait().map_err(io_err)?;
    match signal {
        Ok(()) | Err(rustix::io::Errno::SRCH) => result,
        Err(e) => Err(io_err(e.into())),
    }
}

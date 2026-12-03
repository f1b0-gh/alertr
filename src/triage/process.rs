use std::{
    fmt, io,
    os::unix::process::{CommandExt, ExitStatusExt},
    path::Path,
    process::{Command, Stdio},
    time::Instant,
};

use super::{Result, TriageError};
use crate::subprocess::{CaptureError, communicate, remaining};
use rustix::process::{Pid, Signal, kill_process_group};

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

impl From<CaptureError> for TriageError {
    fn from(error: CaptureError) -> Self {
        match error {
            CaptureError::Deadline => Self::new("deadline"),
            CaptureError::OutputLimit => Self::new("output_limit"),
            CaptureError::Unavailable => Self::new("runtime_io"),
            CaptureError::Io(e) => io_err(e),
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
    remaining(deadline)?;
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
    let status = child.wait().map_err(io_err)?;
    match signal {
        Ok(()) | Err(rustix::io::Errno::SRCH) => {}
        Err(e) => return Err(io_err(e.into())),
    }
    let output = result?;
    if status.success() {
        return Ok(output.stdout);
    }
    let status = status
        .code()
        .or_else(|| status.signal().map(|n| -n))
        .ok_or_else(|| TriageError::new("runtime_io"))?;
    Err(TriageError::caused(
        "runtime_failed",
        RuntimeFailure {
            status,
            stderr: output.stderr,
        },
    ))
}

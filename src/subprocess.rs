//! Pump a child's pipes and observe its exit while reserving its process group.
use std::{
    io::{self, Read, Write},
    os::fd::AsFd,
    process::Child,
    time::{Duration, Instant},
};

use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    fs::{OFlags, fcntl_getfl, fcntl_setfl},
    process::{Pid, WaitId, WaitIdOptions, waitid},
};

pub(crate) enum CaptureError {
    Deadline,
    OutputLimit,
    Unavailable,
    Io(io::Error),
}

impl From<io::Error> for CaptureError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

pub(crate) fn remaining(deadline: Instant) -> Result<Duration, CaptureError> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|time| !time.is_zero())
        .ok_or(CaptureError::Deadline)
}

fn nonblocking(fd: impl AsFd) -> io::Result<()> {
    let flags = fcntl_getfl(&fd)?;
    Ok(fcntl_setfl(fd, flags | OFlags::NONBLOCK)?)
}

fn transient(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    )
}

fn drain(
    pipe: &mut Option<impl Read>,
    output: &mut Vec<u8>,
    available: &mut usize,
) -> Result<(), CaptureError> {
    let Some(reader) = pipe else { return Ok(()) };
    let mut buf = [0; 4096];
    match reader.read(&mut buf) {
        Ok(0) => {
            pipe.take();
        }
        Ok(n) => {
            *available = available.checked_sub(n).ok_or(CaptureError::OutputLimit)?;
            output.extend_from_slice(&buf[..n]);
        }
        Err(e) if transient(&e) => {}
        Err(e) => return Err(e.into()),
    }
    Ok(())
}

#[derive(Default)]
pub(crate) struct Captured {
    pub(crate) stdout: Vec<u8>,
    pub(crate) stderr: Vec<u8>,
}

/// Capture stdout and any piped stderr under one byte limit. The caller must
/// reap the leader after applying its process-group cleanup policy.
pub(crate) fn communicate(
    child: &mut Child,
    mut input: &[u8],
    deadline: Instant,
    mut available: usize,
) -> Result<Captured, CaptureError> {
    let mut stdin = child.stdin.take();
    let mut stdout = child.stdout.take();
    let mut stderr = child.stderr.take();
    nonblocking(stdin.as_ref().ok_or(CaptureError::Unavailable)?)?;
    nonblocking(stdout.as_ref().ok_or(CaptureError::Unavailable)?)?;
    if let Some(fd) = &stderr {
        nonblocking(fd)?;
    }
    let mut captured = Captured::default();
    let pid = Pid::from_child(child);
    loop {
        let mut sleep = remaining(deadline)?;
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
        if fds.is_empty() {
            match waitid(
                WaitId::Pid(pid),
                WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT,
            ) {
                Ok(Some(_)) => return Ok(captured),
                Ok(None) | Err(rustix::io::Errno::INTR) => {}
                Err(e) => return Err(io::Error::from(e).into()),
            }
            sleep = sleep.min(Duration::from_millis(10));
        }
        let wait = Timespec::try_from(sleep).map_err(|_| CaptureError::Unavailable)?;
        match poll(&mut fds, Some(&wait)) {
            Ok(_) => {}
            Err(rustix::io::Errno::INTR) => continue,
            Err(e) => return Err(io::Error::from(e).into()),
        }
        drain(&mut stdout, &mut captured.stdout, &mut available)?;
        drain(&mut stderr, &mut captured.stderr, &mut available)?;
        if let Some(pipe) = &mut stdin {
            match pipe.write(&input[..input.len().min(4096)]) {
                Ok(0) => return Err(CaptureError::Unavailable),
                Ok(n) => input = &input[n..],
                Err(e) if e.kind() == io::ErrorKind::BrokenPipe => {
                    stdin.take();
                }
                Err(e) if transient(&e) => {}
                Err(e) => return Err(e.into()),
            }
        }
    }
}

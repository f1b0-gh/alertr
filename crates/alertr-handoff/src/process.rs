use std::{io, process::Stdio, time::Duration};

use crate::{Error, MAX_ACK_BYTES};
use rustix::process::{Pid, Signal, WaitId, WaitIdOptions, kill_process_group, waitid};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    process::{Child, Command},
    time::{Instant, sleep, timeout, timeout_at},
};

// Retain the leader as a waitable child until its group has been signalled.
// Cancellation drops the pipes and kills the owned group before handing the
// already-signalled child to a reaper. Readers and writers never detach.
struct Running {
    child: Option<Child>,
    group: Option<Pid>,
}

impl Running {
    fn child(&mut self) -> io::Result<&mut Child> {
        self.child
            .as_mut()
            .ok_or_else(|| io::Error::other("missing subprocess handle"))
    }

    fn stop(&mut self) -> io::Result<()> {
        let Some(pid) = self.group.take() else {
            return Ok(());
        };
        match kill_process_group(pid, Signal::KILL) {
            Ok(()) | Err(rustix::io::Errno::SRCH) => Ok(()),
            Err(e) => {
                self.child()?.start_kill()?;
                Err(e.into())
            }
        }
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _termination = self.stop();
        if let Some(mut child) = self.child.take()
            && matches!(child.try_wait(), Ok(None))
        {
            let _signal = child.start_kill();
            if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                // Tokio's global orphan queue may stay idle if this is the
                // last subprocess. Drive wait even when no later call runs.
                runtime.spawn(async move {
                    let _status = child.wait().await;
                });
            }
        }
    }
}

async fn wait_exited(pid: Pid) -> io::Result<()> {
    loop {
        match waitid(
            WaitId::Pid(pid),
            WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT,
        ) {
            Ok(Some(_)) => return Ok(()),
            Ok(None) => sleep(Duration::from_millis(5)).await,
            Err(rustix::io::Errno::INTR) => continue,
            Err(e) => return Err(e.into()),
        }
    }
}

pub(super) async fn exchange(
    mut cmd: Command,
    input: &[u8],
    budget: Duration,
) -> Result<Vec<u8>, Error> {
    let deadline = Instant::now() + budget;
    let child = cmd
        .process_group(0)
        .kill_on_drop(true)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let pid = child
        .id()
        .and_then(|v| i32::try_from(v).ok())
        .and_then(Pid::from_raw)
        .ok_or_else(|| io::Error::other("missing subprocess identity"))?;
    let mut running = Running {
        child: Some(child),
        group: Some(pid),
    };
    let mut stdin = running
        .child()?
        .stdin
        .take()
        .ok_or_else(|| io::Error::other("missing Alertr stdin"))?;
    let stdout = running
        .child()?
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("missing Alertr stdout"))?;
    let work = async {
        let write = async move {
            stdin.write_all(input).await?;
            stdin.shutdown().await?;
            Ok::<_, Error>(())
        };
        let read = async move {
            let mut out = Vec::new();
            stdout
                .take(MAX_ACK_BYTES as u64 + 1)
                .read_to_end(&mut out)
                .await?;
            if out.len() > MAX_ACK_BYTES {
                return Err(Error::ResponseLimit);
            }
            Ok::<_, Error>(out)
        };
        let ((), bytes) = tokio::try_join!(write, read)?;
        wait_exited(pid).await?;
        Ok::<_, Error>(bytes)
    };
    let outcome = timeout_at(deadline, work).await;
    let stopped = running.stop();
    let status = timeout(Duration::from_secs(2), running.child()?.wait())
        .await
        .map_err(Error::Deadline)??;
    running.child.take();
    stopped?;
    let bytes = outcome.map_err(Error::Deadline)??;
    if !status.success() {
        return Err(Error::Exit(status));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn deadline_includes_blocked_input_and_descendant_held_output() {
        for (script, input) in [
            ("sleep 20", vec![1; 1024 * 1024]),
            ("sleep 20 & exit 0", Vec::new()),
        ] {
            let mut cmd = Command::new("/bin/sh");
            cmd.arg("-c").arg(script);
            let result = exchange(cmd, &input, Duration::from_millis(150)).await;
            assert!(matches!(result, Err(Error::Deadline(_))), "{result:?}");
        }
    }
}

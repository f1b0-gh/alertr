//! Finite publication of immutable stream messages. The caller owns custody and retries.
use std::{
    io,
    path::Path,
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use clap::Subcommand;
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    io::Errno,
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
    codec::{Refusal, require, sha},
    store::{DEFAULT_DESTINATION, destination},
};
use transport::{Alert, Delivery, Error, MAX_PAYLOAD_BYTES, PublishOutcome, ReconcileOutcome};

#[cfg(test)]
mod contract_tests;
#[cfg(test)]
mod fault_tests;
#[cfg(test)]
mod service_tests;
mod transport;

#[derive(Clone, Copy, Subcommand)]
pub enum Operation {
    /// Return the credential-free binding for this destination.
    Identity,
    /// Create an immutable message or confirm an identical previous publication.
    Publish,
    /// Check the exact stored tenant, ID and payload.
    Reconcile,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    format: String,
    binding: String,
    tenant: String,
    id: String,
    payload: String,
}

// JSON can represent each permitted payload byte in six ASCII bytes. Allow room for
// escaped identifiers, the digest and framing, while bounding malformed input.
const MAX_REQUEST: usize = 6 * MAX_PAYLOAD_BYTES + 4096;

fn request(fd: impl std::os::fd::AsFd, timeout: Duration) -> Result<Request> {
    let deadline = Instant::now() + timeout;
    let mut bytes = Vec::new();
    let mut buf = [0; 8192];
    let mut ready = [PollFd::new(&fd, PollFlags::IN)];
    loop {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or(Refusal("stream input deadline elapsed"))?;
        match poll(&mut ready, Some(&Timespec::try_from(remaining)?)) {
            Err(Errno::INTR) => continue,
            Ok(0) => return Err(Refusal("stream input deadline elapsed").into()),
            result => {
                result?;
            }
        }
        let count = match rustix::io::read(&fd, &mut buf) {
            Err(Errno::INTR | Errno::AGAIN) => continue,
            result => result?,
        };
        if count == 0 {
            break;
        }
        require(
            count <= MAX_REQUEST - bytes.len(),
            "stream request exceeds byte limit",
        )?;
        bytes.extend_from_slice(&buf[..count]);
    }
    serde_json::from_slice(&bytes).context(Refusal("invalid stream request"))
}

impl Operation {
    pub fn run(self, profile: Option<&Path>) -> Result<Value> {
        let config = destination(profile.unwrap_or_else(|| Path::new(DEFAULT_DESTINATION)))
            .context(Refusal(
                "invalid or unreadable SIEM destination configuration",
            ))?;
        let binding = sha(config
            .identity()
            .context(Refusal("invalid stream destination"))?
            .as_bytes());
        // Constructing the validated adapter opens no socket. Both the binding and
        // immutable request are checked before the transport is driven.
        let delivery = Delivery::new(config).context(Refusal("invalid stream destination"))?;
        if matches!(self, Self::Identity) {
            return Ok(json!({"format":"alertr.stream-identity/1","binding":binding}));
        }
        let input = request(io::stdin(), delivery.timeout())?;
        require(
            input.format == "alertr.stream-request/1",
            "unsupported stream request format",
        )?;
        require(
            input.binding == binding,
            "stream destination binding mismatch",
        )?;
        let alert = Alert::new(input.tenant, input.id, input.payload)
            .context(Refusal("invalid stream identity or payload"))?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let status = runtime
            .block_on(async {
                if matches!(self, Self::Publish) {
                    delivery.publish(&alert).await.map(|status| match status {
                        PublishOutcome::Created => "created",
                        PublishOutcome::AlreadyPresent => "already_present",
                    })
                } else {
                    delivery.reconcile(&alert).await.map(|status| match status {
                        ReconcileOutcome::Present => "present",
                        ReconcileOutcome::Absent => "absent",
                    })
                }
            })
            .map_err(|error| {
                let message = match &error {
                    Error::Collision => "identity exists with different immutable content",
                    Error::Busy => "stream delivery capacity exhausted",
                    uncertain if uncertain.is_uncertain() => {
                        "stream delivery outcome is uncertain; reconcile the immutable message"
                    }
                    _ => "invalid stream delivery",
                };
                anyhow::Error::new(error).context(Refusal(message))
            })?;
        Ok(
            json!({"format":"alertr.stream-ack/1","binding":binding,"tenant":alert.tenant(),"id":alert.id(),
                  "payload_sha256":sha(alert.payload().as_bytes()),"status":status}),
        )
    }
}

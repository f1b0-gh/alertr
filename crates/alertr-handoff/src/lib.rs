//! Hand immutable stream payloads to the separately installed Alertr executable.
//! An unsuccessful or cancelled publish has an uncertain remote outcome. Keep
//! the original obligation and reconcile its exact payload before acknowledging it.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    io,
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
    process::ExitStatus,
    time::Duration,
};
use tokio::process::Command;

mod process;

pub const MAX_PAYLOAD_BYTES: usize = 1024 * 1024;
// A single UTF-8 byte can require a six-byte JSON escape. All remaining fields
// have fixed or bounded ASCII values, including the two 128-byte identities.
const MAX_REQUEST_BYTES: usize = 6 * MAX_PAYLOAD_BYTES + 4096;
const MAX_ACK_BYTES: usize = 4096;
const CALL_TIMEOUT: Duration = Duration::from_secs(125);

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(deserialize_with = "executable_path")]
    pub alertr: PathBuf,
    #[serde(default, deserialize_with = "destination_path")]
    pub destination: Option<PathBuf>,
    #[serde(deserialize_with = "binding_digest")]
    pub binding: String,
}

fn path_valid(path: &Path) -> bool {
    path.is_absolute() && !path.as_os_str().as_bytes().contains(&0)
}
fn digest_valid(pin: &str) -> bool {
    pin.len() == 64
        && pin
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn executable_path<'de, D: serde::Deserializer<'de>>(d: D) -> Result<PathBuf, D::Error> {
    let p = PathBuf::deserialize(d)?;
    if path_valid(&p) {
        Ok(p)
    } else {
        Err(serde::de::Error::custom(Error::InvalidPath))
    }
}
fn destination_path<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<PathBuf>, D::Error> {
    let p = Option::<PathBuf>::deserialize(d)?;
    if p.as_deref().is_none_or(path_valid) {
        Ok(p)
    } else {
        Err(serde::de::Error::custom(Error::InvalidPath))
    }
}
fn binding_digest<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    let pin = String::deserialize(d)?;
    if digest_valid(&pin) {
        Ok(pin)
    } else {
        Err(serde::de::Error::custom(Error::InvalidBinding))
    }
}

impl Config {
    pub fn validate(&self) -> Result<(), Error> {
        if !path_valid(&self.alertr) || self.destination.as_deref().is_some_and(|p| !path_valid(p))
        {
            return Err(Error::InvalidPath);
        }
        if !digest_valid(&self.binding) {
            return Err(Error::InvalidBinding);
        }
        Ok(())
    }
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("Alertr executable and destination must be absolute paths")]
    InvalidPath,
    #[error("invalid Alertr binding digest")]
    InvalidBinding,
    #[error("invalid stream tenant or identifier")]
    InvalidIdentity,
    #[error("stream payload exceeds its byte limit or contains NUL")]
    InvalidPayload,
    #[error("Alertr request encoding failed")]
    Encode(#[source] serde_json::Error),
    #[error("Alertr wire request exceeds its byte limit")]
    RequestLimit,
    #[error("Alertr subprocess I/O failed")]
    Io(#[from] io::Error),
    #[error("Alertr subprocess exited with {0}")]
    Exit(ExitStatus),
    #[error("Alertr response exceeded its byte limit")]
    ResponseLimit,
    #[error("Alertr subprocess exceeded its deadline")]
    Deadline(#[source] tokio::time::error::Elapsed),
    // Keep diagnostics available to trusted callers while displaying only a position.
    #[error("invalid Alertr receipt JSON at line {}, column {}", .source.line(), .source.column())]
    InvalidReceipt {
        #[source]
        source: serde_json::Error,
    },
    #[error("Alertr receipt has a different format or binding")]
    BindingMismatch,
    #[error("Alertr receipt does not identify this exact stream record")]
    RecordMismatch,
    #[error("Alertr receipt status is invalid for this operation")]
    InvalidStatus,
}

pub fn validate_alert(tenant: &str, id: &str, payload: &str) -> Result<(), Error> {
    fn identity(s: &str) -> bool {
        !s.is_empty()
            && s.len() <= 128
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    }
    if !identity(tenant) || !identity(id) {
        return Err(Error::InvalidIdentity);
    }
    if payload.len() > MAX_PAYLOAD_BYTES || payload.contains('\0') {
        return Err(Error::InvalidPayload);
    }
    Ok(())
}

#[derive(Serialize)]
struct Request<'a> {
    format: &'static str,
    binding: &'a str,
    tenant: &'a str,
    id: &'a str,
    payload: &'a str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Identity {
    format: String,
    binding: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Ack {
    format: String,
    binding: String,
    tenant: String,
    id: String,
    payload_sha256: String,
    status: String,
}

fn decode<T: serde::de::DeserializeOwned>(data: &[u8]) -> Result<T, Error> {
    serde_json::from_slice(data).map_err(|source| Error::InvalidReceipt { source })
}

fn payload_sha(payload: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    Sha256::digest(payload.as_bytes())
        .iter()
        .flat_map(|b| {
            [
                char::from(HEX[usize::from(b >> 4)]),
                char::from(HEX[usize::from(b & 15)]),
            ]
        })
        .collect()
}

#[derive(Clone, Debug)]
pub struct Client {
    config: Config,
}

impl Client {
    pub fn new(config: Config) -> Result<Self, Error> {
        config.validate()?;
        Ok(Self { config })
    }
    pub fn binding(&self) -> &str {
        &self.config.binding
    }

    async fn call(&self, operation: &str, input: &[u8]) -> Result<Vec<u8>, Error> {
        let mut cmd = Command::new(&self.config.alertr);
        if let Some(path) = &self.config.destination {
            cmd.arg("--destination").arg(path);
        }
        cmd.args(["stream-delivery", operation]);
        process::exchange(cmd, input, CALL_TIMEOUT).await
    }

    /// Check the installed Alertr's destination identity against the operator's pin.
    pub async fn verify_identity(&self) -> Result<(), Error> {
        let identity: Identity = decode(&self.call("identity", &[]).await?)?;
        if identity.format != "alertr.stream-identity/1" || identity.binding != self.binding() {
            return Err(Error::BindingMismatch);
        }
        Ok(())
    }

    async fn record(&self, op: &str, tenant: &str, id: &str, payload: &str) -> Result<Ack, Error> {
        validate_alert(tenant, id, payload)?;
        let request = Request {
            format: "alertr.stream-request/1",
            binding: self.binding(),
            tenant,
            id,
            payload,
        };
        let data = serde_json::to_vec(&request).map_err(Error::Encode)?;
        if data.len() > MAX_REQUEST_BYTES {
            return Err(Error::RequestLimit);
        }
        let ack: Ack = decode(&self.call(op, &data).await?)?;
        if ack.format != "alertr.stream-ack/1" || ack.binding != self.binding() {
            return Err(Error::BindingMismatch);
        }
        if ack.tenant != tenant || ack.id != id || ack.payload_sha256 != payload_sha(payload) {
            return Err(Error::RecordMismatch);
        }
        Ok(ack)
    }

    pub async fn publish(&self, tenant: &str, id: &str, payload: &str) -> Result<(), Error> {
        match self
            .record("publish", tenant, id, payload)
            .await?
            .status
            .as_str()
        {
            "created" | "already_present" => Ok(()),
            _ => Err(Error::InvalidStatus),
        }
    }

    pub async fn reconcile(&self, tenant: &str, id: &str, payload: &str) -> Result<bool, Error> {
        match self
            .record("reconcile", tenant, id, payload)
            .await?
            .status
            .as_str()
        {
            "present" => Ok(true),
            "absent" => Ok(false),
            _ => Err(Error::InvalidStatus),
        }
    }
}

//! Adapted from Pipelinr's Apache-2.0-licensed immutable alert transport.
//! Alertr supplies the shared destination configuration and the finite stream protocol.
use std::time::Duration;

use reqwest::{Client, StatusCode, Url};
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, MutexGuard, Semaphore};
use tokio_postgres::{NoTls, types::Type};

/// Maximum UTF-8 payload length accepted before transport serialization.
pub(super) const MAX_PAYLOAD_BYTES: usize = 1024 * 1024;
const MAX_RESPONSE_BYTES: usize = 6 * MAX_PAYLOAD_BYTES + 4096;

#[derive(Serialize)]
pub(super) struct Alert {
    tenant: String,
    id: String,
    payload: String,
}
impl Alert {
    pub fn new(tenant: String, id: String, payload: String) -> Result<Self, Error> {
        if !valid_identity(&tenant) || !valid_identity(&id) {
            return Err(Error::InvalidAlert(
                "tenant/id must be 1..128 ASCII alphanumeric, dash, underscore or dot",
            ));
        }
        if payload.len() > MAX_PAYLOAD_BYTES || payload.contains('\0') {
            return Err(Error::InvalidAlert(
                "payload exceeds 1 MiB or contains a PostgreSQL-incompatible NUL",
            ));
        }
        Ok(Self {
            tenant,
            id,
            payload,
        })
    }
    pub fn tenant(&self) -> &str {
        &self.tenant
    }
    pub fn id(&self) -> &str {
        &self.id
    }
    pub fn payload(&self) -> &str {
        &self.payload
    }
    fn document_id(&self) -> String {
        // Colon is excluded from both components, so this is injective.
        format!("{}:{}", self.tenant, self.id)
    }
}
fn valid_identity(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

use crate::store::{Destination, elastic_headers, valid_index, valid_origin};
impl Destination {
    /// Stable destination description without passwords/API keys, suitable for
    /// hashing into the host journal binding. Database users are part of identity.
    pub(super) fn identity(&self) -> Result<String, Error> {
        let mut identity = match self {
            Self::Postgres {
                connection_string, ..
            } => {
                let config: tokio_postgres::Config = connection_string.parse()?;
                let hosts: Vec<String> = config
                    .get_hosts()
                    .iter()
                    .map(|host| match host {
                        tokio_postgres::config::Host::Tcp(host) => format!("tcp:{host}"),
                        #[cfg(unix)]
                        tokio_postgres::config::Host::Unix(path) => {
                            format!("unix:{}", path.display())
                        }
                    })
                    .collect();
                let addresses: Vec<String> = config
                    .get_hostaddrs()
                    .iter()
                    .map(ToString::to_string)
                    .collect();
                serde_json::json!({"destination":"postgresql", "hosts":hosts,
                    "addresses":addresses,"ports":config.get_ports(),
                    "database":config.get_dbname(),"user":config.get_user(),
                    "table":"public.pipelinr_alerts"})
            }
            Self::Elasticsearch {
                endpoint, index, ..
            } => {
                let endpoint = elastic_origin(endpoint)?;
                serde_json::json!({"destination":"elasticsearch","endpoint":endpoint.as_str(),"index":index})
            }
        };
        // The original outbox hashed compact JSON with lexicographically sorted object keys.
        identity.sort_all_objects();
        Ok(serde_json::to_string(&identity)?)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PublishOutcome {
    Created,
    AlreadyPresent,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ReconcileOutcome {
    Present,
    Absent,
}

#[derive(Debug, thiserror::Error)]
pub(super) enum Error {
    #[error("invalid alert: {0}")]
    InvalidAlert(&'static str),
    #[error("invalid configuration: {0}")]
    InvalidConfig(&'static str),
    #[error("delivery capacity exhausted")]
    Busy,
    #[error("identity exists with different immutable content")]
    Collision,
    #[error("transport deadline elapsed; publication outcome may be uncertain")]
    Deadline(#[from] tokio::time::error::Elapsed),
    #[error("PostgreSQL operation failed")]
    Postgres(#[from] tokio_postgres::Error),
    #[error("HTTP operation failed")]
    Http(#[source] reqwest::Error),
    #[error("invalid authorization header")]
    Header(#[from] reqwest::header::InvalidHeaderValue),
    #[error("invalid endpoint")]
    Url(#[from] url::ParseError),
    #[error("invalid JSON response")]
    Json(#[from] serde_json::Error),
    #[error("destination returned HTTP status {0}")]
    HttpStatus(StatusCode),
    #[error("response exceeds the bounded response budget")]
    ResponseTooLarge,
    #[error("destination returned an invalid response")]
    InvalidResponse,
    #[error("PostgreSQL connection ended before the operation completed")]
    ConnectionClosed,
}
impl From<reqwest::Error> for Error {
    fn from(error: reqwest::Error) -> Self {
        Self::Http(error.without_url())
    }
}
impl Error {
    /// Conservative: preserve the alert and reconcile before retrying these errors.
    pub fn is_uncertain(&self) -> bool {
        matches!(
            self,
            Self::Deadline(_)
                | Self::Postgres(_)
                | Self::Http(_)
                | Self::Json(_)
                | Self::HttpStatus(_)
                | Self::ResponseTooLarge
                | Self::InvalidResponse
                | Self::ConnectionClosed
        )
    }
}

fn elastic_origin(endpoint: &str) -> Result<Url, Error> {
    let base = Url::parse(endpoint)?;
    if !valid_origin(endpoint, &base, false) {
        return Err(Error::InvalidConfig(
            "endpoint must be an HTTP(S) origin without credentials/path/query/fragment",
        ));
    }
    Ok(base)
}

enum Backend {
    Postgres {
        config: tokio_postgres::Config,
        sessions: Vec<Mutex<Option<PostgresSession>>>,
    },
    Elastic {
        client: Client,
        base: Url,
        index: String,
    },
}
pub(super) struct Delivery {
    backend: Backend,
    timeout: Duration,
    admission: Semaphore,
}
impl Delivery {
    pub(super) fn timeout(&self) -> Duration {
        self.timeout
    }

    pub fn new(config: Destination) -> Result<Self, Error> {
        let (timeout_ms, max_in_flight) = match &config {
            Destination::Postgres {
                timeout_ms,
                max_in_flight,
                ..
            }
            | Destination::Elasticsearch {
                timeout_ms,
                max_in_flight,
                ..
            } => (*timeout_ms, *max_in_flight),
        };
        if !(1..=120_000).contains(&timeout_ms) || !(1..=64).contains(&max_in_flight) {
            return Err(Error::InvalidConfig(
                "timeout_ms must be 1..120000 and max_in_flight 1..64",
            ));
        }
        let timeout = Duration::from_millis(timeout_ms);
        let backend = match config {
            Destination::Postgres {
                connection_string, ..
            } => {
                let mut config: tokio_postgres::Config = connection_string.parse()?;
                if config.get_ssl_mode() == tokio_postgres::config::SslMode::Require {
                    return Err(Error::InvalidConfig(
                        "PostgreSQL TLS requires an external protected tunnel",
                    ));
                }
                if (config.get_hosts().is_empty() && config.get_hostaddrs().is_empty())
                    || config.get_dbname().is_none()
                    || config.get_user().is_none()
                {
                    return Err(Error::InvalidConfig(
                        "PostgreSQL host, database and user must be explicit",
                    ));
                }
                config.ssl_mode(tokio_postgres::config::SslMode::Disable);
                config.connect_timeout(timeout);
                Backend::Postgres {
                    config,
                    sessions: (0..max_in_flight).map(|_| Mutex::new(None)).collect(),
                }
            }
            Destination::Elasticsearch {
                endpoint,
                index,
                api_key,
                ..
            } => {
                let base = elastic_origin(&endpoint)?;
                if !valid_index(&index, true) || !valid_origin(&endpoint, &base, api_key.is_some())
                {
                    return Err(Error::InvalidConfig(
                        "index must be a concrete lowercase index name",
                    ));
                }
                let headers = elastic_headers(api_key.as_deref())?;
                let client = Client::builder()
                    .use_rustls_tls()
                    .default_headers(headers)
                    .timeout(timeout)
                    .connect_timeout(timeout)
                    .redirect(reqwest::redirect::Policy::none())
                    .no_proxy()
                    .build()?;
                Backend::Elastic {
                    client,
                    base,
                    index,
                }
            }
        };
        Ok(Self {
            backend,
            timeout,
            admission: Semaphore::new(usize::from(max_in_flight)),
        })
    }
    pub async fn publish(&self, alert: &Alert) -> Result<PublishOutcome, Error> {
        let _permit = self.admission.try_acquire().map_err(|_| Error::Busy)?;
        tokio::time::timeout(self.timeout, async {
            match &self.backend {
                Backend::Postgres { config, sessions } => {
                    postgres_publish(config, sessions, alert).await
                }
                Backend::Elastic { index, .. } => {
                    let request = self.elastic_request(reqwest::Method::PUT, "_create", alert)?;
                    let response = request
                        .query(&[("pipeline", "_none")])
                        .json(alert)
                        .send()
                        .await?;
                    match response.status() {
                        StatusCode::CREATED => {
                            let bytes = bounded_body(response).await?;
                            let value: serde_json::Value = serde_json::from_slice(&bytes)?;
                            if value.get("result").and_then(serde_json::Value::as_str)
                                != Some("created")
                                || value.get("_id").and_then(serde_json::Value::as_str)
                                    != Some(alert.document_id().as_str())
                                || value.get("_index").and_then(serde_json::Value::as_str)
                                    != Some(index.as_str())
                            {
                                return Err(Error::InvalidResponse);
                            }
                            Ok(PublishOutcome::Created)
                        }
                        StatusCode::CONFLICT => match self.elastic_reconcile(alert).await? {
                            ReconcileOutcome::Present => Ok(PublishOutcome::AlreadyPresent),
                            ReconcileOutcome::Absent => Err(Error::InvalidResponse),
                        },
                        status => Err(Error::HttpStatus(status)),
                    }
                }
            }
        })
        .await?
    }
    pub async fn reconcile(&self, alert: &Alert) -> Result<ReconcileOutcome, Error> {
        let _permit = self.admission.try_acquire().map_err(|_| Error::Busy)?;
        tokio::time::timeout(self.timeout, async {
            match &self.backend {
                Backend::Postgres { config, sessions } => {
                    postgres_reconcile(config, sessions, alert).await
                }
                Backend::Elastic { .. } => self.elastic_reconcile(alert).await,
            }
        })
        .await?
    }
    fn elastic_request(
        &self,
        method: reqwest::Method,
        operation: &str,
        alert: &Alert,
    ) -> Result<reqwest::RequestBuilder, Error> {
        let Backend::Elastic {
            client,
            base,
            index,
        } = &self.backend
        else {
            return Err(Error::InvalidConfig("wrong backend"));
        };
        let mut url = base.clone();
        url.path_segments_mut()
            .map_err(|_| Error::InvalidConfig("endpoint has no path segments"))?
            .clear()
            .push(index)
            .push(operation)
            .push(&alert.document_id());
        Ok(client.request(method, url))
    }
    async fn elastic_reconcile(&self, alert: &Alert) -> Result<ReconcileOutcome, Error> {
        let response = self
            .elastic_request(reqwest::Method::GET, "_doc", alert)?
            .send()
            .await?;
        let status = response.status();
        if status != StatusCode::OK && status != StatusCode::NOT_FOUND {
            return Err(Error::HttpStatus(status));
        }
        let bytes = bounded_body(response).await?;
        #[derive(Deserialize)]
        struct Document {
            #[serde(rename = "_id")]
            id: String,
            #[serde(rename = "_index")]
            index: String,
            found: bool,
            #[serde(rename = "_source")]
            source: Option<StoredAlert>,
        }
        let document: Document = serde_json::from_slice(&bytes)?;
        let Backend::Elastic { index, .. } = &self.backend else {
            return Err(Error::InvalidResponse);
        };
        if document.id != alert.document_id() || &document.index != index {
            return Err(Error::InvalidResponse);
        }
        if status == StatusCode::NOT_FOUND {
            return if !document.found && document.source.is_none() {
                Ok(ReconcileOutcome::Absent)
            } else {
                Err(Error::InvalidResponse)
            };
        }
        let stored = document.source.ok_or(Error::InvalidResponse)?;
        if !document.found {
            return Err(Error::InvalidResponse);
        }
        if stored.tenant != alert.tenant || stored.id != alert.id || stored.payload != alert.payload
        {
            return Err(Error::Collision);
        }
        Ok(ReconcileOutcome::Present)
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredAlert {
    tenant: String,
    id: String,
    payload: String,
}
async fn bounded_body(mut response: reqwest::Response) -> Result<Vec<u8>, Error> {
    if response
        .content_length()
        .is_some_and(|size| size > MAX_RESPONSE_BYTES as u64)
    {
        return Err(Error::ResponseTooLarge);
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if chunk.len() > MAX_RESPONSE_BYTES.saturating_sub(bytes.len()) {
            return Err(Error::ResponseTooLarge);
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}
struct PostgresSession {
    client: tokio_postgres::Client,
    connection:
        tokio_postgres::Connection<tokio_postgres::Socket, tokio_postgres::tls::NoTlsStream>,
}
async fn checkout<'a>(
    config: &tokio_postgres::Config,
    sessions: &'a [Mutex<Option<PostgresSession>>],
) -> Result<(MutexGuard<'a, Option<PostgresSession>>, PostgresSession), Error> {
    let mut slot = sessions
        .iter()
        .find_map(|slot| slot.try_lock().ok())
        .ok_or(Error::Busy)?;
    let session = match slot.take() {
        Some(session) => session,
        None => {
            let (client, connection) = config.connect(NoTls).await?;
            PostgresSession { client, connection }
        }
    };
    Ok((slot, session))
}
async fn postgres_publish(
    config: &tokio_postgres::Config,
    sessions: &[Mutex<Option<PostgresSession>>],
    alert: &Alert,
) -> Result<PublishOutcome, Error> {
    let (mut slot, mut session) = checkout(config, sessions).await?;
    let operation = async {
        let count = session
            .client
            .execute_typed(
                "INSERT INTO public.pipelinr_alerts (tenant, id, payload) VALUES ($1,$2,$3)
             ON CONFLICT (tenant,id) DO NOTHING",
                &[
                    (&alert.tenant, Type::TEXT),
                    (&alert.id, Type::TEXT),
                    (&alert.payload, Type::TEXT),
                ],
            )
            .await?;
        if count == 1 {
            return Ok(PublishOutcome::Created);
        }
        match postgres_lookup(&session.client, alert).await? {
            ReconcileOutcome::Present => Ok(PublishOutcome::AlreadyPresent),
            ReconcileOutcome::Absent => Err(Error::InvalidResponse),
        }
    };
    // The driver lives in the leased session. Only successful operations return
    // the session to its bounded slot. Error, timeout or cancellation closes it.
    let result = tokio::select! {
        result = operation => result,
        result = &mut session.connection => { result?; Err(Error::ConnectionClosed) }
    };
    if result.is_ok() {
        *slot = Some(session);
    }
    result
}
async fn postgres_reconcile(
    config: &tokio_postgres::Config,
    sessions: &[Mutex<Option<PostgresSession>>],
    alert: &Alert,
) -> Result<ReconcileOutcome, Error> {
    let (mut slot, mut session) = checkout(config, sessions).await?;
    let result = tokio::select! {
        result = postgres_lookup(&session.client, alert) => result,
        result = &mut session.connection => { result?; Err(Error::ConnectionClosed) }
    };
    if result.is_ok() {
        *slot = Some(session);
    }
    result
}
async fn postgres_lookup(
    client: &tokio_postgres::Client,
    alert: &Alert,
) -> Result<ReconcileOutcome, Error> {
    // Compare server-side; an independently corrupted oversized row is not read
    // into client memory. Only the immutable equality boolean crosses the wire.
    let row = client
        .query_typed_opt(
            r#"SELECT payload COLLATE "C" = $3 AS matches FROM public.pipelinr_alerts
               WHERE tenant=$1 AND id=$2"#,
            &[
                (&alert.tenant, Type::TEXT),
                (&alert.id, Type::TEXT),
                (&alert.payload, Type::TEXT),
            ],
        )
        .await?;
    match row {
        None => Ok(ReconcileOutcome::Absent),
        Some(row) => {
            if row.try_get::<_, bool>(0)? {
                Ok(ReconcileOutcome::Present)
            } else {
                Err(Error::Collision)
            }
        }
    }
}

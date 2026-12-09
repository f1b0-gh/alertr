//! Persistence for the deployment's selected SIEM and its trusted ingest bindings.
use std::{
    collections::{BTreeMap, HashSet},
    fs::{self, OpenOptions},
    io::{ErrorKind, Read},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use postgres::{Client, Config, NoTls, config::SslMode};
use serde::Deserialize;
use serde_json::Value;

use crate::{
    assessment::Binding,
    codec::{Refusal, is_digest, parse, read, require},
};
use elastic::ElasticStore;
use elastic_http::{ClientConfig, Elastic};
pub(crate) use elastic_http::{elastic_headers, valid_index, valid_origin};

mod elastic;
mod elastic_http;
mod pg;
mod service;

pub(crate) const DEFAULT_DESTINATION: &str = "/etc/alertr/alerts.json";
const CONFIG_LIMIT: usize = 65536;

#[derive(Deserialize)]
#[serde(tag = "destination", rename_all = "lowercase", deny_unknown_fields)]
pub(crate) enum Destination {
    #[serde(rename = "postgresql")]
    Postgres {
        connection_string: String,
        timeout_ms: u64,
        max_in_flight: u8,
    },
    Elasticsearch {
        endpoint: String,
        api_key: Option<String>,
        index: String,
        timeout_ms: u64,
        max_in_flight: u8,
    },
}

enum Backend {
    Postgres(Box<Client>),
    Elastic(Box<ElasticStore>),
}
pub struct Store(Backend);

fn string<'a>(object: &'a Value, path: &str) -> Result<&'a str> {
    object
        .pointer(path)
        .and_then(Value::as_str)
        .context("invalid stored record")
}

fn binding_value(alert: &Value) -> Result<Binding> {
    Ok(serde_json::from_value(
        alert["alertr"]["evidence"]["ingest"].clone(),
    )?)
}

fn job_id(receipt: &Value) -> Result<&str> {
    let job = string(receipt, "/ack/handoff_id")?;
    require(is_digest(job), "invalid handoff identity")?;
    Ok(job)
}

fn parse_payload(payload: &str, tenant: &str, id: &str) -> Result<Value> {
    require(payload.len() <= 8192, "invalid Pipelinr custody envelope")?;
    let value = parse(payload.as_bytes())?;
    require(
        value["publication_id"] == id && value["tenant"] == tenant,
        "Pipelinr identity mismatch",
    )?;
    Ok(value)
}

fn limits(timeout_ms: u64, max_in_flight: u8) -> Result<()> {
    require(
        (1..=120000).contains(&timeout_ms) && (1..=64).contains(&max_in_flight),
        "invalid SIEM delivery limits",
    )
}

enum Target {
    Pg(Config),
    Es(ElasticStore),
}

pub(crate) fn destination(path: &Path) -> Result<Destination> {
    Ok(serde_json::from_value(parse(&read(path, CONFIG_LIMIT)?)?)?)
}

fn target(path: &Path) -> Result<Target> {
    match destination(path)? {
        Destination::Postgres {
            connection_string,
            timeout_ms,
            max_in_flight,
        } => {
            limits(timeout_ms, max_in_flight)?;
            let mut cfg: Config = connection_string.parse()?;
            ensure!(
                (!cfg.get_hosts().is_empty() || !cfg.get_hostaddrs().is_empty())
                    && cfg.get_dbname().is_some_and(|s| !s.is_empty())
                    && cfg.get_user().is_some_and(|s| !s.is_empty())
                    && matches!(cfg.get_ssl_mode(), SslMode::Disable | SslMode::Prefer),
                "invalid PostgreSQL destination"
            );
            cfg.ssl_mode(SslMode::Disable)
                .connect_timeout(Duration::from_secs(timeout_ms.div_ceil(1000).max(2)));
            Ok(Target::Pg(cfg))
        }
        Destination::Elasticsearch {
            endpoint,
            api_key,
            index,
            timeout_ms,
            max_in_flight,
        } => {
            limits(timeout_ms, max_in_flight)?;
            ensure!(valid_index(&index, true), "invalid Elasticsearch index");
            let http = Elastic::new(
                ClientConfig {
                    endpoint,
                    api_key,
                    ca_file: None,
                },
                timeout_ms,
            )?;
            Ok(Target::Es(ElasticStore::new(http, index)))
        }
    }
}

fn service_allowed(default_path: &Path) -> Result<()> {
    match fs::symlink_metadata(default_path) {
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err.into()),
        Ok(_) => Err(Refusal("--pg-service conflicts with the installed SIEM destination").into()),
    }
}

impl Store {
    pub fn open(destination: Option<&Path>, pg_service: Option<&str>) -> Result<Self> {
        if let Some(name) = pg_service {
            require(
                destination.is_none(),
                "--pg-service conflicts with the SIEM destination",
            )?;
            service_allowed(Path::new(DEFAULT_DESTINATION))?;
            return Ok(Self(Backend::Postgres(Box::new(service::connect(Some(
                name,
            ))?))));
        }
        let profile = target(destination.unwrap_or_else(|| Path::new(DEFAULT_DESTINATION)))
            .context(Refusal(
                "invalid or unreadable SIEM destination configuration",
            ))?;
        Ok(Self(match profile {
            Target::Pg(mut cfg) => {
                service::password_for_profile(&mut cfg)?;
                Backend::Postgres(Box::new(cfg.connect(NoTls)?))
            }
            Target::Es(es) => Backend::Elastic(Box::new(es)),
        }))
    }

    pub fn init(&mut self) -> Result<()> {
        match &mut self.0 {
            Backend::Postgres(db) => pg::init(db),
            Backend::Elastic(es) => es.init(),
        }
    }
    pub fn init_stream(&mut self) -> Result<()> {
        match &mut self.0 {
            Backend::Postgres(db) => {
                Ok(db.batch_execute(include_str!("../schema/stream-postgres.sql"))?)
            }
            Backend::Elastic(es) => es.init_stream(),
        }
    }

    pub fn register(&mut self, b: &Binding) -> Result<()> {
        match &mut self.0 {
            Backend::Postgres(db) => pg::register(db, b),
            Backend::Elastic(es) => es.register(b),
        }
    }
    pub fn admitted(&mut self, b: &Binding) -> Result<()> {
        match &mut self.0 {
            Backend::Postgres(db) => pg::admitted(db.as_mut(), b),
            Backend::Elastic(es) => es.admitted(b),
        }
    }
    pub fn findings(&mut self, tenant: &str, ids: &[String]) -> Result<Vec<Value>> {
        require(
            ids.len() <= 4096
                && ids.iter().all(|i| is_digest(i))
                && ids.iter().collect::<HashSet<_>>().len() == ids.len(),
            "invalid Pipelinr finding IDs",
        )?;
        match &mut self.0 {
            Backend::Postgres(db) => pg::findings(db, tenant, ids),
            Backend::Elastic(es) => es.findings(tenant, ids),
        }
    }
    pub(crate) fn investigation_source(
        &mut self,
        scope: &crate::investigation::Scope,
        finding: &str,
        revision: &str,
    ) -> Result<(Value, Value, bool)> {
        scope.check(finding, revision)?;
        match &mut self.0 {
            Backend::Postgres(db) => pg::investigation(db, scope, finding, revision),
            Backend::Elastic(es) => es.investigation(scope, finding, revision),
        }
    }
    pub fn export_investigation(
        &mut self,
        scope: &crate::investigation::Scope,
        finding: &str,
        revision: &str,
    ) -> Result<(Value, bool)> {
        let (alert, report, current) = self.investigation_source(scope, finding, revision)?;
        Ok((
            crate::investigation::project(scope, finding, revision, &alert, &report)?,
            current,
        ))
    }

    pub fn recover_handoff(
        &mut self,
        receipt: &Value,
        native: &BTreeMap<String, String>,
    ) -> Result<bool> {
        require(
            receipt["ack"]["committed"].as_u64() == Some(native.len() as u64)
                && native.keys().all(|id| is_digest(id)),
            "invalid handoff finding count or identity",
        )?;
        match &mut self.0 {
            Backend::Postgres(db) => pg::recover(db.as_mut(), receipt),
            Backend::Elastic(es) => es.recover_handoff(receipt, native),
        }
    }
    pub(crate) fn handoff_predates_journal(&mut self, receipt: &Value) -> Result<bool> {
        match &mut self.0 {
            Backend::Elastic(es) => es.handoff_predates_journal(receipt),
            // Earlier Postgres workflows only recorded their final commit.
            Backend::Postgres(_) => Ok(false),
        }
    }

    pub fn commit_handoff(
        &mut self,
        receipt: &Value,
        items: &[Value],
        report: &Value,
        previous: &BTreeMap<String, String>,
        native: &BTreeMap<String, String>,
    ) -> Result<()> {
        let ids = items
            .iter()
            .map(|item| string(item, "/event/id"))
            .collect::<Result<HashSet<_>>>()?;
        require(
            ids.len() == items.len()
                && ids.len() == native.len()
                && native
                    .keys()
                    .all(|id| is_digest(id) && ids.contains(id.as_str()))
                && receipt["ack"]["committed"].as_u64() == Some(ids.len() as u64),
            "invalid handoff finding count or identity",
        )?;
        match &mut self.0 {
            Backend::Postgres(db) => {
                pg::commit_handoff(db, receipt, items, report, previous, native)
            }
            Backend::Elastic(es) => es.commit_handoff(receipt, items, report, previous, native),
        }
    }
    pub fn persist_batch(
        &mut self,
        items: &[Value],
        report: &Value,
        previous: &BTreeMap<String, String>,
    ) -> Result<()> {
        match &mut self.0 {
            Backend::Postgres(db) => pg::persist_batch(db, items, report, previous),
            Backend::Elastic(es) => {
                for item in items {
                    es.persist(
                        item,
                        report,
                        previous.get(string(item, "/event/id")?).map(String::as_str),
                    )?;
                }
                Ok(())
            }
        }
    }
}

/// A reservation is durable before dispatch. Settlement returns the immutable winning
/// capability, including when recovery finalizes a pending operation as indeterminate.
pub trait ConsultationJournal {
    fn reserve(&mut self, call: &str, task: &str) -> Result<bool>;
    fn settle(&mut self, call: &str, task: &str, capability: &Value) -> Result<Value>;
}

impl ConsultationJournal for Store {
    fn reserve(&mut self, call: &str, task: &str) -> Result<bool> {
        require(
            is_digest(call) && is_digest(task),
            "invalid consultation identity",
        )?;
        match &mut self.0 {
            Backend::Postgres(db) => Ok(db.execute(
                "INSERT INTO alertr.consultation(call_id, task_sha256) VALUES ($1,$2)
                 ON CONFLICT (call_id) DO NOTHING",
                &[&call, &task],
            )? == 1),
            Backend::Elastic(es) => es.reserve_consultation(call, task),
        }
    }

    fn settle(&mut self, call: &str, task: &str, capability: &Value) -> Result<Value> {
        require(
            is_digest(call) && is_digest(task),
            "invalid consultation identity",
        )?;
        match &mut self.0 {
            Backend::Postgres(db) => {
                let row = db
                    .query_opt(
                        "UPDATE alertr.consultation SET capability=COALESCE(capability,$3)
                     WHERE call_id=$1 AND task_sha256=$2 RETURNING capability",
                        &[&call, &task, capability],
                    )?
                    .context(Refusal(
                        "consultation identity already bound to different inputs",
                    ))?;
                Ok(row.try_get(0)?)
            }
            Backend::Elastic(es) => es.settle_consultation(call, task, capability),
        }
    }
}

fn private_file_options(path: &Path, limit: usize, host_owned: bool) -> Result<Vec<u8>> {
    let mut flags = rustix::fs::OFlags::NONBLOCK;
    if host_owned {
        flags |= rustix::fs::OFlags::NOFOLLOW;
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(flags.bits() as i32)
        .open(path)?;
    let info = file.metadata()?;
    ensure!(
        info.is_file() && info.mode() & 0o077 == 0,
        "expected a private regular file"
    );
    if host_owned {
        ensure!(
            info.uid() == rustix::process::geteuid().as_raw() || info.uid() == 0,
            "expected a host-owned private file"
        );
    }
    let mut bytes = Vec::new();
    file.take((limit as u64) + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= limit, "private file exceeds limit");
    Ok(bytes)
}
pub(crate) fn trusted_file(path: &Path, limit: usize) -> Result<Vec<u8>> {
    private_file_options(path, limit, true)
}
fn private_file(path: &Path, limit: usize) -> Result<Vec<u8>> {
    private_file_options(path, limit, false)
}

pub fn sync(
    service: Option<&str>,
    config: &Path,
    index: &str,
    tenant: &str,
    site: &str,
) -> Result<Value> {
    require(valid_index(index, false), "invalid Elasticsearch index")?;
    let http = (|| -> Result<_> {
        Elastic::new(
            serde_json::from_value(parse(&private_file(config, CONFIG_LIMIT)?)?)?,
            30000,
        )
    })()
    .context(Refusal("invalid Elasticsearch client configuration"))?;
    pg::sync(&mut service::connect(service)?, &http, index, tenant, site)
}

#[cfg(test)]
mod backend_tests;
#[cfg(test)]
mod tests;

//! Resolve named PostgreSQL services and connection defaults before opening the driver.
use std::{
    collections::BTreeMap,
    env, fs,
    io::ErrorKind,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail, ensure};
use native_tls::{Certificate, Identity, TlsConnector};
use postgres::{
    Client, Config, NoTls,
    config::{Host, SslMode},
};
use postgres_native_tls::MakeTlsConnector;

use super::private_file;
use crate::codec::{Refusal, read};

type Params = BTreeMap<String, String>;
const SETTINGS_LIMIT: usize = 1 << 20;
const ENVIRONMENT: &[(&str, &str)] = &[
    ("host", "PGHOST"),
    ("hostaddr", "PGHOSTADDR"),
    ("port", "PGPORT"),
    ("dbname", "PGDATABASE"),
    ("user", "PGUSER"),
    ("password", "PGPASSWORD"),
    ("passfile", "PGPASSFILE"),
    ("application_name", "PGAPPNAME"),
    ("options", "PGOPTIONS"),
    ("connect_timeout", "PGCONNECT_TIMEOUT"),
    ("sslmode", "PGSSLMODE"),
    ("sslrootcert", "PGSSLROOTCERT"),
    ("sslcert", "PGSSLCERT"),
    ("sslkey", "PGSSLKEY"),
    ("sslnegotiation", "PGSSLNEGOTIATION"),
    ("channel_binding", "PGCHANNELBINDING"),
    ("target_session_attrs", "PGTARGETSESSIONATTRS"),
    ("load_balance_hosts", "PGLOADBALANCEHOSTS"),
    // Preserve explicit authentication and transport constraints. Passing unsupported
    // options to the driver makes configuration fail before opening a connection.
    ("require_auth", "PGREQUIREAUTH"),
    ("requirepeer", "PGREQUIREPEER"),
    ("gssencmode", "PGGSSENCMODE"),
    ("requiressl", "PGREQUIRESSL"),
    ("sslsni", "PGSSLSNI"),
    ("sslcrl", "PGSSLCRL"),
    ("sslcrldir", "PGSSLCRLDIR"),
    ("ssl_min_protocol_version", "PGSSLMINPROTOCOLVERSION"),
    ("ssl_max_protocol_version", "PGSSLMAXPROTOCOLVERSION"),
    ("sslcertmode", "PGSSLCERTMODE"),
];

fn home_file(name: &str) -> Option<PathBuf> {
    env::var_os("HOME").map(|h| PathBuf::from(h).join(name))
}

fn service_section(bytes: &[u8], name: &str) -> Result<Option<Params>> {
    let mut selected = false;
    let mut result = Params::new();
    for line in std::str::from_utf8(bytes)?.lines() {
        let line = line.trim();
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            if selected {
                break;
            }
            selected = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) == Some(name);
        } else if selected {
            let (field, value) = line
                .split_once('=')
                .context("invalid PostgreSQL service file")?;
            result
                .entry(field.trim().to_owned())
                .or_insert_with(|| value.trim().to_owned());
        }
    }
    Ok(selected.then_some(result))
}

fn service_params(name: &str) -> Result<Params> {
    let user = env::var_os("PGSERVICEFILE")
        .map(PathBuf::from)
        .or_else(|| home_file(".pg_service.conf"));
    let system = env::var_os("PGSYSCONFDIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/etc/postgresql-common"))
        .join("pg_service.conf");
    for path in user.into_iter().chain([system]) {
        match fs::metadata(&path) {
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
            Ok(_) => {}
        }
        if let Some(params) = service_section(&read(&path, SETTINGS_LIMIT)?, name)? {
            return Ok(params);
        }
    }
    Err(Refusal("PostgreSQL service was not found").into())
}

fn password_line(line: &str, fields: [&str; 4]) -> Option<String> {
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let mut chars = line.chars();
    for target in fields {
        let mut value = String::new();
        let mut wildcard = true;
        loop {
            match chars.next()? {
                ':' => break,
                '\\' => {
                    wildcard = false;
                    value.push(chars.next()?);
                }
                c => value.push(c),
            }
        }
        if value != target && !(wildcard && value == "*") {
            return None;
        }
    }
    let mut password = String::new();
    while let Some(c) = chars.next() {
        password.push(if c == '\\' { chars.next()? } else { c })
    }
    Some(password)
}

fn apply_password(cfg: &mut Config, passfile: Option<PathBuf>) -> Result<()> {
    if cfg.get_password().is_some() {
        return Ok(());
    }
    if let Some(password) = env::var_os("PGPASSWORD") {
        cfg.password(password.as_encoded_bytes());
        return Ok(());
    }
    let Some(file) = passfile
        .or_else(|| env::var_os("PGPASSFILE").map(PathBuf::from))
        .or_else(|| home_file(".pgpass"))
    else {
        return Ok(());
    };
    let Ok(data) = private_file(&file, SETTINGS_LIMIT) else {
        return Ok(());
    };
    apply_password_entries(cfg, std::str::from_utf8(&data)?)
}

fn default_socket_dir() -> &'static str {
    if Path::new("/var/run/postgresql").is_dir() {
        "/var/run/postgresql"
    } else {
        "/tmp"
    }
}

fn apply_password_entries(cfg: &mut Config, text: &str) -> Result<()> {
    let user = cfg.get_user().context("missing PostgreSQL user")?;
    let db = cfg.get_dbname().unwrap_or(user);
    // One driver configuration uses one password across all failover hosts. Refuse mixed
    // credentials so a password selected for one server is never sent to another.
    let mut selected = None;
    let count = cfg.get_hosts().len().max(cfg.get_hostaddrs().len());
    for idx in 0..count {
        let hostname = match cfg.get_hosts().get(idx) {
            Some(Host::Tcp(h)) => h.clone(),
            Some(Host::Unix(path)) => path.to_str().context("invalid socket path")?.to_owned(),
            None => cfg
                .get_hostaddrs()
                .get(idx)
                .context("missing password host")?
                .to_string(),
        };
        let port = cfg
            .get_ports()
            .get(idx)
            .or(cfg.get_ports().first())
            .copied()
            .unwrap_or(5432)
            .to_string();
        let default_socket = matches!(cfg.get_hosts().get(idx),Some(Host::Unix(path)) if path == Path::new(default_socket_dir()));
        let choice = text.lines().find_map(|line| {
            password_line(line, [&hostname, &port, db, user]).or_else(|| {
                if default_socket {
                    password_line(line, ["localhost", &port, db, user])
                } else {
                    None
                }
            })
        });
        if let Some(first) = &selected {
            ensure!(
                first == &choice,
                Refusal("per-host PostgreSQL passwords require separate services")
            );
        } else {
            selected = Some(choice);
        }
    }
    if let Some(Some(password)) = selected {
        cfg.password(password);
    }
    Ok(())
}

pub(super) fn password_for_profile(cfg: &mut Config) -> Result<()> {
    apply_password(cfg, None)
}

fn config(params: &Params) -> Result<Config> {
    let mut dsn = String::new();
    for (field, val) in params {
        ensure!(
            field.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'),
            "invalid PostgreSQL parameter"
        );
        dsn.push_str(field);
        dsn.push_str("='");
        for c in val.chars() {
            if matches!(c, '\'' | '\\') {
                dsn.push('\\')
            }
            dsn.push(c)
        }
        dsn.push_str("' ");
    }
    Ok(dsn.parse()?)
}

fn existing_home(name: &str) -> Option<PathBuf> {
    home_file(name).filter(|p| p.exists())
}

fn add_roots(tls: &mut native_tls::TlsConnectorBuilder, path: &Path) -> Result<()> {
    let pem = read(path, 8 << 20)?;
    let roots = Certificate::stack_from_pem(&pem)?;
    ensure!(!roots.is_empty(), "empty PostgreSQL certificate authority");
    tls.disable_built_in_roots(true);
    for root in roots {
        tls.add_root_certificate(root);
    }
    Ok(())
}

pub(super) fn connect(service: Option<&str>) -> Result<Client> {
    let name = service
        .map(str::to_owned)
        .or_else(|| env::var("PGSERVICE").ok());
    let mut params = match name {
        Some(name) => service_params(&name)?,
        None => Params::new(),
    };
    for &(key, var) in ENVIRONMENT {
        if let Ok(value) = env::var(var) {
            params.entry(key.to_owned()).or_insert(value);
        }
    }
    if !params.contains_key("host") && !params.contains_key("hostaddr") {
        params.insert("host".into(), default_socket_dir().into());
    }
    if !params.contains_key("user") {
        params.insert(
            "user".into(),
            env::var("USER").context("missing PostgreSQL user")?,
        );
    }
    let passfile = params.remove("passfile").map(PathBuf::from);
    let explicit_mode = params.remove("sslmode");
    let root = params
        .remove("sslrootcert")
        .map(PathBuf::from)
        .or_else(|| existing_home(".postgresql/root.crt"));
    let system_roots = root.as_deref() == Some(Path::new("system"));
    let mode = explicit_mode.unwrap_or_else(|| {
        if system_roots {
            "verify-full".into()
        } else {
            "prefer".into()
        }
    });
    ensure!(
        !system_roots || mode == "verify-full",
        Refusal("system PostgreSQL CAs require verify-full")
    );
    let cert = params
        .remove("sslcert")
        .map(PathBuf::from)
        .or_else(|| existing_home(".postgresql/postgresql.crt"));
    let key = params
        .remove("sslkey")
        .map(PathBuf::from)
        .or_else(|| existing_home(".postgresql/postgresql.key"));
    let mut cfg = config(&params)?;
    apply_password(&mut cfg, passfile)?;
    let socket_only =
        !cfg.get_hosts().is_empty() && cfg.get_hosts().iter().all(|h| matches!(h, Host::Unix(_)));
    ensure!(
        matches!(
            mode.as_str(),
            "disable" | "allow" | "prefer" | "require" | "verify-ca" | "verify-full"
        ),
        "invalid PostgreSQL TLS mode"
    );
    if mode == "disable" || socket_only {
        return Ok(cfg.ssl_mode(SslMode::Disable).connect(NoTls)?);
    }
    if mode == "allow"
        && let Ok(client) = cfg.ssl_mode(SslMode::Disable).connect(NoTls)
    {
        return Ok(client);
    }
    ensure!(
        existing_home(".postgresql/root.crl").is_none(),
        Refusal("PostgreSQL certificate revocation lists are unsupported")
    );
    let mut tls = TlsConnector::builder();
    // libpq verifies the chain for require only when an explicit or default root exists.
    let verify = matches!(mode.as_str(), "verify-ca" | "verify-full")
        || (mode == "require" && root.is_some());
    if verify {
        let root = root.context("PostgreSQL verification requires a root certificate")?;
        if root != Path::new("system") {
            add_roots(&mut tls, &root)?;
        }
    } else {
        tls.danger_accept_invalid_certs(true);
    }
    tls.danger_accept_invalid_hostnames(mode != "verify-full");
    match (cert, key) {
        (Some(cert), Some(key)) => {
            tls.identity(Identity::from_pkcs8(
                &read(&cert, 8 << 20)?,
                &private_file(&key, 8 << 20)?,
            )?);
        }
        (None, None) => {}
        _ => bail!("incomplete PostgreSQL client certificate configuration"),
    }
    cfg.ssl_mode(if mode == "prefer" {
        SslMode::Prefer
    } else {
        SslMode::Require
    });
    Ok(cfg.connect(MakeTlsConnector::new(tls.build()?))?)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn failover_passwords_must_match_without_disclosing_either() -> Result<()> {
        let mut cfg: Config = "host=first,second user=reader dbname=db".parse()?;
        let entries = "first:*:db:reader:secret-one\nsecond:*:db:reader:secret-two";
        let error = apply_password_entries(&mut cfg, entries)
            .err()
            .context("mixed credentials were accepted")?;
        assert_eq!(
            error
                .downcast_ref::<Refusal>()
                .map(ToString::to_string)
                .as_deref(),
            Some("per-host PostgreSQL passwords require separate services")
        );
        assert!(!format!("{error:#}").contains("secret-"));
        assert!(cfg.get_password().is_none());
        apply_password_entries(&mut cfg, "*:*:db:reader:shared")?;
        assert_eq!(cfg.get_password(), Some(b"shared".as_slice()));
        let mut socket: Config = "host=/private/pg user=reader dbname=db".parse()?;
        apply_password_entries(
            &mut socket,
            "localhost:*:*:*:wrong\n/private/pg:*:*:*:scoped",
        )?;
        assert_eq!(socket.get_password(), Some(b"scoped".as_slice()));
        Ok(())
    }

    #[test]
    fn service_and_passfile_select_exact_scopes() -> Result<()> {
        let s = service_section(
            b"[archive]\nuser=root\n[reader]\nhost=/pg\nuser=reader\n[other]\nuser=root\n",
            "reader",
        )?
        .context("missing section")?;
        assert_eq!(s.get("user").map(String::as_str), Some("reader"));
        assert!(service_section(b"[x]\na=b\n", "missing")?.is_none());
        let fields = ["host", "5432", "db", "publisher"];
        assert_eq!(
            password_line(r"*:*:db:publisher:p\:ass\\word", fields).as_deref(),
            Some(r"p:ass\word")
        );
        assert!(password_line(r"other:*:*:*:bad", fields).is_none());
        assert!(password_line(r"\*:*:*:*:bad", fields).is_none());
        assert_eq!(
            config(&BTreeMap::from([("password".into(), "a'\\b".into())]))?.get_password(),
            Some(b"a'\\b".as_slice())
        );
        Ok(())
    }
}

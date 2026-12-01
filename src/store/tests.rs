use std::{fs, os::unix::fs::PermissionsExt};

use super::*;
use anyhow::Result;
use serde_json::{Value, json};
use tempfile::tempdir;

#[test]
fn profiles_are_strict_and_configuration_errors_hide_values() -> Result<()> {
    let dir = tempdir()?;
    let path = dir.path().join("alerts.json");
    let pg = json!({"destination":"postgresql","connection_string":"host=/private/pg dbname=alerts user=publisher","timeout_ms":4000,"max_in_flight":4});
    let es = json!({"destination":"elasticsearch","endpoint":"https://siem.example.org:9200","index":"pipelinr-alerts","api_key":null,"timeout_ms":4000,"max_in_flight":4});
    for valid in [&pg, &es] {
        fs::write(&path, serde_json::to_vec(valid)?)?;
        assert!(target(&path).is_ok());
    }
    for (profile, key, value) in [
        (&pg, "index", json!("extra")),
        (&pg, "connection_string", json!("user=private-value")),
        (
            &pg,
            "connection_string",
            json!("host=db user=u dbname=db sslmode=require"),
        ),
        (&es, "destination", json!("elastic")),
        (&es, "max_in_flight", json!(65)),
        (&es, "timeout_ms", Value::Bool(false)),
        (&es, "index", json!("invalid.alias")),
        (
            &es,
            "endpoint",
            json!("http://user:private-value@localhost:9200"),
        ),
        (&es, "api_key", json!("private-value\rX")),
    ] {
        let mut candidate = profile.clone();
        candidate[key] = value;
        fs::write(&path, serde_json::to_vec(&candidate)?)?;
        let err = Store::open(Some(&path), None)
            .err()
            .context("unexpectedly admitted invalid configuration")?;
        assert!(err.to_string().contains("destination"));
        assert!(!format!("{err:#}").contains("private-value"));
    }
    fs::write(
        &path,
        br#"{"destination":"elasticsearch","destination":"postgresql"}"#,
    )?;
    assert!(target(&path).is_err());
    let mut http = es;
    http["endpoint"] = json!("http://localhost");
    http["api_key"] = json!("secret");
    fs::write(&path, serde_json::to_vec(&http)?)?;
    assert!(target(&path).is_err());
    assert!(service_allowed(&path).is_err());
    assert!(service_allowed(&dir.path().join("missing")).is_ok());
    Ok(())
}

#[test]
fn mirror_config_requires_a_bounded_private_regular_file() -> Result<()> {
    let dir = tempdir()?;
    let path = dir.path().join("elastic.json");
    fs::write(&path, br#"{"endpoint":"https://localhost"}"#)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
    assert!(private_file(&path, 65536).is_err());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    assert!(private_file(&path, 65536).is_ok());
    fs::write(&path, vec![b' '; 65537])?;
    assert!(private_file(&path, 65536).is_err());
    let mut bad =
        br#"{"endpoint":"http://user:private-value@example.invalid","api_key":"secret-token"}"#
            .to_vec();
    fs::write(&path, &bad)?;
    let err = sync(None, &path, "alerts", "unit", "north")
        .err()
        .context("invalid config accepted")?;
    assert!(err.to_string().contains("configuration"));
    assert!(!format!("{err:#}").contains("private-value"));
    bad.resize(65537, b' ');
    fs::write(&path, &bad)?;
    assert!(sync(None, &path, "alerts", "unit", "north").is_err());
    Ok(())
}

#[test]
fn custody_envelopes_bind_tenant_identity_and_byte_limit() -> Result<()> {
    let id = "ab".repeat(32);
    let valid = serde_json::to_string(&json!({"tenant":"unit","publication_id":id}))?;
    assert_eq!(parse_payload(&valid, "unit", &id)?["publication_id"], id);
    assert!(parse_payload(&valid, "other", &id).is_err());
    assert!(parse_payload(&valid, "unit", &"cd".repeat(32)).is_err());
    assert!(parse_payload(&format!("{valid}{}", " ".repeat(8192)), "unit", &id).is_err());
    Ok(())
}

#[test]
fn configuration_refusals_preserve_typed_causes_and_safe_operator_text() -> Result<()> {
    let dir = tempdir()?;
    let path = dir.path().join("alerts.json");
    fs::write(&path, br#"{"destination":"elasticsearch","endpoint":"https://localhost","index":"test","timeout_ms":1,"max_in_flight":1,"api_key":"private-value\rX"}"#)?;
    let err = Store::open(Some(&path), None)
        .err()
        .context("accepted malformed API key")?;
    assert!(
        err.downcast_ref::<reqwest::header::InvalidHeaderValue>()
            .is_some()
    );
    assert_eq!(
        err.downcast_ref::<Refusal>()
            .map(ToString::to_string)
            .as_deref(),
        Some("invalid or unreadable SIEM destination configuration")
    );
    assert!(!format!("{err:#}").contains("private-value"));
    fs::write(&path, b"{")?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    let malformed = sync(None, &path, "test", "unit", "north")
        .err()
        .context("accepted malformed config")?;
    assert!(malformed.downcast_ref::<serde_json::Error>().is_some());
    assert!(malformed.downcast_ref::<Refusal>().is_some());
    Ok(())
}

//! Optional contracts for disposable real services. Each case uses fresh identities.
use std::{
    collections::BTreeMap,
    env,
    path::{Path, PathBuf},
    thread,
};

use super::*;
use crate::codec::{canonical, sha};
use anyhow::{Context, Result, bail, ensure};
use reqwest::Method;
use serde_json::{Value, json};
use tempfile::tempdir;

fn binding(tenant: &str) -> Binding {
    Binding {
        tenant: tenant.into(),
        site_id: "north".into(),
        endpoint: "ingest".into(),
        bucket: "north-in".into(),
        object_key: "raw".into(),
        version_id: "v1".into(),
        mapping_revision: "a".repeat(64),
        receipt_sha256: "b".repeat(64),
    }
}
fn alert(binding: &Binding, id: &str, message: &str) -> Result<Value> {
    let mut alert = json!({"event":{"id":id,"kind":"alert"},"tenant":binding.tenant,"site":{"id":binding.site_id},
        "message":message,"ecspect":{"class":"detection","activity":"alert"},
        "alertr":{"format":"alertr.alert/1","evidence":{"ingest":binding}}});
    alert["alertr"]["revision"] = sha(&canonical(&alert)?).into();
    Ok(alert)
}

struct Cluster {
    file: PathBuf,
    prefix: String,
    http: Elastic,
}
impl Cluster {
    fn new() -> Result<Self> {
        let file = PathBuf::from(env::var("ALERTR_TEST_ELASTIC_CONFIG")?);
        let scope = tempdir()?;
        let prefix = format!(
            "alertr-contract-{}",
            sha(scope.path().as_os_str().as_encoded_bytes())
        );
        let http = Self::client(&file)?;
        let cluster = Self { file, prefix, http };
        cluster.store()?.init()?;
        Ok(cluster)
    }
    fn client(file: &Path) -> Result<Elastic> {
        Elastic::new(
            serde_json::from_value(parse(&private_file(file, 65536)?)?)?,
            30000,
        )
    }
    fn store(&self) -> Result<ElasticStore> {
        Ok(ElasticStore::new(
            Self::client(&self.file)?,
            self.prefix.clone(),
        ))
    }
    fn send(
        &self,
        method: Method,
        suffix: &str,
        path: &str,
        data: Option<&Value>,
    ) -> Result<Value> {
        let (status, result) = self.http.request(
            method,
            &format!("{}{suffix}", self.prefix),
            path,
            data,
            16 << 20,
        )?;
        ensure!(
            (200..300).contains(&status),
            "Elasticsearch fixture operation returned {status}"
        );
        Ok(result)
    }
    fn current(&self, id: &str) -> Result<Value> {
        self.send(Method::GET, "-alertr", &format!("/_doc/{id}"), None)
    }
    fn block_projection(&self, blocked: bool) -> Result<()> {
        self.send(
            Method::PUT,
            "-alertr",
            "/_settings",
            Some(&json!({"index.blocks.write":blocked})),
        )?;
        Ok(())
    }
}
impl Drop for Cluster {
    fn drop(&mut self) {
        for suffix in ["", "-alertr", "-alertr-state", "-alertr-bindings"] {
            let _ = self.http.request(
                Method::DELETE,
                &format!("{}{suffix}", self.prefix),
                "",
                None,
                1 << 20,
            );
        }
    }
}

#[test]
#[ignore = "requires a disposable Elasticsearch instance selected by ALERTR_TEST_ELASTIC_CONFIG"]
fn elastic_binding_scope_competing_revisions_and_repair() -> Result<()> {
    let cluster = Cluster::new()?;
    let mut store = cluster.store()?;
    let b = binding("unit");
    let id = "e".repeat(64);
    let first = alert(&b, &id, "first")?;
    assert!(store.admitted(&b).is_err());
    assert!(store.persist(&first, &json!({}), None).is_err());
    store.register(&b)?;
    store.register(&b)?;
    let mut changed = b.clone();
    changed.site_id = "south".into();
    assert!(store.register(&changed).is_err());
    assert!(store.admitted(&changed).is_err());
    changed = b.clone();
    changed.object_key = "other".into();
    assert!(store.register(&changed).is_err());
    changed.receipt_sha256 = "c".repeat(64);
    store.register(&changed)?;
    store.admitted(&changed)?;

    store.persist(&first, &json!({"first":true}), None)?;
    let prior = string(&first, "/alertr/revision")?;
    let proposals = [alert(&b, &id, "second")?, alert(&b, &id, "third")?];
    let outcomes = thread::scope(|scope| -> Result<Vec<bool>> {
        let mut jobs = Vec::new();
        for p in &proposals {
            let mut writer = cluster.store()?;
            jobs.push(scope.spawn(move || writer.persist(p, &json!({"next":true}), Some(prior))));
        }
        jobs.into_iter()
            .map(|j| {
                j.join()
                    .map(|r| r.is_ok())
                    .map_err(|_| anyhow::anyhow!("publisher thread failed"))
            })
            .collect()
    })?;
    assert_eq!(outcomes.iter().filter(|v| **v).count(), 1);
    let winner = &proposals[usize::from(!outcomes[0])];
    let selected = cluster.current(&id)?;
    assert_eq!(&selected["_source"], winner);
    assert_eq!(selected["_version"], 2);

    store.persist(&first, &json!({"updated":true}), None)?;
    store.persist(winner, &json!({}), Some(prior))?;
    assert_eq!(cluster.current(&id)?["_seq_no"], selected["_seq_no"]);
    let mut forged = first.clone();
    forged["message"] = json!("forged");
    assert!(store.persist(&forged, &json!({}), None).is_err());

    cluster.block_projection(true)?;
    let latest = alert(&b, &id, "after interruption")?;
    assert!(
        store
            .persist(
                &latest,
                &json!({}),
                Some(string(winner, "/alertr/revision")?)
            )
            .is_err()
    );
    cluster.block_projection(false)?;
    assert_eq!(&cluster.current(&id)?["_source"], winner);
    store.persist(&first, &json!({}), None)?;
    assert_eq!(cluster.current(&id)?["_source"], latest);

    assert!(matches!(
        cluster
            .http
            .deliver(&format!("{}-alertr", cluster.prefix), 9, &first)?,
        elastic_http::Delivery::Indexed
    ));
    assert!(store.persist(&latest, &json!({}), None).is_err());
    Ok(())
}

#[test]
#[ignore = "requires a disposable Elasticsearch instance selected by ALERTR_TEST_ELASTIC_CONFIG"]
fn elastic_prepared_handoff_recovery_and_scoped_custody() -> Result<()> {
    let cluster = Cluster::new()?;
    let mut store = cluster.store()?;
    let b = binding("acme");
    store.register(&b)?;
    let ids = ["d".repeat(64), "c".repeat(64)];
    cluster.send(Method::PUT, "", "", Some(&json!({})))?;
    let mut rows = Vec::new();
    let mut native = BTreeMap::new();
    let mut alerts = Vec::new();
    for id in &ids {
        let row = json!({"tenant":b.tenant,"publication_id":id});
        let payload = serde_json::to_string_pretty(&row)?;
        cluster.send(
            Method::PUT,
            "",
            &format!("/_create/acme:{id}"),
            Some(&json!({"tenant":"acme","id":id,"payload":payload})),
        )?;
        rows.push(row);
        native.insert(id.clone(), payload);
        alerts.push(alert(&b, id, "selected")?);
    }
    assert_eq!(store.findings("acme", &ids)?, rows);
    assert!(store.findings("other", &ids).is_err());

    let receipt = json!({"tenant":"acme","site_id":"north","inputs_sha256":"a".repeat(64),
        "ack":{"format":"alertr.workflow-ack/1","handoff_id":"9".repeat(64),"findings_sha256":"a".repeat(64),"committed":2}});
    assert!(!store.recover_handoff(&receipt, &native)?);
    cluster.block_projection(true)?;
    assert!(
        store
            .commit_handoff(&receipt, &alerts, &json!({}), &BTreeMap::new(), &native)
            .is_err()
    );
    cluster.block_projection(false)?;
    assert!(store.recover_handoff(&receipt, &native)?);
    assert!(store.recover_handoff(&receipt, &native)?);
    for a in &alerts {
        assert_eq!(cluster.current(string(a, "/event/id")?)?["_source"], *a);
    }
    let mut conflict = receipt;
    conflict["inputs_sha256"] = json!("b".repeat(64));
    assert!(store.recover_handoff(&conflict, &native).is_err());
    Ok(())
}

#[test]
#[ignore = "requires ALERTR_TEST_PG_DESTINATION pointing to a disposable database"]
fn postgres_competing_successors_observe_the_committed_head() -> Result<()> {
    let file = env::var("ALERTR_TEST_PG_DESTINATION")?;
    let path = Path::new(&file);
    let mut store = Store::open(Some(path), None)?;
    store.init()?;
    let dir = tempdir()?;
    let b = binding(&sha(dir.path().as_os_str().as_encoded_bytes()));
    store.register(&b)?;
    let id = sha(b.tenant.as_bytes());
    let first = alert(&b, &id, "first")?;
    let initial_revision = string(&first, "/alertr/revision")?;
    store.persist_batch(std::slice::from_ref(&first), &json!({}), &BTreeMap::new())?;

    let candidates = [alert(&b, &id, "left")?, alert(&b, &id, "right")?];
    // Open both writers before starting the race so setup failure cannot strand a peer.
    let clients = [
        Store::open(Some(path), None)?,
        Store::open(Some(path), None)?,
    ];
    let predecessors = BTreeMap::from([(id.clone(), initial_revision.to_owned())]);
    let barrier = std::sync::Barrier::new(2);
    let results = thread::scope(|s| -> Result<Vec<_>> {
        let writers: Vec<_> = clients
            .into_iter()
            .zip(&candidates)
            .map(|(mut client, alert)| {
                let start = &barrier;
                let expected = &predecessors;
                s.spawn(move || {
                    start.wait();
                    client.persist_batch(std::slice::from_ref(alert), &json!({}), expected)
                })
            })
            .collect();
        writers
            .into_iter()
            .map(|w| w.join().map_err(|_| anyhow::anyhow!("writer panicked")))
            .collect()
    })?;
    let winners: Vec<_> = results
        .iter()
        .enumerate()
        .filter(|(_, r)| r.is_ok())
        .collect();
    assert_eq!(winners.len(), 1);
    let winner = winners[0].0;
    let refused = results[1 - winner]
        .as_ref()
        .err()
        .context("missing predecessor refusal")?;
    assert!(
        refused
            .to_string()
            .contains("stale predecessor or site conflict")
    );

    store.persist_batch(std::slice::from_ref(&first), &json!({}), &BTreeMap::new())?;
    let Backend::Postgres(db) = &mut store.0 else {
        bail!("requires a PostgreSQL file")
    };
    let history = db.query("SELECT alert,previous_revision FROM alertr.alert WHERE tenant=$1 AND finding_id=$2 ORDER BY generation", &[&b.tenant,&id])?;
    assert_eq!(history.len(), 2);
    assert_eq!(history[0].try_get::<_, Value>(0)?, first);
    assert_eq!(history[1].try_get::<_, Value>(0)?, candidates[winner]);
    assert_eq!(history[1].try_get::<_, String>(1)?, initial_revision);
    let head = db.query_one(
        "SELECT alert,generation FROM alertr.current_alert WHERE tenant=$1 AND finding_id=$2",
        &[&b.tenant, &id],
    )?;
    assert_eq!(head.try_get::<_, Value>(0)?, candidates[winner]);
    assert_eq!(head.try_get::<_, i64>(1)?, 2);
    Ok(())
}

#[test]
#[ignore = "requires ALERTR_TEST_PG_DESTINATION pointing to a disposable database"]
fn postgres_batch_rollback_and_historical_replay() -> Result<()> {
    let file = env::var("ALERTR_TEST_PG_DESTINATION")?;
    let path = Path::new(&file);
    let mut store = Store::open(Some(path), None)?;
    store.init()?;
    let dir = tempdir()?;
    let b = binding(&sha(dir.path().as_os_str().as_encoded_bytes()));
    store.register(&b)?;
    let id = sha(b.tenant.as_bytes());
    let first = alert(&b, &id, "first")?;
    let second = alert(&b, &id, "second")?;
    store.persist_batch(std::slice::from_ref(&first), &json!({}), &BTreeMap::new())?;
    let previous = BTreeMap::from([(id.clone(), string(&first, "/alertr/revision")?.to_owned())]);
    store.persist_batch(std::slice::from_ref(&second), &json!({}), &previous)?;
    store.persist_batch(std::slice::from_ref(&first), &json!({}), &BTreeMap::new())?;
    let another = sha(id.as_bytes());
    let speculative = alert(&b, &another, "roll back this finding")?;
    let stale = alert(&b, &id, "wrong predecessor")?;
    assert!(
        store
            .persist_batch(&[speculative, stale], &json!({}), &previous)
            .is_err()
    );
    let Backend::Postgres(db) = &mut store.0 else {
        bail!("requires a PostgreSQL file")
    };
    let rows = db.query(
        "SELECT alert FROM alertr.current_alert WHERE tenant=$1",
        &[&b.tenant],
    )?;
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows.first()
            .context("missing alert")?
            .try_get::<_, Value>(0)?,
        second
    );
    Ok(())
}

#[test]
#[ignore = "requires a disposable Elasticsearch instance selected by ALERTR_TEST_ELASTIC_CONFIG"]
fn elastic_mirror_replay_and_term_search_preserve_complete_source() -> Result<()> {
    use elastic_http::{Delivery, LEGACY_SCHEMA};
    let cluster = Cluster::new()?;
    let b = binding("mirror");
    let id = "f".repeat(64);
    let mut first = alert(&b, &id, "first")?;
    first["alertr"]["evidence"]["values"] = json!([2, 1, 1]);
    let mut latest = first.clone();
    latest["alertr"]["capabilities"] = json!([{"status":"unavailable"}]);
    let index = &cluster.prefix;
    cluster.http.ensure_index(index, LEGACY_SCHEMA, true)?;
    assert!(matches!(
        cluster.http.deliver(index, 10, &first)?,
        Delivery::Indexed
    ));
    assert!(matches!(
        cluster.http.deliver(index, 11, &latest)?,
        Delivery::Indexed
    ));
    let before = cluster.send(Method::GET, "", &format!("/_doc/{id}"), None)?;
    cluster.http.ensure_index(index, LEGACY_SCHEMA, true)?;
    assert!(matches!(
        cluster.http.deliver(index, 11, &latest)?,
        Delivery::Replayed
    ));
    assert!(matches!(
        cluster.http.deliver(index, 10, &first)?,
        Delivery::Stale
    ));
    assert!(cluster.http.deliver(index, 11, &first).is_err());
    let mut wrong = latest.clone();
    wrong["alertr"]["evidence"]["values"] = json!([2, true, 1]);
    assert!(cluster.http.deliver(index, 11, &wrong).is_err());
    let after = cluster.send(Method::GET, "", &format!("/_doc/{id}"), None)?;
    assert_eq!(before["_seq_no"], after["_seq_no"]);
    cluster.send(Method::POST, "", "/_refresh", None)?;
    let search = cluster.send(
        Method::POST,
        "",
        "/_search",
        Some(&json!({"query":{"term":{"event.kind":"alert"}}})),
    )?;
    assert_eq!(search["hits"]["hits"][0]["_source"], latest);
    Ok(())
}

fn consultation_recovery(open: impl Fn() -> Result<Store> + Sync) -> Result<()> {
    let dir = tempdir()?;
    let call = sha(dir.path().as_os_str().as_encoded_bytes());
    let task = sha(b"request, inputs and pins");
    let unknown =
        json!({"capability":"related_change","status":"indeterminate","consultation_id":call});
    let measured =
        json!({"capability":"related_change","status":"abstained","consultation_id":call});
    // Two independent job processes compete to send. Their only shared state is the SIEM.
    let reservations = thread::scope(|s| -> Result<_> {
        let writers: Vec<_> = (0..2)
            .map(|_| s.spawn(|| open()?.reserve(&call, &task)))
            .collect();
        writers
            .into_iter()
            .map(|w| {
                w.join()
                    .map_err(|_| anyhow::anyhow!("publisher panicked"))?
            })
            .collect::<Result<Vec<_>>>()
    })?;
    assert_eq!(reservations.into_iter().filter(|v| *v).count(), 1);
    let mut restarted = open()?;
    assert!(!restarted.reserve(&call, &task)?);
    assert!(
        restarted
            .settle(&call, &sha(b"substitution"), &unknown)
            .is_err()
    );
    assert_eq!(restarted.settle(&call, &task, &unknown)?, unknown);
    // A delayed original reply cannot overwrite the revision a recovering job published.
    assert_eq!(open()?.settle(&call, &task, &measured)?, unknown);

    let completed = sha(call.as_bytes());
    assert!(restarted.reserve(&completed, &task)?);
    assert_eq!(restarted.settle(&completed, &task, &measured)?, measured);
    assert!(!open()?.reserve(&completed, &task)?);
    assert_eq!(open()?.settle(&completed, &task, &unknown)?, measured);
    Ok(())
}

#[test]
#[ignore = "requires a disposable Elasticsearch instance selected by ALERTR_TEST_ELASTIC_CONFIG"]
fn elastic_consultation_recovers_across_jobs() -> Result<()> {
    let cluster = Cluster::new()?;
    consultation_recovery(|| Ok(Store(Backend::Elastic(Box::new(cluster.store()?)))))
}

#[test]
#[ignore = "requires ALERTR_TEST_PG_DESTINATION pointing to a disposable database"]
fn postgres_consultation_recovers_across_jobs() -> Result<()> {
    let file = PathBuf::from(env::var("ALERTR_TEST_PG_DESTINATION")?);
    let open = || Store::open(Some(&file), None);
    open()?.init()?;
    consultation_recovery(open)
}

#[test]
#[ignore = "requires a disposable Elasticsearch instance selected by ALERTR_TEST_ELASTIC_CONFIG"]
fn distinguishes_new_from_legacy_incomplete_elastic_handoffs() -> Result<()> {
    let cluster = Cluster::new()?;
    let mut store = cluster.store()?;
    let native = BTreeMap::new();
    let mut receipt = json!({"tenant":"acme","site_id":"north","inputs_sha256":sha(b"input"),
        "ack":{"format":"alertr.workflow-ack/1","handoff_id":sha(b"job"),"findings_sha256":sha(b"findings"),"committed":0}});
    assert!(!store.recover_handoff(&receipt, &native)?);
    let doc = cluster.send(
        Method::GET,
        "-alertr-state",
        &format!("/_doc/handoff-{}", sha(b"job")),
        None,
    )?;
    assert_eq!(doc["_source"]["binding"]["consultation_journal"], 1);
    assert!(!store.handoff_predates_journal(&receipt)?);
    receipt["ack"]["handoff_id"] = json!(sha(b"legacy-job"));
    cluster.send(
        Method::PUT,
        "-alertr-state",
        &format!("/_create/handoff-{}", sha(b"legacy-job")),
        Some(&json!({"generation":0,"validated_with":receipt})),
    )?;
    assert!(!store.recover_handoff(&receipt, &native)?);
    assert!(store.handoff_predates_journal(&receipt)?);
    Ok(())
}

use std::collections::{BTreeMap, HashMap};

use anyhow::{Context, Result, ensure};
use postgres::{Client, GenericClient, types::Type};
use serde_json::{Value, json};

use super::{
    elastic_http::{Delivery, Elastic, LEGACY_SCHEMA},
    job_id, parse_payload, string,
};
use crate::assessment::Binding;

pub(super) fn init(db: &mut Client) -> Result<()> {
    Ok(db.batch_execute(include_str!("../../schema/postgres.sql"))?)
}

pub(super) fn register(db: &mut Client, b: &Binding) -> Result<()> {
    let mut tx = db.transaction()?;
    tx.execute(
        "INSERT INTO alertr.ingest_binding
            (tenant,endpoint,bucket,object_key,version_id,site_id,receipt_sha256,binding)
            VALUES ($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT DO NOTHING",
        &[
            &b.tenant,
            &b.endpoint,
            &b.bucket,
            &b.object_key,
            &b.version_id,
            &b.site_id,
            &b.receipt_sha256,
            &serde_json::to_value(b)?,
        ],
    )?;
    admitted(&mut tx, b)?;
    Ok(tx.commit()?)
}

// Typed parameters let the driver bind and execute these one-shot statements in one exchange.
pub(super) fn admitted(db: &mut impl GenericClient, b: &Binding) -> Result<()> {
    let row = db.query_typed_opt(
        "SELECT binding FROM alertr.ingest_binding WHERE
        tenant=$1 AND endpoint=$2 AND receipt_sha256=$3 AND site_id=$4",
        &[
            (&b.tenant, Type::TEXT),
            (&b.endpoint, Type::TEXT),
            (&b.receipt_sha256, Type::TEXT),
            (&b.site_id, Type::TEXT),
        ],
    )?;
    let stored: Option<Value> = row.map(|r| r.try_get(0)).transpose()?;
    ensure!(
        stored.as_ref() == Some(&serde_json::to_value(b)?),
        crate::codec::Refusal("binding absent or differs from trusted ingest")
    );
    Ok(())
}

pub(super) fn findings(db: &mut Client, tenant: &str, ids: &[String]) -> Result<Vec<Value>> {
    let rows = db.query(
        "SELECT id,payload FROM public.pipelinr_alerts
        WHERE tenant=$1 AND id=ANY($2) AND octet_length(payload)<=8192",
        &[&tenant, &ids],
    )?;
    ensure!(
        rows.len() == ids.len(),
        crate::codec::Refusal("Pipelinr finding missing in this tenant")
    );
    let mut indexed = HashMap::with_capacity(rows.len());
    for row in rows {
        let id: &str = row.try_get(0)?;
        let payload: &str = row.try_get(1)?;
        indexed.insert(id.to_owned(), parse_payload(payload, tenant, id)?);
    }
    ids.iter()
        .map(|id| {
            indexed
                .remove(id)
                .context("Pipelinr finding missing in this tenant")
        })
        .collect()
}

pub(super) fn investigation(
    db: &mut Client,
    scope: &crate::investigation::Scope,
    finding: &str,
    revision: &str,
) -> Result<(Value, Value, bool)> {
    // One statement observes the immutable row and its head under the same MVCC snapshot.
    let row = db
        .query_opt(
            "SELECT a.alert,a.validated_with,h.revision=a.revision
        FROM alertr.alert a JOIN alertr.alert_head h USING (tenant,site_id,finding_id)
        WHERE a.tenant=$1 AND a.site_id=$2 AND a.finding_id=$3 AND a.revision=$4
        AND octet_length(a.alert::text)<=$5 AND octet_length(a.validated_with::text)<=$5",
            &[
                &scope.tenant,
                &scope.site,
                &finding,
                &revision,
                &i32::try_from(crate::investigation::MAX_SOURCE)?,
            ],
        )?
        .context(crate::codec::Refusal("investigation revision unavailable"))?;
    Ok((row.try_get(0)?, row.try_get(1)?, row.try_get(2)?))
}

pub(super) fn recover(db: &mut impl GenericClient, receipt: &Value) -> Result<bool> {
    let row = db.query_typed_opt(
        "SELECT receipt FROM alertr.workflow_receipt WHERE handoff_id=$1",
        &[(&job_id(receipt)?, Type::TEXT)],
    )?;
    if let Some(row) = row {
        ensure!(
            row.try_get::<_, Value>(0)? == *receipt,
            crate::codec::Refusal("handoff identity already bound to different inputs")
        );
        return Ok(true);
    }
    Ok(false)
}

fn persist(
    db: &mut impl GenericClient,
    alert: &Value,
    report: &Value,
    previous: Option<&str>,
) -> Result<()> {
    let tenant = string(alert, "/tenant")?;
    let site = string(alert, "/site/id")?;
    let finding = string(alert, "/event/id")?;
    let revision = string(alert, "/alertr/revision")?;
    let binding = super::binding_value(alert)?;
    ensure!(
        binding.site_id == site && binding.tenant == tenant,
        "invalid canonical alert identity or site"
    );
    admitted(db, &binding)?;
    let scope = serde_json::to_string(&[tenant, finding])?;
    db.query_typed_one(
        "SELECT pg_advisory_xact_lock(hashtextextended($1,0))",
        &[(&scope, Type::TEXT)],
    )?;
    // Read the winner under a fresh READ COMMITTED snapshot after acquiring the lock.
    if let Some(row) = db.query_typed_opt(
        "SELECT alert FROM alertr.alert WHERE revision=$1",
        &[(&revision, Type::TEXT)],
    )? {
        ensure!(
            row.try_get::<_, Value>(0)? == *alert,
            crate::codec::Refusal("revision collision")
        );
        return Ok(());
    }
    let head = db.query_typed_opt(
        "SELECT site_id,revision,generation FROM alertr.current_alert
        WHERE tenant=$1 AND finding_id=$2",
        &[(&tenant, Type::TEXT), (&finding, Type::TEXT)],
    )?;
    let generation = match head {
        Some(row) => {
            ensure!(
                row.try_get::<_, &str>(0)? == site && Some(row.try_get::<_, &str>(1)?) == previous,
                crate::codec::Refusal("stale predecessor or site conflict")
            );
            row.try_get::<_, i64>(2)?
                .checked_add(1)
                .context("generation overflow")?
        }
        None => {
            ensure!(
                previous.is_none(),
                crate::codec::Refusal("stale predecessor or site conflict")
            );
            1
        }
    };
    db.execute_typed(
        "INSERT INTO alertr.alert
        (tenant,site_id,finding_id,revision,previous_revision,generation,endpoint,receipt_sha256,alert,validated_with)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
        &[
            (&tenant, Type::TEXT),
            (&site, Type::TEXT),
            (&finding, Type::TEXT),
            (&revision, Type::TEXT),
            (&previous, Type::TEXT),
            (&generation, Type::INT8),
            (&binding.endpoint, Type::TEXT),
            (&binding.receipt_sha256, Type::TEXT),
            (&alert, Type::JSONB),
            (&report, Type::JSONB),
        ],
    )?;
    db.execute_typed(
        "INSERT INTO alertr.alert_head (tenant,site_id,finding_id,revision) VALUES ($1,$2,$3,$4)
        ON CONFLICT (tenant,finding_id) DO UPDATE SET revision=EXCLUDED.revision",
        &[
            (&tenant, Type::TEXT),
            (&site, Type::TEXT),
            (&finding, Type::TEXT),
            (&revision, Type::TEXT),
        ],
    )?;
    Ok(())
}

pub(super) fn commit_handoff(
    db: &mut Client,
    receipt: &Value,
    items: &[Value],
    report: &Value,
    previous: &BTreeMap<String, String>,
    native: &BTreeMap<String, String>,
) -> Result<()> {
    let job = job_id(receipt)?;
    let mut tx = db.transaction()?;
    tx.query_typed_one(
        "SELECT pg_advisory_xact_lock(hashtextextended($1,73921))",
        &[(&job, Type::TEXT)],
    )?;
    if !recover(&mut tx, receipt)? {
        let mut revisions = BTreeMap::new();
        for item in items {
            let finding = string(item, "/event/id")?;
            let payload = native.get(finding).context("missing native finding")?;
            tx.query_typed_one(
                "SELECT lookout.project_detectr($1,$2,$3)",
                &[
                    (&string(item, "/tenant")?, Type::TEXT),
                    (&finding, Type::TEXT),
                    (&payload, Type::TEXT),
                ],
            )?;
            persist(
                &mut tx,
                item,
                report,
                previous.get(finding).map(String::as_str),
            )?;
            revisions.insert(finding, string(item, "/alertr/revision")?);
        }
        tx.execute_typed(
            "INSERT INTO alertr.workflow_receipt(handoff_id,receipt,revisions) VALUES ($1,$2,$3)",
            &[
                (&job, Type::TEXT),
                (&receipt, Type::JSONB),
                (&serde_json::to_value(revisions)?, Type::JSONB),
            ],
        )?;
    }
    Ok(tx.commit()?)
}

pub(super) fn persist_batch(
    db: &mut Client,
    items: &[Value],
    report: &Value,
    previous: &BTreeMap<String, String>,
) -> Result<()> {
    let mut tx = db.transaction()?;
    for item in items {
        persist(
            &mut tx,
            item,
            report,
            previous.get(string(item, "/event/id")?).map(String::as_str),
        )?;
    }
    Ok(tx.commit()?)
}

pub(super) fn sync(
    db: &mut Client,
    http: &Elastic,
    index: &str,
    tenant: &str,
    site: &str,
) -> Result<Value> {
    http.ensure_index(index, LEGACY_SCHEMA, true)?;
    let mut tx = db.transaction()?;
    let portal=tx.bind("SELECT generation,alert FROM alertr.current_alert WHERE tenant=$1 AND site_id=$2 ORDER BY finding_id",&[&tenant,&site])?;
    let (mut indexed, mut replayed, mut stale) = (0_u64, 0_u64, 0_u64);
    loop {
        let rows = tx.query_portal(&portal, 64)?;
        if rows.is_empty() {
            break;
        }
        for row in rows {
            match http.deliver(index, row.try_get(0)?, &row.try_get(1)?)? {
                Delivery::Indexed => indexed += 1,
                Delivery::Replayed => replayed += 1,
                Delivery::Stale => stale += 1,
            }
        }
    }
    tx.commit()?;
    Ok(json!({"indexed":indexed,"replayed":replayed,"stale":stale}))
}

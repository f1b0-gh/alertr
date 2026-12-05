#[path = "support/investigation.rs"]
mod journey;
use alertr::{
    codec::{canonical, parse, sha},
    investigation::{Scope, project},
};
use anyhow::{Context, Result};
use serde_json::{Value, json};

fn input() -> Result<(Scope, Value, Value)> {
    Ok((
        serde_json::from_value(json!({"tenant":"acme","site":"north","audience":"analysts"}))?,
        parse(include_bytes!("fixtures/investigation-alert.json"))?,
        parse(include_bytes!("fixtures/investigation-input.json"))?,
    ))
}

#[test]
fn export_matches_wire_fixture_and_excludes_private_source_fields() -> Result<()> {
    let (scope, alert, expected) = input()?;
    let manifest = project(
        &scope,
        expected["finding_id"]
            .as_str()
            .context("missing fixture string")?,
        expected["source_revision"]
            .as_str()
            .context("missing fixture string")?,
        &alert,
        &json!({"native_catalogue_checked": false}),
    )?;
    assert_eq!(manifest, expected);
    let bytes = manifest["snapshot"]
        .as_str()
        .context("missing fixture string")?;
    assert_eq!(sha(bytes.as_bytes()), manifest["snapshot_sha256"]);
    assert_ne!(manifest["snapshot_sha256"], manifest["source_revision"]);
    assert!(!bytes.contains("private-"));
    Ok(())
}

#[test]
fn full_source_and_scope_are_verified_before_projection() -> Result<()> {
    let (mut scope, mut alert, expected) = input()?;
    let finding = expected["finding_id"]
        .as_str()
        .context("missing fixture string")?;
    let rev = expected["source_revision"]
        .as_str()
        .context("missing fixture string")?;
    scope.site = "south".into();
    assert!(project(&scope, finding, rev, &alert, &json!({})).is_err());
    scope.site = "north".into();
    scope.tenant = "wrong".into();
    assert!(project(&scope, finding, rev, &alert, &json!({})).is_err());
    scope.tenant = "acme".into();
    alert["alertr"]["evidence"]["ingest"]["bucket"] = json!("substituted");
    assert!(project(&scope, finding, rev, &alert, &json!({})).is_err());
    alert["alertr"]
        .as_object_mut()
        .context("missing fixture object")?
        .remove("revision");
    let new_rev = sha(&canonical(&alert)?);
    alert["alertr"]["revision"] = json!(new_rev);
    assert_eq!(
        project(
            &scope,
            finding,
            &new_rev,
            &alert,
            &json!({"native_catalogue_checked":false})
        )?["snapshot_sha256"],
        expected["snapshot_sha256"]
    );
    Ok(())
}

#[test]
#[ignore = "set ALERTR_INVESTIGATION_PG and ALERTR_INVESTIGATION_ES to disposable destination profiles"]
fn two_siems_return_the_same_immutable_evidence_after_a_successor() -> Result<()> {
    use alertr::store::Store;
    use std::{collections::BTreeMap, env, path::Path};
    let (scope, first, expected) = input()?;
    let finding = expected["finding_id"]
        .as_str()
        .context("missing fixture string")?;
    let rev = expected["source_revision"]
        .as_str()
        .context("missing fixture string")?;
    let report = json!({"native_catalogue_checked":false});
    for env_key in ["ALERTR_INVESTIGATION_PG", "ALERTR_INVESTIGATION_ES"] {
        let config = env::var(env_key)?;
        let mut store = Store::open(Some(Path::new(&config)), None)?;
        store.init()?;
        store.register(&serde_json::from_value(
            first["alertr"]["evidence"]["ingest"].clone(),
        )?)?;
        store.persist_batch(std::slice::from_ref(&first), &report, &BTreeMap::new())?;
        assert_eq!(
            store.export_investigation(&scope, finding, rev)?,
            (expected.clone(), true)
        );
        let journey = env::var_os("ALERTR_INVESTIGATION_LADYNESS_BIN")
            .map(|bin| journey::Journey::new(&config, Path::new(&bin)))
            .transpose()?;
        if let Some(journey) = &journey {
            journey.review(finding, rev, &expected)?;
        }
        let mut successor = first.clone();
        successor["alertr"]
            .as_object_mut()
            .context("missing fixture object")?
            .remove("revision");
        successor["alertr"]["evidence_cutoff"] = json!("2025-05-13T10:00:00Z");
        let later = sha(&canonical(&successor)?);
        successor["alertr"]["revision"] = json!(later);
        let join = std::thread::spawn({
            let config = config.clone();
            let report = report.clone();
            let previous = BTreeMap::from([(finding.to_owned(), rev.to_owned())]);
            move || -> Result<()> {
                Store::open(Some(Path::new(&config)), None)?.persist_batch(
                    &[successor],
                    &report,
                    &previous,
                )
            }
        });
        // The archive is installed before head replacement. Reads at each side see identical bytes.
        for _ in 0..3 {
            assert_eq!(
                store.export_investigation(&scope, finding, rev)?.0,
                expected
            );
        }
        join.join()
            .map_err(|_| anyhow::anyhow!("publisher panicked"))??;
        assert_eq!(
            store.export_investigation(&scope, finding, rev)?,
            (expected.clone(), false)
        );
        assert_eq!(
            store.export_investigation(&scope, finding, &later)?.0["source_revision"],
            later
        );
        if let Some(journey) = journey {
            journey.check("superseded")?;
        }
        let wrong: Scope =
            serde_json::from_value(json!({"tenant":"acme","site":"other","audience":"analysts"}))?;
        assert!(store.export_investigation(&wrong, finding, rev).is_err());
    }
    Ok(())
}

#[test]
fn export_preserves_only_the_selected_validation_provenance() -> Result<()> {
    let (scope, alert, expected) = input()?;
    let finding = expected["finding_id"]
        .as_str()
        .context("missing fixture string")?;
    let rev = expected["source_revision"]
        .as_str()
        .context("missing fixture string")?;
    let report = json!({"native_catalogue_checked":true,"native":{"complete":true,"refused":0,"dataset":"detectr.matches","selection":"sigma_match","source_fingerprint":"a".repeat(64),"configuration":{"id":"datasets/detect/native_matches","evaluated_sha256":"b".repeat(64)},"release":{"evaluated_sha256":"c".repeat(64)},"private":"prompt-canary"}});
    let result = project(&scope, finding, rev, &alert, &report)?;
    let bytes = result["snapshot"]
        .as_str()
        .context("missing fixture string")?;
    assert!(!bytes.contains("prompt-canary"));
    assert_eq!(
        parse(bytes.as_bytes())?["source"]["validation"]["source_fingerprint"],
        "a".repeat(64)
    );
    let mut invalid = report;
    invalid["native"]["selection"] = json!("not_the_match_selection");
    assert!(project(&scope, finding, rev, &alert, &invalid).is_err());
    Ok(())
}

#[test]
fn metered_links_follow_the_exact_revision_without_widening_the_projection() -> Result<()> {
    use alertr::investigation::cost_links;
    let (mut scope, mut alert, expected) = input()?;
    let finding = expected["finding_id"].as_str().context("missing finding")?;
    let report = json!({"native_catalogue_checked":false});
    let original = expected["source_revision"]
        .as_str()
        .context("missing revision")?;
    let older = cost_links(&scope, finding, original, &alert, &report, false)?;
    assert_eq!(older["consultations"], json!([]));
    let paid = "c".repeat(64);
    alert["alertr"]["capabilities"][1]["consultation_id"] = json!(paid);
    alert["alertr"]["capabilities"][1]["request_sha256"] = json!("b".repeat(64));
    alert["alertr"]["capabilities"][1]["possible_related_change"] =
        json!({"ticket":"private-canary"});
    alert["alertr"]
        .as_object_mut()
        .context("missing alert")?
        .remove("revision");
    let revision = sha(&canonical(&alert)?);
    alert["alertr"]["revision"] = json!(revision);
    let links = cost_links(&scope, finding, &revision, &alert, &report, true)?;
    assert_eq!(
        links["consultations"],
        json!([{"id":paid,"request_sha256":"b".repeat(64)}])
    );
    assert_ne!(links["view_id"], older["view_id"]);
    assert_eq!(links["revision_status"], "current");
    assert_eq!(older["revision_status"], "superseded");
    assert_eq!(links["snapshot_sha256"], expected["snapshot_sha256"]);
    assert!(!links.to_string().contains("private-canary"));
    let exported = project(&scope, finding, &revision, &alert, &report)?;
    assert_eq!(exported["snapshot"], expected["snapshot"]);
    assert!(cost_links(&scope, finding, original, &alert, &report, true).is_err());
    scope.tenant = "other".into();
    assert!(cost_links(&scope, finding, &revision, &alert, &report, true).is_err());
    Ok(())
}

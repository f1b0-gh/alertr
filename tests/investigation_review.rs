use alertr::{
    codec::{parse, sha},
    investigation::{Scope, inspect_review},
};
use anyhow::{Context, Result};
use serde_json::{Value, json};

#[test]
fn review_stays_with_its_original_revision_and_audience() -> Result<()> {
    let manifest = parse(include_bytes!("fixtures/investigation-input.json"))?;
    let scope: Scope =
        serde_json::from_value(json!({"tenant":"acme","site":"north","audience":"analysts"}))?;
    let mut review = manifest.clone();
    let m = review.as_object_mut().context("missing fixture object")?;
    m.remove("snapshot");
    let view = sha(&serde_json::to_vec(&json!([
        "ladyness.investigation-view/1",
        "acme",
        "north",
        manifest["finding_id"],
        manifest["source_revision"],
        "analysts",
        "alert-facts/1"
    ]))?);
    m.extend(json!({"format":"ladyness.investigation-review/1","view_id":view,"session_id":"abc","proposal_digest":"a".repeat(64),"evidence_refs":["/alertr/evidence/facts/service"],"decision":"accepted","reviewer":"operator","reviewed_at":7,"title":"Observed service","document":"Why was AshLogRotate installed?"}).as_object().context("missing fixture object")?.clone());
    let displayed = inspect_review(&scope, &manifest, &review, false)?;
    assert_eq!(displayed["revision_status"], "superseded");
    assert_eq!(displayed["cited_facts"][0]["value"], "AshLogRotate");
    assert_eq!(displayed["review"], review);
    assert_eq!(
        inspect_review(&scope, &manifest, &review, true)?["revision_status"],
        "current"
    );
    review["view_id"] = Value::from("b".repeat(64));
    assert!(inspect_review(&scope, &manifest, &review, true).is_err());
    review["view_id"] = Value::from(view);
    review["evidence_refs"] = json!(["/alertr/evidence/ingest"]);
    assert!(inspect_review(&scope, &manifest, &review, true).is_err());
    Ok(())
}

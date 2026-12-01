use alertr::assessment::{
    Binding, Finding, Ticket, consolidate, instant, prepare_matches, verified_records,
};
use alertr::codec::parse;
use anyhow::{Context, Result};
use serde_json::{Value, json};

fn fixture() -> Result<Value> {
    parse(include_bytes!("fixtures/assessment.json"))
}

fn string<'a>(row: &'a Value, field: &str) -> Result<&'a str> {
    row[field].as_str().context("missing fixture field")
}

fn assess(row: &Value) -> Result<Value> {
    let binding: Binding = serde_json::from_value(row["binding"].clone())?;
    let finding: Finding = serde_json::from_value(row["finding"].clone())?;
    let raw = string(row, "raw")?.as_bytes();
    let matches = prepare_matches(string(row, "match_receipt")?.as_bytes())?;
    let records = verified_records(&binding, &row["raw_receipt"], raw)?;
    consolidate(
        &finding,
        &binding,
        &records,
        &matches,
        string(row, "cutoff")?,
        &[],
        None,
        1,
    )
}

#[test]
fn matches_python_revision_and_alert_with_utf8_crlf_and_pre_epoch_time() -> Result<()> {
    let row = fixture()?;
    assert_eq!(assess(&row)?, row["alert"]);
    Ok(())
}

#[test]
fn rejects_substitution_at_each_custody_boundary() -> Result<()> {
    for (pointer, value) in [
        ("/binding/receipt_sha256", json!("f".repeat(64))),
        ("/binding/version_id", json!("v2")),
        ("/raw_receipt/receipt/id", json!("f".repeat(64))),
        ("/raw", json!("different bytes")),
        ("/finding/candidate_id", json!("f".repeat(64))),
        ("/finding/publication_id", json!("f".repeat(64))),
        ("/finding/receipt_sha256", json!("f".repeat(64))),
        ("/finding/source_event_id", json!("f".repeat(64))),
        ("/finding/observed_at", json!("1970-01-01T00:00:00Z")),
        ("/finding/event/rule/id", json!("unmatched")),
        ("/finding/event/event/dataset", json!("foreign")),
        ("/cutoff", json!("1969-12-31T23:59:59.999999998Z")),
    ] {
        let mut row = fixture()?;
        *row.pointer_mut(pointer).context("fixture pointer")? = value;
        assert!(assess(&row).is_err(), "{pointer}");
    }
    Ok(())
}

#[test]
fn exact_nanoseconds_and_refusals() -> Result<()> {
    assert_eq!(instant("1970-01-01T00:59:59.999999999+01:00")?, -1);
    for value in [
        "0000-01-01T00:00:00Z",
        "2025-01-01T00:00:60Z",
        "1970-01-01t00:00:01z",
        "2025-01-01 01:00:00Z",
        "2025-01-01T01:00:00",
        "2025-01-01T01:00:00.1234567890Z",
    ] {
        assert!(instant(value).is_err(), "{value}");
    }
    Ok(())
}

#[test]
fn invalid_contracts_refused_on_deserialize() -> Result<()> {
    let mut row = fixture()?;
    row["binding"]["bucket"] = json!("   ");
    assert!(serde_json::from_value::<Binding>(row["binding"].clone()).is_err());
    row["finding"]["candidate_id"] = json!("A".repeat(64));
    assert!(serde_json::from_value::<Finding>(row["finding"].clone()).is_err());
    let ticket = json!({"id":"t","text":"x".repeat(8193),"revision":"1","site_id":"s","tenant":"t","available_at":"now"});
    assert!(serde_json::from_value::<Ticket>(ticket).is_err());
    Ok(())
}

#[test]
fn admits_empty_matches_and_rejects_duplicate_or_mixed_digest_rows() -> Result<()> {
    let source = fixture()?;
    let mut receipt = parse(string(&source, "match_receipt")?.as_bytes())?;
    let row = receipt["matches"][0].clone();
    receipt["matches"] = json!([row, row]);
    assert!(prepare_matches(&serde_json::to_vec(&receipt)?).is_err());
    receipt["matches"] = json!([row]);
    receipt["matches"][0]["batch_sha256"] = json!("d".repeat(64));
    assert!(prepare_matches(&serde_json::to_vec(&receipt)?).is_err());
    receipt["matches"] = json!([]);
    assert!(prepare_matches(&serde_json::to_vec(&receipt)?)?.is_empty());
    Ok(())
}

#[test]
fn checks_ticket_site_tenant_cutoff_and_revision_before_consulting() -> Result<()> {
    let row = fixture()?;
    let binding = serde_json::from_value(row["binding"].clone())?;
    let finding = serde_json::from_value(row["finding"].clone())?;
    let matches = prepare_matches(string(&row, "match_receipt")?.as_bytes())?;
    let records = verified_records(
        &binding,
        &row["raw_receipt"],
        string(&row, "raw")?.as_bytes(),
    )?;
    let executor = alertr::executor::parse_executor(&serde_json::to_vec(&json!({
        "enabled":true,"runtime":"/missing","component":"/also-missing",
        "component_sha256":"0".repeat(64),"runtime_sha256":"0".repeat(64),"endpoint":"http://localhost/x"}))?)?;
    let ticket = json!({"id":"T","revision":"r1","text":"scheduled service","tenant":binding.tenant,"site_id":binding.site_id,"available_at":"1970-01-01T00:00:00Z"});
    let assess = |tickets: &[Ticket]| {
        consolidate(
            &finding,
            &binding,
            &records,
            &matches,
            string(&row, "cutoff")?,
            tickets,
            executor.as_ref(),
            1,
        )
    };
    let list =
        |values: Vec<Value>| -> Result<Vec<Ticket>> { Ok(serde_json::from_value(json!(values))?) };
    let mut later = ticket.clone();
    later["available_at"] = json!("1970-01-01T00:00:00.000000001Z");
    let mut foreign = ticket.clone();
    foreign["tenant"] = json!("other");
    // Timestamps on foreign records do not affect scoped admission.
    foreign["available_at"] = json!("unknown");
    let mut foreign_site = ticket.clone();
    foreign_site["site_id"] = json!("elsewhere");
    let excluded = list(vec![foreign, foreign_site, later])?;
    let result = assess(&excluded)?;
    assert_eq!(
        result["alertr"]["capabilities"][1]["status"],
        "inapplicable"
    );
    let tickets = list(vec![ticket.clone()])?;
    let result = assess(&tickets)?;
    assert_eq!(result["alertr"]["outcome"], "partial");
    assert_eq!(result["alertr"]["capabilities"][1]["status"], "unavailable");
    assert!(assess(&list(vec![ticket.clone(), ticket])?).is_err());
    Ok(())
}

//! Verify a Detectr publication against its exact matched occurrence and ingest receipt.
use std::collections::{HashMap, HashSet};

use anyhow::{Context, Result};
use chrono::{DateTime, Datelike};
use detectr_finding_contract::{
    FORMAT as FINDING_FORMAT, candidate_id, native_event, publication_id,
};
use serde::{Deserialize, Deserializer, Serialize, de};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::codec::{canonical, is_digest, parse, require, sha};
use crate::executor::Executor;

mod bm25;
mod guarded;
mod ticket;
pub use guarded::GuardedDecisions;
pub use ticket::ticket_result;

pub(crate) const MAX_FINDINGS: usize = 4096;
const MAX_BYTES: usize = 16 << 20;
const MAX_RECORDS: usize = 65536;

fn valid_text(value: &str) -> bool {
    !value.trim().is_empty() && value.chars().count() <= 4096
}

fn checked<'de, D: Deserializer<'de>>(
    d: D,
    valid: impl FnOnce(&str) -> bool,
    error: &'static str,
) -> Result<String, D::Error> {
    let value = String::deserialize(d)?;
    if valid(&value) {
        Ok(value)
    } else {
        Err(de::Error::custom(error))
    }
}

fn text<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    checked(d, valid_text, "invalid text")
}

fn digest<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    checked(d, is_digest, "invalid SHA-256")
}

fn format<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    checked(d, |s| s == FINDING_FORMAT, "invalid finding format")
}

fn kind<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    checked(d, |s| s == "finding", "invalid publication kind")
}

fn ticket_text<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    checked(
        d,
        |s| !s.is_empty() && s.chars().count() <= 8192,
        "invalid ticket text",
    )
}

fn object<'de, D: Deserializer<'de>>(d: D) -> Result<Value, D::Error> {
    serde_json::Map::deserialize(d).map(Value::Object)
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    #[serde(deserialize_with = "text")]
    pub tenant: String,
    #[serde(deserialize_with = "text")]
    pub site_id: String,
    #[serde(deserialize_with = "text")]
    pub endpoint: String,
    #[serde(deserialize_with = "text")]
    pub bucket: String,
    #[serde(deserialize_with = "text")]
    pub object_key: String,
    #[serde(deserialize_with = "text")]
    pub version_id: String,
    #[serde(deserialize_with = "digest")]
    pub mapping_revision: String,
    #[serde(deserialize_with = "digest")]
    pub receipt_sha256: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Finding {
    #[serde(deserialize_with = "format")]
    pub format: String,
    #[serde(deserialize_with = "kind")]
    pub kind: String,
    #[serde(deserialize_with = "text")]
    pub tenant: String,
    #[serde(deserialize_with = "digest")]
    pub publication_id: String,
    #[serde(deserialize_with = "digest")]
    pub candidate_id: String,
    #[serde(deserialize_with = "digest")]
    pub receipt_sha256: String,
    #[serde(deserialize_with = "digest")]
    pub source_event_id: String,
    #[serde(deserialize_with = "text")]
    pub observed_at: String,
    #[serde(deserialize_with = "object")]
    pub event: Value,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ticket {
    #[serde(deserialize_with = "text")]
    pub id: String,
    #[serde(deserialize_with = "text")]
    pub revision: String,
    #[serde(deserialize_with = "ticket_text")]
    pub text: String,
    #[serde(deserialize_with = "text")]
    pub tenant: String,
    #[serde(deserialize_with = "text")]
    pub site_id: String,
    #[serde(deserialize_with = "text")]
    pub available_at: String,
}

pub fn instant(value: &str) -> Result<i128> {
    const PREFIX: &[u8] = b"0000-00-00T00:00:00";
    let bytes = value.as_bytes();
    let (main, tail) = bytes
        .split_at_checked(PREFIX.len())
        .context("incomplete timestamp")?;
    require(
        main.iter().zip(PREFIX).all(|(&c, &p)| {
            if p == b'0' {
                c.is_ascii_digit()
            } else {
                c == p
            }
        }),
        "invalid timestamp",
    )?;
    let mut offset = tail;
    if let Some(fraction) = tail.strip_prefix(b".") {
        let n = fraction.iter().take_while(|c| c.is_ascii_digit()).count();
        require((1..=9).contains(&n), "invalid timestamp precision")?;
        offset = &fraction[n..];
    }
    require(
        offset == b"Z"
            || matches!(offset, [b'+' | b'-', h1,h2,b':',m1,m2] if [h1,h2,m1,m2].iter().all(|c| c.is_ascii_digit())),
        "invalid timestamp offset",
    )?;
    let time = DateTime::parse_from_rfc3339(value).context("invalid timestamp")?;
    require(
        time.year() >= 1 && time.timestamp_subsec_nanos() < 1_000_000_000,
        "invalid date or leap second",
    )?;
    Ok(i128::from(time.timestamp()) * 1_000_000_000 + i128::from(time.timestamp_subsec_nanos()))
}

pub struct Matches {
    pub digest: String,
    package: String,
    rules_by_event: HashMap<String, HashSet<String>>,
    count: usize,
}

impl Matches {
    pub fn len(&self) -> usize {
        self.count
    }
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }
}

pub fn prepare_matches(data: &[u8]) -> Result<Matches> {
    require(data.len() <= MAX_BYTES, "match receipt exceeds size limit")?;
    let receipt = parse(data)?;
    require(
        receipt["format"] == "detectr.matches/1" && receipt["mode"] == "streaming",
        "invalid match receipt",
    )?;
    let package = receipt["package_sha256"]
        .as_str()
        .filter(|s| is_digest(s))
        .context("invalid package digest")?;
    let batch = receipt["batch_sha256"]
        .as_str()
        .filter(|s| is_digest(s))
        .context("invalid batch digest")?;
    let rows = receipt["matches"].as_array().context("missing matches")?;
    require(
        rows.len() <= MAX_FINDINGS,
        "match batch exceeds finding limit",
    )?;
    let mut rules_by_event = HashMap::<String, HashSet<String>>::new();
    for row in rows {
        require(
            row["package_sha256"] == package && row["batch_sha256"] == batch,
            "inconsistent match receipt",
        )?;
        let event_id = row["event_id"]
            .as_str()
            .filter(|s| is_digest(s))
            .context("invalid source event ID")?;
        let rule = row["rule_id"]
            .as_str()
            .filter(|s| !s.trim().is_empty())
            .context("missing native rule ID")?;
        require(
            rules_by_event
                .entry(event_id.to_owned())
                .or_default()
                .insert(rule.to_owned()),
            "duplicate match",
        )?;
    }
    Ok(Matches {
        digest: sha(data),
        package: package.to_owned(),
        rules_by_event,
        count: rows.len(),
    })
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawReceipt<'a> {
    version: &'a str,
    id: &'a str,
    source: &'a str,
    input_sha256: &'a str,
    input_bytes: u64,
    format: &'a str,
}

pub struct Records<'a> {
    binding: &'a Binding,
    occurrences: HashMap<String, (usize, &'a [u8])>,
}

/// Derive raw occurrence IDs using the one-based line number in a bound receipt.
pub struct RawOccurrenceIds(Sha256);

impl RawOccurrenceIds {
    pub fn new(tenant: &str, endpoint: &str, receipt_sha256: &str) -> Result<Self> {
        // Prefix of the compact JSON array. Reuse its SHA state for every occurrence.
        let mut prefix =
            serde_json::to_vec(&("alertr.raw-record/1", tenant, endpoint, receipt_sha256))?;
        prefix.pop();
        prefix.push(b',');
        let mut state = Sha256::new();
        state.update(prefix);
        Ok(Self(state))
    }

    pub fn for_line(&self, line: usize) -> String {
        let mut hash = self.0.clone();
        hash.update(line.to_string());
        hash.update(b"]");
        hex::encode(hash.finalize())
    }
}

pub fn verified_records<'a>(
    binding: &'a Binding,
    milestone: &Value,
    raw: &'a [u8],
) -> Result<Records<'a>> {
    require(raw.len() <= MAX_BYTES, "raw envelope exceeds size limit")?;
    let receipt = RawReceipt::deserialize(&milestone["receipt"]).context("unknown raw receipt")?;
    require(
        receipt.version == "normalizr.raw/1"
            && milestone["receipt_sha256"] == binding.receipt_sha256
            && sha(&serde_json::to_vec(&receipt)?) == binding.receipt_sha256,
        "raw receipt does not match ingest binding",
    )?;
    // Match urllib.parse.quote(..., safe=""): only RFC 3986 unreserved bytes survive.
    use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
    const ENCODE: &AsciiSet = &NON_ALPHANUMERIC
        .remove(b'-')
        .remove(b'.')
        .remove(b'_')
        .remove(b'~');
    let source = format!(
        "s3://{}/{}?versionId={}",
        binding.bucket,
        binding.object_key,
        utf8_percent_encode(&binding.version_id, ENCODE)
    );
    require(
        binding.version_id != "null" && receipt.source == source,
        "different S3 object version",
    )?;
    require(
        receipt.input_bytes == raw.len() as u64 && sha(raw) == receipt.input_sha256,
        "different raw bytes",
    )?;

    let ids = RawOccurrenceIds::new(&binding.tenant, &binding.endpoint, &binding.receipt_sha256)?;
    let mut remaining = raw;
    let mut occurrences = HashMap::new();
    while !remaining.is_empty() {
        let line = occurrences.len() + 1;
        require(line <= MAX_RECORDS, "raw envelope exceeds record limit")?;
        let end = remaining
            .iter()
            .position(|&b| b == b'\r' || b == b'\n')
            .unwrap_or(remaining.len());
        let (data, tail) = remaining.split_at(end);
        remaining = tail
            .strip_prefix(b"\r\n")
            .or_else(|| tail.get(1..))
            .unwrap_or_default();
        occurrences.insert(ids.for_line(line), (line, data));
    }
    Ok(Records {
        binding,
        occurrences,
    })
}

fn field<'a>(data: &'a Value, name: &str) -> Result<&'a str> {
    data[name]
        .as_str()
        .filter(|s| valid_text(s))
        .context("invalid source fact")
}

fn evidence(record: &Value, binding: &Binding, rule: &str) -> Result<(Value, String)> {
    let fields = &record["fields"];
    require(
        fields.get("site.id").is_none_or(|v| v == &binding.site_id),
        "conflicting record site",
    )?;
    let host = field(fields, "Computer")?;
    let id = field(fields, "EventID")?;
    let mut facts =
        json!({"host":host,"windows_event_id":id,"record_id":field(fields,"EventRecordID")?});
    let kind = record["kind"].as_str().context("missing source kind")?;
    let message = if kind == "security" && id == "4697" {
        let service = field(fields, "ServiceName")?;
        facts["service"] = json!(service);
        facts["executable"] = json!(field(fields, "ServiceFileName")?);
        format!("Windows recorded installation of service {service} on {host}.")
    } else {
        format!("Detectr matched {rule} on {host}.")
    };
    Ok((facts, message))
}

fn native_rule<'a>(finding: &'a Finding, matches: &Matches, observed: i128) -> Result<&'a str> {
    require(
        finding.format == FINDING_FORMAT && finding.kind == "finding",
        "invalid finding publication",
    )?;
    let rule = finding.event["rule"]["id"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .context("missing native rule ID")?;
    require(
        matches.digest == finding.receipt_sha256
            && matches
                .rules_by_event
                .get(&finding.source_event_id)
                .is_some_and(|rules| rules.contains(rule)),
        "unbound native match",
    )?;
    let seconds = i64::try_from(observed.div_euclid(1_000_000_000))?;
    let candidate = candidate_id(
        &finding.tenant,
        &matches.package,
        rule,
        &finding.source_event_id,
        seconds,
        usize::MAX,
    )?;
    require(candidate == finding.candidate_id, "candidate ID mismatch")?;
    require(
        publication_id("finding", &matches.digest, &candidate, usize::MAX)?
            == finding.publication_id,
        "finding ID mismatch",
    )?;
    require(
        finding.event == native_event(&finding.observed_at, &finding.publication_id, rule),
        "unexpected Detectr event",
    )?;
    Ok(rule)
}

/// Assemble one revision from verified inputs. Optional failures become capability statuses.
#[allow(clippy::too_many_arguments)] // The standalone and workflow entry points share these inputs.
pub fn consolidate(
    finding: &Finding,
    binding: &Binding,
    records: &Records<'_>,
    matches: &Matches,
    cutoff: &str,
    tickets: &[Ticket],
    executor: Option<&Executor>,
    timeout: u64,
) -> Result<Value> {
    consolidate_in(
        finding, binding, records, matches, cutoff, tickets, executor, timeout, None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn consolidate_in(
    finding: &Finding,
    binding: &Binding,
    records: &Records<'_>,
    matches: &Matches,
    cutoff: &str,
    tickets: &[Ticket],
    executor: Option<&Executor>,
    timeout: u64,
    journal: Option<&mut dyn crate::store::ConsultationJournal>,
) -> Result<Value> {
    require(
        binding.tenant == finding.tenant,
        "finding outside ingest tenant",
    )?;
    require(binding == records.binding, "finding outside ingest binding")?;
    let observed = instant(&finding.observed_at)?;
    let limit = instant(cutoff)?;
    require(observed <= limit, "finding after evidence cutoff")?;
    let (line, data) = records
        .occurrences
        .get(&finding.source_event_id)
        .context("unknown raw occurrence")?;
    let record = parse(data)?;
    require(
        instant(field(&record["fields"], "SystemTime")?)? == observed,
        "raw observation time differs",
    )?;
    let rule = native_rule(finding, matches, observed)?;
    let (facts, message) = evidence(&record, binding, rule)?;
    let candidates = match executor {
        // Preserve the original CUDA executor's evidence-cutoff contract.
        Some(Executor::Foundation(f)) if f.profile() == crate::executor::ModelProfile::Cuda => {
            ticket::eligible(tickets, binding, limit)?
        }
        Some(_) => ticket::eligible(tickets, binding, observed)?,
        None => Vec::new(),
    };
    let optional = ticket::consult(executor, &facts, &candidates, timeout, journal)?;
    let outcome = match optional["status"].as_str() {
        Some("timeout" | "unavailable" | "invalid" | "indeterminate") => "partial",
        _ => "complete",
    };
    let mut alert = finding.event.clone();
    alert["tenant"] = json!(binding.tenant);
    alert["site"] = json!({"id":binding.site_id});
    alert["host"] = json!({"name":facts["host"]});
    alert["message"] = json!(message);
    alert["alertr"] = json!({
        "format":"alertr.alert/1","evidence_cutoff":cutoff,"policy":"direct-evidence/1","outcome":outcome,"authorization":"unresolved",
        "evidence":{"ingest":binding,"raw_line":line,"raw_line_sha256":sha(data),"source_event_id":finding.source_event_id,"match_receipt_sha256":matches.digest,"rule_package_sha256":matches.package,"facts":facts},
        "capabilities":[{"capability":"direct_evidence","status":"verified"},optional]
    });
    set_revision(&mut alert)?;
    Ok(alert)
}

fn set_revision(alert: &mut Value) -> Result<()> {
    alert["alertr"]
        .as_object_mut()
        .context("missing alert assessment")?
        .remove("revision");
    alert["alertr"]["revision"] = json!(sha(&canonical(alert)?));
    Ok(())
}

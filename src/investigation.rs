//! Read-only host operations for a verified Alertr revision.
use crate::{
    assessment::instant,
    codec::{canonical, is_digest, parse, read, require, sha},
    store::Store,
};
use anyhow::{Context, Result};
use clap::Subcommand;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{collections::BTreeSet, path::PathBuf};

pub const MAX_SOURCE: usize = 1 << 20;
const MAX_SNAPSHOT: usize = 128 << 10;
const POLICY: &str = "alert-facts/1";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    pub tenant: String,
    pub site: String,
    pub audience: String,
}
impl Scope {
    pub(crate) fn check(&self, finding: &str, revision: &str) -> Result<()> {
        require(
            [&self.tenant, &self.site, &self.audience]
                .iter()
                .all(|s| bounded_text(s, 256))
                && is_digest(finding)
                && is_digest(revision),
            "invalid investigation scope or key",
        )
    }
}

fn bounded_text(s: &str, max: usize) -> bool {
    !s.trim().is_empty() && s.len() <= max
}
fn string_at<'a>(v: &'a Value, path: &str, max: usize) -> Result<&'a str> {
    v.pointer(path)
        .and_then(Value::as_str)
        .filter(|s| bounded_text(s, max))
        .context("invalid stored evidence")
}
fn digest_at<'a>(v: &'a Value, path: &str) -> Result<&'a str> {
    v.pointer(path)
        .and_then(Value::as_str)
        .filter(|s| is_digest(s))
        .context("invalid stored digest")
}

pub(crate) fn verify(scope: &Scope, finding: &str, revision: &str, alert: &Value) -> Result<()> {
    scope.check(finding, revision)?;
    require(
        alert["tenant"] == scope.tenant
            && alert["site"]["id"] == scope.site
            && alert["event"]["id"] == finding
            && alert["alertr"]["revision"] == revision
            && alert["alertr"]["format"] == "alertr.alert/1"
            && alert["event"]["dataset"] == "detectr.matches"
            && alert["event"]["kind"] == "alert"
            && alert["event"]["action"] == "alert"
            && alert["ecspect"] == json!({"class":"detection","activity":"alert"}),
        "investigation revision unavailable",
    )?;
    let mut unsigned = alert.clone();
    unsigned["alertr"]
        .as_object_mut()
        .context("missing alert assessment")?
        .remove("revision");
    let bytes = canonical(&unsigned)?;
    require(
        bytes.len() <= MAX_SOURCE && sha(&bytes) == revision,
        "investigation revision unavailable",
    )
}

/// The projection accepts a full selected source and its SIEM validation provenance.
pub fn project(
    scope: &Scope,
    finding: &str,
    revision: &str,
    alert: &Value,
    report: &Value,
) -> Result<Value> {
    verify(scope, finding, revision, alert)?;
    let cutoff = string_at(alert, "/alertr/evidence_cutoff", 64)?;
    let observed = string_at(alert, "/@timestamp", 64)?;
    require(
        instant(observed)? <= instant(cutoff)?,
        "invalid evidence cutoff",
    )?;
    let evidence = &alert["alertr"]["evidence"];
    let mut facts = json!({});
    let mut citations = Vec::new();
    for field in [
        "executable",
        "host",
        "record_id",
        "service",
        "windows_event_id",
    ] {
        if let Some(value) = evidence["facts"].get(field) {
            let text = value
                .as_str()
                .filter(|s| bounded_text(s, 16384))
                .context("invalid evidence fact")?;
            facts[field] = json!(text);
            citations.push(
                json!({"field":field,"ref":format!("/alertr/evidence/facts/{field}"),"value":text}),
            );
        }
    }
    require(!citations.is_empty(), "missing evidence facts")?;
    let mut capabilities = Vec::new();
    for item in alert["alertr"]["capabilities"]
        .as_array()
        .context("missing capabilities")?
    {
        if matches!(
            item["capability"].as_str(),
            Some("direct_evidence" | "related_change" | "guarded_decision")
        ) {
            let status = string_at(item, "/status", 64)?;
            require(
                matches!(
                    status,
                    "verified"
                        | "suggested"
                        | "abstained"
                        | "disabled"
                        | "timeout"
                        | "unavailable"
                        | "invalid"
                        | "inapplicable"
                        | "indeterminate"
                ),
                "invalid capability status",
            )?;
            capabilities.push(json!({"capability":item["capability"],"status":status}));
        }
    }
    let checked = report["native_catalogue_checked"]
        .as_bool()
        .context("missing source validation provenance")?;
    let mut source = json!({"event_id":finding,"dataset":"detectr.matches","selection":"sigma_match","ecspect":alert["ecspect"],
        "rule_id":string_at(alert,"/rule/id",4096)?,"observed_at":observed,"evidence_cutoff":cutoff,"native_catalogue_checked":checked,
        "raw_line":evidence["raw_line"].as_u64().filter(|n|*n>0).context("invalid source line")?});
    for field in [
        "source_event_id",
        "raw_line_sha256",
        "match_receipt_sha256",
        "rule_package_sha256",
    ] {
        source[field] = json!(digest_at(evidence, &format!("/{field}"))?);
    }
    if checked {
        let native = &report["native"];
        require(
            native["dataset"] == "detectr.matches"
                && native["selection"] == "sigma_match"
                && native["configuration"]["id"] == "datasets/detect/native_matches"
                && native["complete"] == true
                && native["refused"] == 0,
            "invalid source validation provenance",
        )?;
        source["validation"] = json!({"source_fingerprint":digest_at(native,"/source_fingerprint")?,
            "configuration_sha256":digest_at(native,"/configuration/evaluated_sha256")?,
            "release_sha256":digest_at(native,"/release/evaluated_sha256")?});
    }
    let bytes = canonical(
        &json!({"capabilities":capabilities,"citations":citations,"facts":facts,"source":source}),
    )?;
    require(
        bytes.len() <= MAX_SNAPSHOT,
        "oversized investigation snapshot",
    )?;
    Ok(
        json!({"format":"alertr.investigation-input/1","tenant":scope.tenant,"site":scope.site,"finding_id":finding,
        "source_revision":revision,"evidence_cutoff":cutoff,"projection":POLICY,"snapshot_sha256":sha(&bytes),"snapshot":String::from_utf8(bytes)?}),
    )
}

fn view_id(scope: &Scope, finding: &str, revision: &str) -> Result<String> {
    Ok(sha(&serde_json::to_vec(&[
        "ladyness.investigation-view/1",
        &scope.tenant,
        &scope.site,
        finding,
        revision,
        &scope.audience,
        POLICY,
    ])?))
}

/// Select only the registered call IDs and request digests from this publication.
pub fn cost_links(
    scope: &Scope,
    finding: &str,
    revision: &str,
    alert: &Value,
    report: &Value,
    current: bool,
) -> Result<Value> {
    let manifest = project(scope, finding, revision, alert, report)?;
    let mut consultations = Vec::new();
    for capability in alert["alertr"]["capabilities"]
        .as_array()
        .context("missing capabilities")?
    {
        if capability["capability"] == "related_change"
            && capability.get("consultation_id").is_some()
        {
            consultations.push(json!({"id":digest_at(capability, "/consultation_id")?,
                "request_sha256":digest_at(capability, "/request_sha256")?}));
        }
    }
    Ok(
        json!({"format":"alertr.investigation-cost-links/1","tenant":scope.tenant,"site":scope.site,
        "finding_id":finding,"source_revision":revision,"view_id":view_id(scope,finding,revision)?,
        "snapshot_sha256":manifest["snapshot_sha256"],"revision_status":if current {"current"}else{"superseded"},
        "consultations":consultations}),
    )
}

pub fn inspect_review(
    scope: &Scope,
    manifest: &Value,
    review: &Value,
    current: bool,
) -> Result<Value> {
    let finding = digest_at(manifest, "/finding_id")?;
    let revision = digest_at(manifest, "/source_revision")?;
    scope.check(finding, revision)?;
    let view = view_id(scope, finding, revision)?;
    let common = [
        "tenant",
        "site",
        "finding_id",
        "source_revision",
        "evidence_cutoff",
        "projection",
        "snapshot_sha256",
    ];
    require(
        manifest["tenant"] == scope.tenant
            && manifest["site"] == scope.site
            && manifest["projection"] == POLICY
            && manifest["format"] == "alertr.investigation-input/1"
            && common.iter().all(|k| review[*k] == manifest[*k])
            && review["format"] == "ladyness.investigation-review/1"
            && review["view_id"] == view,
        "investigation review unavailable",
    )?;
    let keys = common.into_iter().chain([
        "format",
        "view_id",
        "session_id",
        "proposal_digest",
        "evidence_refs",
        "decision",
        "reviewer",
        "reviewed_at",
        "title",
        "document",
    ]);
    let obj = review.as_object().context("invalid review")?;
    require(
        obj.len() == 17 && keys.into_iter().all(|k| obj.contains_key(k)),
        "invalid review fields",
    )?;
    string_at(review, "/session_id", 256)?;
    digest_at(review, "/proposal_digest")?;
    string_at(review, "/title", 4096)?;
    string_at(review, "/document", 65536)?;
    let reviewed = matches!(review["decision"].as_str(), Some("accepted" | "rejected"));
    require(
        (reviewed
            && review["reviewer"]
                .as_str()
                .is_some_and(|s| bounded_text(s, 256))
            && review["reviewed_at"].is_u64())
            || (review["decision"] == "awaiting_review"
                && review["reviewer"].is_null()
                && review["reviewed_at"].is_null()),
        "invalid review decision",
    )?;
    let snapshot = string_at(manifest, "/snapshot", MAX_SNAPSHOT)?;
    require(
        sha(snapshot.as_bytes()) == manifest["snapshot_sha256"],
        "invalid snapshot digest",
    )?;
    let snapshot = parse(snapshot.as_bytes())?;
    let citations = snapshot["citations"]
        .as_array()
        .context("missing source citations")?;
    let mut facts = Vec::new();
    let mut seen = BTreeSet::new();
    let refs = review["evidence_refs"]
        .as_array()
        .context("missing review citations")?;
    require(
        !refs.is_empty() && refs.len() <= citations.len(),
        "invalid review citations",
    )?;
    for r in refs {
        let r = r.as_str().context("invalid citation reference")?;
        require(seen.insert(r), "duplicate citation reference")?;
        facts.push(
            citations
                .iter()
                .find(|c| c["ref"] == r)
                .context("unbound investigation citation")?,
        );
    }
    Ok(
        json!({"revision_status":if current {"current"}else{"superseded"},"cited_facts":facts,"review":review}),
    )
}

#[derive(Subcommand)]
pub enum Operation {
    /// Export exact projected bytes for an authorized, immutable alert revision.
    Export {
        #[arg(long)]
        scope_file: PathBuf,
        #[arg(long)]
        finding_id: String,
        #[arg(long)]
        source_revision: String,
    },
    /// Read host-only consultation IDs for one authorized published revision.
    CostLinks {
        #[arg(long)]
        scope_file: PathBuf,
        #[arg(long)]
        finding_id: String,
        #[arg(long)]
        source_revision: String,
    },
    /// Compare a trusted Ladyness review with its original evidence and the current head.
    Inspect {
        #[arg(long)]
        scope_file: PathBuf,
        #[arg(long)]
        review: PathBuf,
    },
}
impl Operation {
    pub fn run(self, store: &mut Store) -> Result<Value> {
        fn scope(path: &std::path::Path) -> Result<Scope> {
            Ok(serde_json::from_value(parse(
                &crate::store::trusted_file(path, 4096)?,
            )?)?)
        }
        match self {
            Self::Export {
                scope_file,
                finding_id,
                source_revision,
            } => Ok(store
                .export_investigation(&scope(&scope_file)?, &finding_id, &source_revision)?
                .0),
            Self::CostLinks {
                scope_file,
                finding_id,
                source_revision,
            } => {
                let scope = scope(&scope_file)?;
                let (alert, report, current) =
                    store.investigation_source(&scope, &finding_id, &source_revision)?;
                cost_links(
                    &scope,
                    &finding_id,
                    &source_revision,
                    &alert,
                    &report,
                    current,
                )
            }
            Self::Inspect { scope_file, review } => {
                let scope = scope(&scope_file)?;
                let review = parse(&read(&review, 256 << 10)?)?;
                let (manifest, current) = store.export_investigation(
                    &scope,
                    digest_at(&review, "/finding_id")?,
                    digest_at(&review, "/source_revision")?,
                )?;
                inspect_review(&scope, &manifest, &review, current)
            }
        }
    }
}

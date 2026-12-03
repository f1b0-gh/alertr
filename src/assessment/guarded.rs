//! Bind decisions from an independently admitted Detectr handoff to verified alerts.
use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{Binding, MAX_BYTES, MAX_FINDINGS, field, instant, set_revision, valid_text};
use crate::codec::{is_digest, parse, require, sha};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    format: String,
    tenant: String,
    site_id: String,
    decisions: BTreeMap<String, Value>,
}

pub struct GuardedDecisions {
    envelope: Envelope,
    accepted_sha256: String,
}

impl GuardedDecisions {
    /// The caller obtains this pin from custody over the producer's guarded outputs.
    pub fn admit(bytes: &[u8], accepted_sha256: &str) -> Result<Self> {
        require(
            bytes.len() <= MAX_BYTES,
            "guarded decision handoff exceeds size limit",
        )?;
        require(
            is_digest(accepted_sha256) && sha(bytes) == accepted_sha256,
            "guarded decision handoff digest mismatch",
        )?;
        let envelope: Envelope = serde_json::from_value(parse(bytes)?)?;
        require(
            envelope.format == "alertr.guarded-decisions/1"
                && valid_text(&envelope.tenant)
                && valid_text(&envelope.site_id)
                && envelope.decisions.len() <= MAX_FINDINGS
                && envelope.decisions.keys().all(|id| is_digest(id)),
            "invalid guarded decision handoff",
        )?;
        Ok(Self {
            envelope,
            accepted_sha256: accepted_sha256.to_owned(),
        })
    }

    pub(crate) fn check_batch(&self, binding: &Binding, ids: &BTreeSet<&String>) -> Result<()> {
        require(
            self.envelope.tenant == binding.tenant
                && self.envelope.site_id == binding.site_id
                && self.envelope.decisions.keys().all(|id| ids.contains(id)),
            "guarded decision outside admitted finding batch",
        )
    }

    pub(crate) fn contains(&self, id: &str) -> bool {
        self.envelope.decisions.contains_key(id)
    }

    /// Attach to a freshly consolidated alert and include the complete decision in its revision.
    pub fn attach(&self, alert: &mut Value) -> Result<()> {
        let decision = self
            .envelope
            .decisions
            .get(field(&alert["event"], "id")?)
            .context("missing decision for finding publication")?;
        let assessment = &alert["alertr"];
        let evidence = &assessment["evidence"];
        let occurrence = field(evidence, "source_event_id")?;
        let cutoff = instant(field(assessment, "evidence_cutoff")?)?;
        let evaluated = decision["evaluated_at"]
            .as_u64()
            .context("missing decision cutoff")?;
        require(
            alert["tenant"] == self.envelope.tenant
                && alert["site"]["id"] == self.envelope.site_id
                && decision["tenant"] == self.envelope.tenant
                && decision["format"] == "detectr.guarded-decision/1"
                && decision["rule_id"] == field(&alert["rule"], "id")?
                && decision["package_sha256"] == field(evidence, "rule_package_sha256")?
                && decision["event_ids"]
                    .as_array()
                    .is_some_and(|ids| ids.len() == 1 && ids[0] == occurrence)
                && cutoff == i128::from(evaluated) * 1_000_000_000,
            "guarded decision scope differs from finding or cutoff",
        )?;
        // The admitted pin covers the disposition, evidence and citations. Detectr owns their semantics.
        require(
            ["input_sha256", "policy_sha256"]
                .iter()
                .all(|k| decision[k].as_str().is_some_and(is_digest))
                && ["profile", "disposition", "reason"]
                    .iter()
                    .all(|k| decision[k].as_str().is_some_and(valid_text))
                && ["sources", "obligations", "requests"]
                    .iter()
                    .all(|k| decision[k].is_array()),
            "incomplete guarded decision",
        )?;
        alert["alertr"]["guarded_decision"] = decision.clone();
        alert["alertr"]["guarded_decisions_sha256"] = json!(self.accepted_sha256);
        set_revision(alert)
    }
}

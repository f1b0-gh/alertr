use std::collections::{BTreeMap, HashSet};

use anyhow::{Context, Result, bail, ensure};
use reqwest::Method;
use serde_json::{Value, json};

use super::{
    binding_value,
    elastic_http::{ALERT_SCHEMA, Delivery, Document, Elastic, STATE_SCHEMA},
    job_id, parse_payload, string,
};
use crate::{
    assessment::Binding,
    codec::{canonical, is_digest, sha},
};

pub(super) struct ElasticStore {
    http: Elastic,
    raw: String,
    alerts: String,
    state: String,
    bindings: String,
    verified: HashSet<String>,
}

fn object_id(b: &Binding) -> Result<String> {
    Ok(format!(
        "object-{}",
        sha(&canonical(&json!([
            b.tenant,
            b.endpoint,
            b.bucket,
            b.object_key,
            b.version_id
        ]))?)
    ))
}

fn receipt_id(b: &Binding) -> Result<String> {
    Ok(format!(
        "receipt-{}",
        sha(&canonical(&json!([
            b.tenant,
            b.endpoint,
            b.receipt_sha256,
            b.site_id
        ]))?)
    ))
}

// A new process can retry an exhausted sequence of optimistic writes from durable state.
const MAX_CONFLICTS: usize = 64;

impl ElasticStore {
    pub fn new(http: Elastic, raw: String) -> Self {
        Self {
            http,
            alerts: format!("{raw}-alertr"),
            state: format!("{raw}-alertr-state"),
            bindings: format!("{raw}-alertr-bindings"),
            raw,
            verified: HashSet::new(),
        }
    }

    fn verify(&mut self, role: Index, create: bool) -> Result<()> {
        let (index, schema) = match role {
            Index::Alerts => (&self.alerts, ALERT_SCHEMA),
            Index::State => (&self.state, STATE_SCHEMA),
            Index::Bindings => (&self.bindings, STATE_SCHEMA),
        };
        if create || !self.verified.contains(index) {
            self.http.ensure_index(index, schema, create)?;
            self.verified.insert(index.clone());
        }
        Ok(())
    }

    pub fn init_stream(&self) -> Result<()> {
        self.http.ensure_index(
            &self.raw,
            include_bytes!("../../schema/stream-elasticsearch.json"),
            true,
        )
    }

    pub fn init(&mut self) -> Result<()> {
        for role in [Index::Alerts, Index::State, Index::Bindings] {
            self.verify(role, true)?;
        }
        Ok(())
    }

    pub fn register(&mut self, binding: &Binding) -> Result<()> {
        self.verify(Index::Bindings, false)?;
        let key = object_id(binding)?;
        let id = receipt_id(binding)?;
        let source = json!({"binding":binding});
        let existing = self.http.read(&self.bindings, &id)?;
        ensure!(
            existing.is_none_or(|doc| doc.source == source),
            crate::codec::Refusal("receipt already bound to another ingest object")
        );
        for _ in 0..MAX_CONFLICTS {
            let reservation = self.http.read(&self.bindings, &key)?;
            let candidate = match &reservation {
                Some(doc) => serde_json::from_value::<Binding>(doc.source["binding"].clone())?,
                None => {
                    if !self.http.write(&self.bindings, &key, &source, None)? {
                        continue;
                    }
                    if self.http.claim(&self.bindings, &id, &source)? {
                        return Ok(());
                    }
                    bail!(crate::codec::Refusal(
                        "receipt already bound to another ingest object"
                    ))
                }
            };
            let candidate_source = json!({"binding":candidate});
            ensure!(
                object_id(&candidate)? == key,
                "invalid stored object reservation"
            );
            if self
                .http
                .claim(&self.bindings, &receipt_id(&candidate)?, &candidate_source)?
            {
                ensure!(
                    candidate_source == source,
                    crate::codec::Refusal("ingest object already bound")
                );
                return Ok(());
            }
            ensure!(
                candidate_source != source,
                crate::codec::Refusal("receipt already bound to another ingest object")
            );
            self.http
                .write(&self.bindings, &key, &source, reservation.as_ref())?;
        }
        bail!("concurrent binding changes exhausted retries")
    }

    pub fn admitted(&mut self, binding: &Binding) -> Result<()> {
        self.verify(Index::Bindings, false)?;
        let source = json!({"binding":binding});
        for id in [object_id(binding)?, receipt_id(binding)?] {
            ensure!(
                self.http
                    .read(&self.bindings, &id)?
                    .is_some_and(|doc| doc.source == source),
                crate::codec::Refusal("binding absent or differs from trusted ingest")
            );
        }
        Ok(())
    }

    pub fn findings(&self, tenant: &str, ids: &[String]) -> Result<Vec<Value>> {
        ensure!(
            !tenant.is_empty()
                && tenant.len() <= 128
                && tenant
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')),
            crate::codec::Refusal("invalid Pipelinr tenant")
        );
        let mut rows = Vec::with_capacity(ids.len());
        for batch in ids.chunks(64) {
            let keys: Vec<_> = batch.iter().map(|id| format!("{tenant}:{id}")).collect();
            let (code, response) = self.http.request(
                Method::POST,
                &self.raw,
                "/_mget",
                Some(&json!({"ids":keys})),
                4 << 20,
            )?;
            let docs = response["docs"]
                .as_array()
                .context("missing Pipelinr custody response")?;
            ensure!(
                code == 200 && docs.len() == batch.len(),
                crate::codec::Refusal("invalid Pipelinr custody response")
            );
            for ((id, key), doc) in batch.iter().zip(keys).zip(docs) {
                ensure!(
                    doc["found"] == true && doc["_index"] == self.raw && doc["_id"] == key,
                    crate::codec::Refusal("Pipelinr finding missing in this tenant")
                );
                let envelope = &doc["_source"];
                ensure!(
                    envelope.as_object().is_some_and(|o| o.len() == 3)
                        && envelope["tenant"] == tenant
                        && envelope["id"] == *id,
                    crate::codec::Refusal("invalid Pipelinr custody envelope")
                );
                rows.push(parse_payload(string(envelope, "/payload")?, tenant, id)?);
            }
        }
        Ok(rows)
    }

    pub fn investigation(
        &mut self,
        scope: &crate::investigation::Scope,
        finding: &str,
        revision: &str,
    ) -> Result<(Value, Value, bool)> {
        self.verify(Index::State, false)?;
        let head_id = format!("head-{finding}");
        let read_head = || -> Result<_> {
            let h = self
                .http
                .read(&self.state, &head_id)?
                .context(crate::codec::Refusal("investigation revision unavailable"))?;
            let a = &h.source["alert"];
            let head_revision = string(a, "/alertr/revision")?;
            crate::investigation::verify(scope, finding, head_revision, a)?;
            Ok(h.source)
        };
        let mut selected = read_head()?;
        let mut current = selected["alert"]["alertr"]["revision"] == revision;
        if !current {
            // Writers durably archive the outgoing head before their compare-and-swap.
            selected = match self
                .http
                .read(&self.state, &format!("revision-{revision}"))?
            {
                Some(archived) => archived.source,
                None => {
                    // A concurrent publication may have just installed the requested head.
                    let head = read_head()?;
                    ensure!(
                        head["alert"]["alertr"]["revision"] == revision,
                        crate::codec::Refusal("investigation revision unavailable")
                    );
                    current = true;
                    head
                }
            };
        }
        Ok((
            selected["alert"].take(),
            selected["validated_with"].take(),
            current,
        ))
    }

    pub fn reserve_consultation(&mut self, call: &str, task: &str) -> Result<bool> {
        self.verify(Index::State, false)?;
        self.http.write(
            &self.state,
            &format!("consultation-{call}"),
            &json!({"generation":0,"validated_with":{"task_sha256":task}}),
            None,
        )
    }

    pub fn settle_consultation(
        &mut self,
        call: &str,
        task: &str,
        capability: &Value,
    ) -> Result<Value> {
        let id = format!("consultation-{call}");
        loop {
            let doc = self
                .http
                .read(&self.state, &id)?
                .context("missing consultation reservation")?;
            ensure!(
                doc.source["validated_with"]["task_sha256"] == task,
                crate::codec::Refusal("consultation identity already bound to different inputs")
            );
            if doc.source["generation"] == 1 {
                return doc
                    .source
                    .get("alert")
                    .cloned()
                    .context("missing consultation result");
            }
            ensure!(
                doc.source["generation"] == 0,
                "invalid consultation reservation"
            );
            let complete = json!({"generation":1,"validated_with":doc.source["validated_with"],"alert":capability});
            if self.http.write(&self.state, &id, &complete, Some(&doc))? {
                return Ok(capability.clone());
            }
        }
    }

    fn handoff(&mut self, receipt: &Value) -> Result<Document> {
        self.verify(Index::State, false)?;
        let id = format!("handoff-{}", job_id(receipt)?);
        let doc = match self.http.read(&self.state, &id)? {
            Some(doc) => doc,
            None => {
                self.http.write(
                    &self.state,
                    &id,
                    &json!({"generation":0,"validated_with":receipt,"binding":{"consultation_journal":1}}),
                    None,
                )?;
                self.http
                    .read(&self.state, &id)?
                    .context("missing reserved handoff")?
            }
        };
        ensure!(
            doc.source["validated_with"] == *receipt,
            crate::codec::Refusal("handoff identity already bound to different inputs")
        );
        ensure!(
            matches!(doc.source["generation"].as_i64(), Some(0..=2)),
            crate::codec::Refusal("invalid handoff state")
        );
        Ok(doc)
    }

    pub fn handoff_predates_journal(&mut self, receipt: &Value) -> Result<bool> {
        Ok(self.handoff(receipt)?.source["binding"]["consultation_journal"] != 1)
    }

    pub fn recover_handoff(
        &mut self,
        receipt: &Value,
        native: &BTreeMap<String, String>,
    ) -> Result<bool> {
        let job = job_id(receipt)?;
        let doc = self.handoff(receipt)?;
        if doc.source["generation"] == 0 {
            return Ok(false);
        }
        if doc.source["generation"] == 1 {
            for finding in native.keys() {
                let plan = self
                    .http
                    .read(&self.state, &format!("plan-{job}-{finding}"))?
                    .context("missing prepared handoff revision")?;
                let item = &plan.source["alert"];
                ensure!(
                    item["event"]["id"] == *finding
                        && item["tenant"] == receipt["tenant"]
                        && item["site"]["id"] == receipt["site_id"],
                    crate::codec::Refusal("invalid prepared handoff identity")
                );
                let previous: Option<&str> = match plan.source.get("previous_revision") {
                    Some(Value::Null) => None,
                    Some(Value::String(value)) => Some(value),
                    _ => bail!("invalid prepared predecessor"),
                };
                self.persist(
                    item,
                    plan.source
                        .get("validated_with")
                        .context("missing prepared validation")?,
                    previous,
                )?;
            }
            let complete = json!({"generation":2,"validated_with":receipt});
            if !self.http.write(
                &self.state,
                &format!("handoff-{job}"),
                &complete,
                Some(&doc),
            )? {
                ensure!(
                    self.handoff(receipt)?.source["generation"] == 2,
                    "handoff completion conflict"
                );
            }
        }
        Ok(true)
    }

    pub fn commit_handoff(
        &mut self,
        receipt: &Value,
        items: &[Value],
        report: &Value,
        previous: &BTreeMap<String, String>,
        native: &BTreeMap<String, String>,
    ) -> Result<()> {
        let doc = self.handoff(receipt)?;
        if doc.source["generation"] == 0 {
            let job = job_id(receipt)?;
            for item in items {
                let id = string(item, "/event/id")?;
                let plan = json!({"alert":item,"validated_with":report,"previous_revision":previous.get(id)});
                self.http
                    .write(&self.state, &format!("plan-{job}-{id}"), &plan, None)?;
            }
            let ready = json!({"generation":1,"validated_with":receipt});
            self.http
                .write(&self.state, &format!("handoff-{job}"), &ready, Some(&doc))?;
        }
        ensure!(
            self.recover_handoff(receipt, native)?,
            crate::codec::Refusal("incomplete handoff preparation")
        );
        Ok(())
    }

    pub fn persist(&mut self, alert: &Value, report: &Value, previous: Option<&str>) -> Result<()> {
        let finding = string(alert, "/event/id")?;
        let revision = string(alert, "/alertr/revision")?;
        let binding = binding_value(alert)?;
        ensure!(
            is_digest(finding)
                && alert["tenant"] == binding.tenant
                && alert["site"]["id"] == binding.site_id
                && alert["event"]["kind"] == "alert"
                && alert["alertr"]["format"] == "alertr.alert/1"
                && alert["ecspect"] == json!({"class":"detection","activity":"alert"}),
            "invalid canonical alert identity or site"
        );
        let mut unsigned = alert.clone();
        unsigned["alertr"]
            .as_object_mut()
            .context("invalid assessment")?
            .remove("revision");
        ensure!(
            sha(&canonical(&unsigned)?) == revision,
            crate::codec::Refusal("alert revision differs from content")
        );
        self.admitted(&binding)?;
        self.verify(Index::State, false)?;
        self.verify(Index::Alerts, false)?;

        let head_id = format!("head-{finding}");
        let mut current = self.select_head(&head_id, alert, report, previous)?;
        for _ in 0..MAX_CONFLICTS {
            let generation = current["generation"]
                .as_i64()
                .context("missing selected head generation")?;
            if self
                .http
                .deliver(&self.alerts, generation, &current["alert"])?
                != Delivery::Stale
            {
                return Ok(());
            }
            current = self
                .http
                .read(&self.state, &head_id)?
                .context("missing selected head")?
                .source;
            ensure!(
                current["generation"]
                    .as_i64()
                    .is_some_and(|n| n > generation),
                "canonical Elasticsearch version exceeds the selected head"
            );
        }
        bail!("concurrent alert delivery exhausted retries")
    }

    fn select_head(
        &self,
        head_id: &str,
        alert: &Value,
        report: &Value,
        previous: Option<&str>,
    ) -> Result<Value> {
        let revision = string(alert, "/alertr/revision")?;
        for _ in 0..MAX_CONFLICTS {
            let head = self.http.read(&self.state, head_id)?;
            if let Some(doc) = &head {
                let latest = &doc.source["alert"];
                ensure!(
                    latest["tenant"] == alert["tenant"]
                        && latest["site"]["id"] == alert["site"]["id"],
                    crate::codec::Refusal("finding belongs to a different tenant or site")
                );
                if latest["alertr"]["revision"] == revision {
                    ensure!(latest == alert, crate::codec::Refusal("revision collision"));
                    return Ok(doc.source.clone());
                }
            }
            if let Some(history) = self
                .http
                .read(&self.state, &format!("revision-{revision}"))?
            {
                ensure!(
                    history.source["alert"] == *alert,
                    crate::codec::Refusal("revision collision")
                );
                return Ok(self
                    .http
                    .read(&self.state, head_id)?
                    .context("archived revision has no head")?
                    .source);
            }
            let expected = head
                .as_ref()
                .map(|d| string(&d.source, "/alert/alertr/revision"))
                .transpose()?;
            ensure!(
                previous == expected,
                crate::codec::Refusal("stale predecessor or site conflict")
            );
            let generation = match (&head, expected) {
                (Some(doc), Some(prior)) => {
                    ensure!(
                        self.http
                            .claim(&self.state, &format!("revision-{prior}"), &doc.source)?,
                        crate::codec::Refusal("archived revision collision")
                    );
                    doc.source["generation"]
                        .as_i64()
                        .filter(|n| *n > 0)
                        .and_then(|n| n.checked_add(1))
                        .context("invalid generation")?
                }
                (None, None) => 1,
                _ => bail!("invalid stored predecessor"),
            };
            let selection = json!({"generation":generation,"previous_revision":previous,"alert":alert,"validated_with":report});
            if self
                .http
                .write(&self.state, head_id, &selection, head.as_ref())?
            {
                return Ok(selection);
            }
        }
        bail!("concurrent alert selection exhausted retries")
    }
}

#[derive(Clone, Copy)]
enum Index {
    Alerts,
    State,
    Bindings,
}

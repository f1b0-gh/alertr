use std::collections::HashSet;

use anyhow::{Context, Result};
use serde_json::{Value, json};

use super::{Binding, Ticket, bm25, field, instant, valid_text};
use crate::codec::{require, sha};
use crate::executor::{Executor, Foundation, ModelProfile};
use crate::store::ConsultationJournal;

const MODEL: &str = "fdtn-ai/Foundation-Sec-1.1-8B-Instruct";
const MODEL_REVISION: &str = "243b27655e01c87cc04fdb88632be7cd9e55ac1f";
const CPU_PROFILE: &[u8] = include_bytes!("../../capabilities/change-ticket/cpu-profile.json");
const PROMPT: &[u8] = include_bytes!("../../capabilities/change-ticket/prompt.txt");

pub(super) fn eligible<'a>(
    tickets: &'a [Ticket],
    binding: &Binding,
    cutoff: i128,
) -> Result<Vec<&'a Ticket>> {
    let mut ids = HashSet::new();
    let mut selected = Vec::new();
    for ticket in tickets {
        if ticket.tenant == binding.tenant
            && ticket.site_id == binding.site_id
            && instant(&ticket.available_at)? <= cutoff
        {
            require(
                selected.len() < 4,
                "supply at most four eligible ticket candidates",
            )?;
            require(ids.insert(&ticket.id), "ambiguous ticket revision")?;
            selected.push(ticket);
        }
    }
    Ok(selected)
}

fn exact_keys(object: &Value, keys: &[&str]) -> bool {
    object
        .as_object()
        .is_some_and(|map| map.len() == keys.len() && keys.iter().all(|&key| map.contains_key(key)))
}

fn nomination(answer: &Value, candidates: &[&Ticket]) -> Result<Option<Value>> {
    require(
        exact_keys(answer, &["ticket", "quote"]),
        "invalid nomination",
    )?;
    if answer["ticket"].is_null() && answer["quote"].is_null() {
        return Ok(None);
    }
    let id = field(answer, "ticket")?;
    let quote = field(answer, "quote")?;
    let ticket = candidates
        .iter()
        .find(|t| t.id == id && t.text.contains(quote))
        .context("unverified candidate or passage")?;
    Ok(Some(
        json!({"id":ticket.id,"revision":ticket.revision,"quote":quote,"text_sha256":sha(ticket.text.as_bytes())}),
    ))
}

fn accept_reply(
    executor: &Foundation,
    cpu_pins: &Value,
    result: &mut Value,
    reply: &Value,
    candidates: &[&Ticket],
) -> Result<&'static str> {
    if exact_keys(reply, &["status"]) {
        match reply["status"].as_str() {
            Some("invalid") => return Ok("invalid"),
            Some("not_dispatched") => return Ok("unavailable"),
            Some("unavailable") if executor.metered() => return Ok("indeterminate"),
            Some("unavailable") => return Ok("unavailable"),
            _ => {}
        }
    }
    let answer = &reply["answer"];
    require(
        exact_keys(reply, &["status", "answer"])
            && reply["status"] == "ok"
            && exact_keys(answer, &["nomination", "execution"]),
        "invalid WASI reply",
    )?;
    let execution = &answer["execution"];
    if executor.profile() == ModelProfile::Cpu {
        require(
            execution == cpu_pins && execution["prompt_sha256"] == sha(PROMPT),
            "invalid CPU execution metadata",
        )?;
    } else {
        require(
            exact_keys(
                execution,
                &[
                    "model",
                    "revision",
                    "device",
                    "gpu",
                    "cuda",
                    "prompt_sha256",
                    "weight_updates",
                ],
            ) && execution["model"] == MODEL
                && execution["revision"] == MODEL_REVISION
                && execution["device"] == "cuda:0"
                && execution["weight_updates"].as_u64() == Some(0)
                && execution["gpu"].as_str().is_some_and(valid_text)
                && execution["cuda"].as_str().is_some_and(valid_text)
                && execution["prompt_sha256"] == result["prompt_sha256"],
            "invalid worker execution metadata",
        )?;
    }
    let suggestion = nomination(&answer["nomination"], candidates)?;
    result["execution"] = execution.clone();
    if let Some(value) = suggestion {
        result["possible_related_change"] = value;
        Ok("suggested")
    } else {
        Ok("abstained")
    }
}

/// Consult an executor with a caller-provided, already eligible ticket set.
/// Production callers select candidates by ingest binding and cutoff in `consolidate`.
pub fn ticket_result(
    executor: Option<&Executor>,
    facts: &Value,
    tickets: &[Ticket],
    timeout: u64,
) -> Result<Value> {
    require(tickets.len() <= 4, "too many ticket candidates")?;
    let candidates: Vec<_> = tickets.iter().collect();
    consult(executor, facts, &candidates, timeout, None)
}

pub(super) fn consult(
    executor: Option<&Executor>,
    facts: &Value,
    candidates: &[&Ticket],
    timeout: u64,
    journal: Option<&mut dyn ConsultationJournal>,
) -> Result<Value> {
    let mut result = json!({"capability":"related_change","status":"disabled"});
    let Some(executor) = executor else {
        return Ok(result);
    };
    if facts.get("service").is_none() || candidates.is_empty() {
        result["status"] = json!("inapplicable");
        return Ok(result);
    }
    let request = serde_json::to_vec(&json!({
        "alert":{"host":field(facts,"host")?,"service":field(facts,"service")?,"executable":field(facts,"executable")?},
        "tickets":candidates.iter().map(|t|json!({"id":t.id,"text":t.text})).collect::<Vec<_>>()
    }))?;
    result["request_sha256"] = json!(sha(&request));
    result["candidates"]=Value::Array(candidates.iter().map(|t|json!({
        "id":t.id,"revision":t.revision,"text_sha256":sha(t.text.as_bytes()),"available_at":t.available_at
    })).collect());
    let Executor::Foundation(executor) = executor else {
        result["provider"] = json!("bm25/1");
        if let Some(value) = nomination(&bm25::rank(facts, candidates)?, candidates)? {
            result["possible_related_change"] = value;
            result["status"] = json!("suggested");
        } else {
            result["status"] = json!("abstained");
        }
        return Ok(result);
    };
    let cpu_pins = if executor.profile() == ModelProfile::Cpu {
        crate::codec::parse(CPU_PROFILE)?
    } else {
        Value::Null
    };
    match executor.profile() {
        ModelProfile::Cuda => {
            result["provider"] = json!(MODEL);
            result["model_revision"] = json!(MODEL_REVISION);
        }
        ModelProfile::Cpu => {
            result["provider"] = cpu_pins["model"].clone();
            result["model_revision"] = cpu_pins["revision"].clone();
            result["profile"] = json!("cpu");
            result["gguf_sha256"] = cpu_pins["gguf_sha256"].clone();
            result["engine_revision"] = cpu_pins["engine_revision"].clone();
        }
    }
    result["prompt_sha256"] = json!(sha(PROMPT));
    result["executor"] = json!({"kind":"wasi-http/0.3","component_sha256":executor.component_sha256(),"runtime_sha256":executor.runtime_sha256()});
    let reservation = if executor.metered() {
        let id = executor
            .consultation_id()
            .context("missing admitted consultation operation")?;
        result["consultation_id"] = json!(id);
        let journal = journal.context("metered consultation requires a durable journal")?;
        let task = executor.task_digest(&result)?;
        if !journal.reserve(id, &task)? || executor.recovery_only() {
            // A prior dispatch may have completed. Both the original and the recovering
            // publisher must use the same winner when settlement races recovery.
            result["status"] = json!("indeterminate");
            return journal.settle(id, &task, &result);
        }
        Some((journal, id, task))
    } else {
        None
    };
    let status = match executor.consult(&request, &result, timeout) {
        Ok(reply) => {
            accept_reply(executor, &cpu_pins, &mut result, &reply, candidates).unwrap_or("invalid")
        }
        Err(error) => error.status(),
    };
    result["status"] = json!(status);
    if let Some((journal, id, task)) = reservation {
        return journal.settle(id, &task, &result);
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::executor::parse_executor;

    #[test]
    fn cpu_pin_set_and_citations_are_verified_on_every_nomination_or_abstention() -> Result<()> {
        let config = json!({"enabled":true,"profile":"cpu","runtime":"/runtime","component":"/guest",
            "runtime_sha256":sha(b"runtime"),"component_sha256":sha(b"guest"),
            "endpoint":"http://localhost/v1/consultations","costr":{"tenant":"t","site":"s","bearer_file":"/token"}});
        let Some(Executor::Foundation(exec)) = parse_executor(&serde_json::to_vec(&config)?)?
        else {
            anyhow::bail!("missing Foundation executor");
        };
        let pins = crate::codec::parse(CPU_PROFILE)?;
        let ticket: Ticket =
            serde_json::from_value(json!({"tenant":"t","site_id":"s","id":"T","revision":"r",
            "text":"verbatim passage", "available_at":"2020-01-01T00:00:00Z"}))?;
        let verify = |metadata: &Value, nomination: Value| {
            accept_reply(
                &exec,
                &pins,
                &mut json!({"prompt_sha256":sha(PROMPT)}),
                &json!({"status":"ok","answer":{"execution":metadata,"nomination":nomination}}),
                &[&ticket],
            )
        };
        let answer = json!({"ticket":"T","quote":"verbatim"});
        let abstain = json!({"ticket":null,"quote":null});
        assert_eq!(verify(&pins, answer.clone())?, "suggested");
        assert_eq!(verify(&pins, abstain.clone())?, "abstained");
        assert!(verify(&pins, json!({"ticket":"T","quote":"wrong"})).is_err());
        assert!(verify(&pins, json!({"ticket":"foreign","quote":"verbatim"})).is_err());
        for key in [
            "model",
            "revision",
            "device",
            "engine",
            "engine_revision",
            "gguf_sha256",
            "prompt_sha256",
            "weight_updates",
            "unexpected",
        ] {
            let mut corrupted = pins.clone();
            corrupted[key] = json!("wrong");
            assert!(verify(&corrupted, answer.clone()).is_err());
            assert!(verify(&corrupted, abstain.clone()).is_err());
        }
        Ok(())
    }
}

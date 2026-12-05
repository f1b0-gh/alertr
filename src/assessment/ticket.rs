use std::collections::HashSet;

use anyhow::{Context, Result};
use serde_json::{Value, json};

use super::{Binding, Ticket, field, instant, valid_text};
use crate::codec::{require, sha};
use crate::executor::Executor;

const MODEL: &str = "fdtn-ai/Foundation-Sec-1.1-8B-Instruct";
const MODEL_REVISION: &str = "243b27655e01c87cc04fdb88632be7cd9e55ac1f";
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

fn accept_reply(result: &mut Value, reply: &Value, candidates: &[&Ticket]) -> Result<&'static str> {
    if exact_keys(reply, &["status"]) {
        match reply["status"].as_str() {
            Some("invalid") => return Ok("invalid"),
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
    let suggestion = nomination(&answer["nomination"], candidates)?;
    result["execution"] = json!({
        "model": MODEL, "revision": MODEL_REVISION, "device": "cuda:0",
        "gpu": execution["gpu"], "cuda": execution["cuda"],
        "prompt_sha256": result["prompt_sha256"], "weight_updates": 0
    });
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
    consult(executor, facts, &candidates, timeout)
}

pub(super) fn consult(
    executor: Option<&Executor>,
    facts: &Value,
    candidates: &[&Ticket],
    timeout: u64,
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
    result["provider"] = json!(MODEL);
    result["model_revision"] = json!(MODEL_REVISION);
    result["prompt_sha256"] = json!(sha(PROMPT));
    result["request_sha256"] = json!(sha(&request));
    result["candidates"]=Value::Array(candidates.iter().map(|t|json!({
        "id":t.id,"revision":t.revision,"text_sha256":sha(t.text.as_bytes()),"available_at":t.available_at
    })).collect());
    result["executor"] = json!({"kind":"wasi-http/0.3","component_sha256":executor.component_sha256(),"runtime_sha256":executor.runtime_sha256()});
    if let Some(id) = executor.consultation_id() {
        result["consultation_id"] = json!(id);
    }
    let status = match executor.consult(&request, &result, timeout) {
        Ok(reply) => accept_reply(&mut result, &reply, candidates).unwrap_or("invalid"),
        Err(crate::executor::Failure::Conflict) => {
            return Err(crate::codec::Refusal(
                "consultation identity already bound to different inputs",
            )
            .into());
        }
        Err(error) => error.status(),
    };
    result["status"] = json!(status);
    Ok(result)
}

//! BM25 over the already scoped ticket slate. Scores use only observed event terms.
use std::collections::{BTreeMap, BTreeSet};

use anyhow::Result;
use serde_json::{Value, json};

use super::{Ticket, field};

const K1: f64 = 1.2;
const B: f64 = 0.75;
const MIN_SCORE: f64 = 0.5;
const MIN_GAP: f64 = 0.25;

fn tokens(text: &str) -> impl Iterator<Item = String> + '_ {
    text.split(|c: char| !c.is_alphanumeric())
        .filter(|s| !s.is_empty())
        .map(str::to_lowercase)
}

// Keep byte offsets into the original UTF-8. Split long lines at word boundaries.
fn passages(text: &str) -> impl Iterator<Item = &str> {
    text.lines().flat_map(|mut rest| {
        std::iter::from_fn(move || {
            rest = rest.trim_start();
            if rest.is_empty() {
                return None;
            }
            let end = rest.char_indices().nth(512).map_or(rest.len(), |(end, _)| {
                rest[..end]
                    .rfind(char::is_whitespace)
                    .filter(|n| *n > 0)
                    .unwrap_or(end)
            });
            let (part, tail) = rest.split_at(end);
            rest = tail;
            Some(part.trim_end())
        })
    })
}

pub(super) fn rank(facts: &Value, candidates: &[&Ticket]) -> Result<Value> {
    let query: BTreeSet<_> = ["host", "service", "executable"]
        .into_iter()
        .map(|name| field(facts, name))
        .collect::<Result<Vec<_>>>()?
        .into_iter()
        .flat_map(tokens)
        .collect();
    let docs: Vec<_> = candidates
        .iter()
        .map(|t| {
            let mut counts = BTreeMap::new();
            let mut len = 0;
            for term in tokens(&t.text) {
                len += 1;
                *counts.entry(term).or_insert(0usize) += 1;
            }
            (len, counts)
        })
        .collect();
    let n = docs.len() as f64;
    let avg = docs.iter().map(|(len, _)| len).sum::<usize>() as f64 / n;
    let abstain = json!({"ticket":null,"quote":null});
    if avg == 0.0 {
        return Ok(abstain);
    }
    let idf: BTreeMap<_, _> = query
        .into_iter()
        .map(|term| {
            let df = docs
                .iter()
                .filter(|(_, counts)| counts.contains_key(&term))
                .count() as f64;
            (term, ((n - df + 0.5) / (df + 0.5)).ln_1p())
        })
        .collect();
    let mut ranked: Vec<_> = docs
        .iter()
        .zip(candidates)
        .map(|((len, counts), ticket)| {
            let norm = K1 * (1.0 - B + B * *len as f64 / avg);
            let score: f64 = idf
                .iter()
                .map(|(term, weight)| {
                    let tf = counts.get(term).copied().unwrap_or(0) as f64;
                    weight * tf * (K1 + 1.0) / (tf + norm)
                })
                .sum();
            (score, ticket)
        })
        .collect();
    ranked.sort_by(|a, b| b.0.total_cmp(&a.0));
    let (top, ticket) = ranked[0];
    if top < MIN_SCORE || top - ranked.get(1).map_or(0.0, |next| next.0) < MIN_GAP {
        return Ok(abstain);
    }
    let mut best = (0.0, "");
    for passage in passages(&ticket.text) {
        let terms: BTreeSet<_> = tokens(passage).collect();
        let score = terms.iter().filter_map(|term| idf.get(term)).sum();
        if score > best.0 {
            best = (score, passage)
        }
    }
    if best.1.is_empty() {
        return Ok(abstain);
    }
    Ok(json!({"ticket":ticket.id,"quote":best.1}))
}

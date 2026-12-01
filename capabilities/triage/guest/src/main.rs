//! Finite reference triage policy. Tool execution belongs to the accepting host.
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};

const MAX_INPUT: u64 = 64 * 1024;

#[derive(Debug, thiserror::Error)]
enum Error {
    #[error("invalid triage input")]
    Contract,
    #[error("triage I/O failed")]
    Io(#[from] std::io::Error),
    #[error("triage JSON failed")]
    Json(#[from] serde_json::Error),
}

#[derive(Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Status {
    Pending,
    Scored,
    Unavailable,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Step {
    format: String,
    request_sha256: String,
    candidate_ids: Vec<String>,
    advice_status: Status,
    advice_result_sha256: Option<String>,
}

#[derive(Debug, Serialize, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Action {
    RequestAdvice,
    Complete,
}

#[derive(Serialize)]
struct Proposal {
    format: &'static str,
    request_sha256: String,
    candidate_ids: Vec<String>,
    action: Action,
}

fn digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn propose(step: Step) -> Result<Proposal, Error> {
    if step.format != "detectr.triage-step/1"
        || !digest(&step.request_sha256)
        || step.candidate_ids.len() > 128
        || step.candidate_ids.iter().any(|id| !digest(id))
        || step
            .candidate_ids
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            != step.candidate_ids.len()
        || match (&step.advice_status, &step.advice_result_sha256) {
            (Status::Pending, None) => false,
            (Status::Scored | Status::Unavailable, Some(pin)) => !digest(pin),
            _ => true,
        }
    {
        return Err(Error::Contract);
    }
    let action = if step.advice_status == Status::Pending && !step.candidate_ids.is_empty() {
        Action::RequestAdvice
    } else {
        Action::Complete
    };
    Ok(Proposal {
        format: "detectr.triage-proposal/1",
        request_sha256: step.request_sha256,
        candidate_ids: step.candidate_ids,
        action,
    })
}

fn run() -> Result<(), Error> {
    let mut bytes = Vec::new();
    std::io::stdin()
        .take(MAX_INPUT + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_INPUT {
        return Err(Error::Contract);
    }
    let proposal = propose(serde_json::from_slice(&bytes)?)?;
    let bytes = serde_json::to_vec(&proposal)?;
    std::io::stdout().lock().write_all(&bytes)?;
    Ok(())
}

fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn step(status: Status, candidates: usize) -> Step {
        Step {
            format: "detectr.triage-step/1".into(),
            request_sha256: "a".repeat(64),
            candidate_ids: (0..candidates).map(|n| format!("{n:064x}")).collect(),
            advice_result_sha256: if status == Status::Pending {
                None
            } else {
                Some("b".repeat(64))
            },
            advice_status: status,
        }
    }

    #[test]
    fn finite_consultation_preserves_all_candidates() -> Result<(), Error> {
        let result = propose(step(Status::Pending, 128))?;
        assert_eq!(result.action, Action::RequestAdvice);
        assert_eq!(result.candidate_ids.len(), 128);
        for status in [Status::Scored, Status::Unavailable] {
            let result = propose(step(status, 128))?;
            assert_eq!(result.action, Action::Complete);
            assert_eq!(result.candidate_ids.len(), 128);
        }
        assert_eq!(propose(step(Status::Pending, 0))?.action, Action::Complete);
        Ok(())
    }

    #[test]
    fn rejects_invalid_identity_bounds_and_state() {
        assert!(propose(step(Status::Pending, 129)).is_err());
        let mut duplicate = step(Status::Pending, 2);
        duplicate.candidate_ids[1] = duplicate.candidate_ids[0].clone();
        assert!(propose(duplicate).is_err());
        let mut invalid = step(Status::Scored, 1);
        invalid.advice_result_sha256 = None;
        assert!(propose(invalid).is_err());
    }
}

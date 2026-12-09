use anyhow::{Context, Result};
use clap::Args;
use serde::de::DeserializeOwned;
use serde_json::{Value, json, value::RawValue};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

use crate::{
    assessment::{
        Binding, Finding, GuardedDecisions, MAX_FINDINGS, Ticket, consolidate_in, instant,
        prepare_matches, verified_records,
    },
    catalogue,
    codec::{canonical, is_digest, parse, read, require, sha},
    executor::parse_executor,
    store::Store,
};

pub const INPUT_LIMIT: usize = 16 << 20;
const MAX_OBJECT: usize = 8192;
const MAX_ARRAY: usize = MAX_FINDINGS * (MAX_OBJECT + 1) + 2;

#[derive(Args)]
pub struct Process {
    #[arg(long)]
    pub workflow_handoff: bool,
    #[arg(long)]
    pub handoff_id: Option<String>,
    #[arg(long)]
    pub binding: PathBuf,
    #[arg(long)]
    pub match_receipt: PathBuf,
    #[arg(long)]
    pub raw_receipt: PathBuf,
    #[arg(long)]
    pub raw: PathBuf,
    #[arg(
        long,
        required_unless_present = "pipelinr_findings",
        conflicts_with = "pipelinr_findings"
    )]
    pub findings: Option<PathBuf>,
    #[arg(long, required_unless_present = "findings")]
    pub pipelinr_findings: Option<PathBuf>,
    #[arg(long,requires_all=["catalogue","scratch"])]
    pub ecspect: Option<PathBuf>,
    #[arg(long, requires = "ecspect")]
    pub catalogue: Option<PathBuf>,
    #[arg(long, requires = "ecspect")]
    pub scratch: Option<PathBuf>,
    #[arg(long)]
    pub cutoff: String,
    #[arg(long)]
    pub tickets: Option<PathBuf>,
    /// Bundle of single-occurrence Detectr decisions admitted by the workflow.
    #[arg(long, requires = "guarded_decisions_sha256")]
    pub guarded_decisions: Option<PathBuf>,
    /// Expected digest of the complete bundle from the trusted admission record.
    #[arg(long, requires = "guarded_decisions")]
    pub guarded_decisions_sha256: Option<String>,
    #[arg(long)]
    pub foundation_executor: Option<PathBuf>,
    /// Private intent file for a standalone metered operation. Reuse this path on recovery.
    #[arg(
        long,
        requires = "foundation_executor",
        conflicts_with = "workflow_handoff"
    )]
    pub consultation_operation: Option<PathBuf>,
    /// Total wall-clock seconds available for optional Foundation calls across this batch.
    #[arg(long, requires="foundation_executor",value_parser=clap::value_parser!(u64).range(1..))]
    pub consultation_budget: Option<u64>,
    /// Ordinal selected by the operator for an explicitly authorized attempt.
    #[arg(long, requires="foundation_executor",value_parser=clap::value_parser!(u32).range(1..))]
    pub consultation_attempt: Option<u32>,
    #[arg(long,default_value_t=180,value_parser=clap::value_parser!(u64).range(1..=1800))]
    pub timeout: u64,
    #[arg(long,default_value_t=3600,value_parser=clap::value_parser!(u64).range(1..=3600))]
    pub validation_timeout: u64,
    #[arg(long)]
    pub predecessors: Option<PathBuf>,
}
impl Process {
    pub fn validate(&self, legacy: bool) -> Result<()> {
        if self.workflow_handoff {
            instant(&self.cutoff)?;
            require(
                !legacy && self.findings.is_some(),
                "workflow handoff requires findings and a deployment destination",
            )?;
            require(
                self.handoff_id.as_deref().is_some_and(is_digest),
                "invalid workflow handoff ID",
            )?;
        } else {
            require(
                self.handoff_id.is_none(),
                "handoff ID requires a workflow handoff",
            )?;
        }
        Ok(())
    }
}
fn whitespace(input: &[u8]) -> &[u8] {
    let n = input
        .iter()
        .take_while(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
        .count();
    &input[n..]
}

/// Return exact UTF-8 object slices for Lookout's payload digests, including field order and escapes.
pub fn native_objects(data: &[u8]) -> Result<Vec<(Value, &str)>> {
    require(data.len() <= MAX_ARRAY, "oversized finding array")?;
    let mut tail = whitespace(
        whitespace(data)
            .strip_prefix(b"[")
            .context("expected a finding array")?,
    );
    let mut result = Vec::new();
    if let Some(after) = tail.strip_prefix(b"]") {
        require(
            whitespace(after).is_empty(),
            "unexpected data after finding array",
        )?;
        return Ok(result);
    }
    loop {
        require(
            tail.starts_with(b"{") && result.len() < MAX_FINDINGS,
            "invalid or oversized finding batch",
        )?;
        let window = &tail[..tail.len().min(MAX_OBJECT)];
        let mut stream = serde_json::Deserializer::from_slice(window).into_iter::<&RawValue>();
        let raw = stream.next().context("missing finding object")??.get();
        result.push((parse(raw.as_bytes())?, raw));
        tail = whitespace(&tail[raw.len()..]);
        if let Some(after) = tail.strip_prefix(b"]") {
            require(
                whitespace(after).is_empty(),
                "unexpected data after finding array",
            )?;
            break;
        }
        tail = whitespace(
            tail.strip_prefix(b",")
                .context("expected a finding separator")?,
        );
    }
    Ok(result)
}
fn parse_as<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    Ok(serde_json::from_value(parse(bytes)?)?)
}
fn optional(path: Option<&Path>, limit: usize) -> Result<Option<Vec<u8>>> {
    path.map(|p| read(p, limit)).transpose()
}

#[derive(Debug, PartialEq, Eq)]
enum IntentVersion {
    Legacy,
    Journaled,
}

fn standalone_operation(path: &Path, inputs: &str) -> Result<(String, IntentVersion)> {
    use std::{
        fs::File,
        io::{Read, Write},
    };
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut random = [0u8; 32];
    File::open("/dev/urandom")?.read_exact(&mut random)?;
    let id = hex::encode(random);
    let intent = json!({"format":"alertr.consultation-operation/2","operation_id":id,"inputs_sha256":inputs});
    let mut staged = tempfile::NamedTempFile::new_in(dir)?;
    staged.write_all(&canonical(&intent)?)?;
    staged.as_file().sync_all()?;
    match staged.persist_noclobber(path) {
        Ok(_) => {}
        Err(e) if e.error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e.error.into()),
    }
    File::open(dir)?.sync_all()?;
    let saved = parse(&crate::store::trusted_file(path, 4096)?)?;
    let version = match saved["format"].as_str() {
        Some("alertr.consultation-operation/1") => IntentVersion::Legacy,
        Some("alertr.consultation-operation/2") => IntentVersion::Journaled,
        _ => anyhow::bail!("invalid consultation operation format"),
    };
    require(
        saved["inputs_sha256"] == inputs,
        "consultation operation bound to different inputs",
    )?;
    let id = saved["operation_id"]
        .as_str()
        .filter(|s| is_digest(s))
        .context("invalid consultation identity")?;
    Ok((id.into(), version))
}

pub fn process(store: &mut Store, args: &Process) -> Result<Vec<Value>> {
    let binding_bytes = read(&args.binding, INPUT_LIMIT)?;
    let binding: Binding = parse_as(&binding_bytes)?;
    store.admitted(&binding)?;
    let mut native = BTreeMap::new();
    let mut digest = None;
    let findings: Vec<Finding> = if let Some(path) = &args.findings {
        if args.workflow_handoff {
            let bytes = read(path, MAX_ARRAY)?;
            digest = Some(sha(&bytes));
            let mut rows = Vec::new();
            for (value, raw) in native_objects(&bytes)? {
                let finding: Finding = serde_json::from_value(value)?;
                require(
                    native
                        .insert(finding.publication_id.clone(), raw.to_owned())
                        .is_none(),
                    "duplicate finding",
                )?;
                rows.push(finding);
            }
            rows
        } else {
            parse_as(&read(path, INPUT_LIMIT)?)?
        }
    } else {
        let path = args
            .pipelinr_findings
            .as_ref()
            .context("missing finding source")?;
        let ids: Vec<String> = parse_as(&read(path, INPUT_LIMIT)?)?;
        require(
            ids.len() <= MAX_FINDINGS
                && ids.iter().all(|id| is_digest(id))
                && ids.iter().collect::<BTreeSet<_>>().len() == ids.len(),
            "invalid Pipelinr finding IDs",
        )?;
        store
            .findings(&binding.tenant, &ids)?
            .into_iter()
            .map(serde_json::from_value)
            .collect::<serde_json::Result<_>>()?
    };
    let ids: BTreeSet<_> = findings.iter().map(|f| &f.publication_id).collect();
    require(
        findings.len() <= MAX_FINDINGS && ids.len() == findings.len(),
        "duplicate finding or batch limit exceeded",
    )?;
    let guarded = match (&args.guarded_decisions, &args.guarded_decisions_sha256) {
        (None, None) => None,
        (Some(path), Some(pin)) => {
            let bundle = GuardedDecisions::admit(&read(path, INPUT_LIMIT)?, pin)?;
            bundle.check_batch(&binding, &ids)?;
            Some(bundle)
        }
        _ => anyhow::bail!("guarded decisions require a file and an admitted digest"),
    };
    let matches = prepare_matches(&read(&args.match_receipt, INPUT_LIMIT)?)?;
    require(
        findings.len() == matches.len(),
        "incomplete Detectr finding batch",
    )?;
    let raw_receipt = read(&args.raw_receipt, INPUT_LIMIT)?;
    let raw = read(&args.raw, INPUT_LIMIT)?;
    let records = verified_records(&binding, &parse(&raw_receipt)?, &raw)?;
    let executor_bytes = optional(args.foundation_executor.as_deref(), 8192)?;
    let mut executor = executor_bytes
        .as_deref()
        .map(parse_executor)
        .transpose()?
        .flatten();
    let ticket_bytes = if executor.is_some() || args.workflow_handoff {
        optional(args.tickets.as_deref(), INPUT_LIMIT)?
    } else {
        None
    };
    let tickets: Vec<Ticket> = match (&executor, &ticket_bytes) {
        (Some(_), Some(data)) => parse_as(data)?,
        _ => Vec::new(),
    };
    let pred_data = optional(args.predecessors.as_deref(), INPUT_LIMIT)?;
    let previous: BTreeMap<String, String> = pred_data
        .as_deref()
        .map(parse_as)
        .transpose()?
        .unwrap_or_default();
    require(
        previous
            .iter()
            .all(|(id, rev)| ids.contains(id) && is_digest(rev)),
        "invalid predecessor identity or revision",
    )?;
    let metered = executor.as_ref().is_some_and(|e| e.is_metered());
    require(
        metered || (args.consultation_operation.is_none() && args.consultation_attempt.is_none()),
        "consultation options require a metered executor",
    )?;
    let mut operation = if metered {
        let mut inputs = json!({"binding":sha(&binding_bytes),"findings":sha(&canonical(&serde_json::to_value(&findings)?)?),
            "raw":sha(&raw),"raw_receipt":sha(&raw_receipt),"match_receipt":matches.digest,"cutoff":args.cutoff,
            "tickets":ticket_bytes.as_deref().map(sha),"executor":executor_bytes.as_deref().map(sha),
            "guarded_decisions":args.guarded_decisions_sha256,"predecessors":pred_data.as_deref().map(sha)});
        if let Some(budget) = args.consultation_budget {
            inputs["consultation_budget"] = json!(budget);
        }
        let inputs = sha(&canonical(&inputs)?);
        let (id, version) = match &args.handoff_id {
            Some(id) => (id.clone(), IntentVersion::Journaled),
            None => standalone_operation(
                args.consultation_operation
                    .as_deref()
                    .context("standalone metering requires --consultation-operation")?,
                &inputs,
            )?,
        };
        Some((id, inputs, version))
    } else {
        None
    };
    let receipt = if let Some(job) = &args.handoff_id {
        let ack = json!({"format":"alertr.workflow-ack/1","handoff_id":job,"findings_sha256":digest,"committed":findings.len()});
        let mut inputs = json!({"binding":sha(&binding_bytes),"cutoff":args.cutoff,"match_receipt":matches.digest,
            "raw":sha(&raw),"raw_receipt":sha(&raw_receipt),"executor":executor_bytes.as_deref().map(sha),
            "tickets":ticket_bytes.as_deref().map(sha),"predecessors":pred_data.as_deref().map(sha),
            "ecspect":args.ecspect,"catalogue":args.catalogue,"timeout":args.timeout,"validation_timeout":args.validation_timeout});
        if let Some(budget) = args.consultation_budget {
            inputs["consultation_budget"] = json!(budget);
        }
        if let Some(attempt) = args.consultation_attempt {
            inputs["consultation_attempt"] = json!(attempt);
        }
        // Jobs submitted before the optional handoff keep their original replay identity.
        if let Some(pin) = &args.guarded_decisions_sha256 {
            inputs["guarded_decisions_sha256"] = json!(pin);
        }
        let receipt = json!({"tenant":binding.tenant,"site_id":binding.site_id,"inputs_sha256":sha(&canonical(&inputs)?),"ack":ack});
        if store.recover_handoff(&receipt, &native)? {
            return Ok(vec![ack]);
        }
        if let Some((_, _, version)) = &mut operation
            && store.handoff_predates_journal(&receipt)?
        {
            *version = IntentVersion::Legacy;
        }
        Some(receipt)
    } else {
        None
    };
    if let Some(seconds) = args.consultation_budget {
        executor
            .as_mut()
            .context("consultation budget requires an enabled Foundation executor")?
            .start_budget(seconds)?;
    }
    let mut items = findings
        .iter()
        .map(|f| {
            let admitted = operation
                .as_ref()
                .map(|(op, inputs, version)| {
                    let mut admitted = executor
                        .as_ref()
                        .context("missing metered executor")?
                        .for_operation(
                            &binding.tenant,
                            &binding.site_id,
                            op,
                            &f.publication_id,
                            inputs,
                            &args.cutoff,
                            args.consultation_attempt.unwrap_or(1),
                        )?;
                    if *version == IntentVersion::Legacy && args.consultation_attempt.is_none() {
                        admitted.recover_only();
                    }
                    Ok::<_, anyhow::Error>(admitted)
                })
                .transpose()?;
            let mut alert = consolidate_in(
                f,
                &binding,
                &records,
                &matches,
                &args.cutoff,
                &tickets,
                admitted.as_ref().or(executor.as_ref()),
                args.timeout,
                Some(store),
            )?;
            if let Some(bundle) = guarded
                .as_ref()
                .filter(|bundle| bundle.contains(&f.publication_id))
            {
                bundle.attach(&mut alert)?;
            }
            Ok(alert)
        })
        .collect::<Result<Vec<_>>>()?;
    let report = match (&args.ecspect, &args.catalogue, &args.scratch) {
        (Some(bin), Some(cat), Some(scratch)) if !items.is_empty() => {
            json!({"scope":"complete-alert","native_catalogue_checked":true,"native":catalogue::validate(bin,cat,scratch,&items,args.validation_timeout)?})
        }
        _ => json!({"scope":"detectr-v1-source-and-custody","native_catalogue_checked":false}),
    };
    let positions: BTreeMap<_, _> = findings
        .iter()
        .enumerate()
        .map(|(i, f)| (f.publication_id.as_str(), i))
        .collect();
    items.sort_by(|a, b| a["event"]["id"].as_str().cmp(&b["event"]["id"].as_str()));
    if let Some(receipt) = receipt {
        store.commit_handoff(&receipt, &items, &report, &previous, &native)?;
        Ok(vec![receipt["ack"].clone()])
    } else {
        store.persist_batch(&items, &report, &previous)?;
        items.sort_by_key(|v| v["event"]["id"].as_str().and_then(|id| positions.get(id)));
        Ok(items)
    }
}

#[cfg(test)]
mod consultation_tests {
    use super::*;
    #[test]
    fn pre_journal_standalone_intent_is_recognized_on_recovery() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("operation");
        let inputs = sha(b"legacy");
        let legacy = json!({"format":"alertr.consultation-operation/1","operation_id":sha(b"id"),"inputs_sha256":inputs});
        std::fs::write(&path, canonical(&legacy)?)?;
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        let recovered = standalone_operation(&path, &inputs)?;
        assert_eq!(recovered, (sha(b"id"), IntentVersion::Legacy));
        Ok(())
    }
    #[test]
    fn standalone_operation_is_durable_and_refuses_substitution() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("operation");
        let inputs = sha(b"original");
        let ids = std::thread::scope(|s| -> Result<_> {
            let first = s.spawn(|| standalone_operation(&path, &inputs));
            let second = s.spawn(|| standalone_operation(&path, &inputs));
            Ok([
                first
                    .join()
                    .map_err(|_| anyhow::anyhow!("first operation panicked"))?,
                second
                    .join()
                    .map_err(|_| anyhow::anyhow!("second operation panicked"))?,
            ])
        });
        let [first, second] = ids?;
        assert_eq!(first?, second?);
        assert!(standalone_operation(&path, &sha(b"substituted")).is_err());
        Ok(())
    }
}

use super::*;
use std::collections::{BTreeMap, BTreeSet};

pub(super) fn stages(
    state: &Path,
    artifacts: &Path,
    inputs: &Value,
    stdout: &[u8],
    rejected: bool,
) -> Result<()> {
    for sub in ["objects", "staging"] {
        ensure!(
            fs::read_dir(state.join(sub))?.next().is_none(),
            "retained component data"
        );
    }
    ensure!(
        fs::read(state.join("lock"))?.is_empty(),
        "unexpected lock contents"
    );
    let records = fs::read_dir(state)?
        .map(|e| {
            e?.file_name()
                .into_string()
                .map_err(|_| anyhow::anyhow!("invalid journal filename"))
        })
        .collect::<Result<BTreeSet<String>>>()?;
    let admission = load(state.join("admission.json"))?;
    let id = string(&admission["handoff_id"])?;
    ensure!(
        alertr::codec::is_digest(id)
            && admission == json!({"format": "pipelinr.detectr-alertr/1", "handoff_id": id}),
        "invalid admission record"
    );
    let mut names: BTreeSet<_> = [
        "objects",
        "staging",
        "lock",
        "admission.json",
        "match.json",
        "publications.json",
    ]
    .map(String::from)
    .into();
    for (stage, file) in [
        ("match.json", "match-receipt.json"),
        ("publications.json", "findings.json"),
    ] {
        let digest = hash(artifacts.join(id).join(file))?;
        ensure!(
            inputs[file] == digest && load(state.join(stage))? == json!({"sha256": digest}),
            "native stage {file} differs from Scenar fixture"
        );
    }
    if rejected {
        ensure!(stdout.is_empty(), "refused workflow emitted output");
    } else {
        ensure!(
            load(state.join("dispatch.json"))?
                == json!({
                    "format": "alertr.workflow-ack/1",
                    "handoff_id": id,
                    "findings_sha256": inputs["findings.json"],
                    "committed": 2
                }),
            "invalid terminal acknowledgement"
        );
        ensure!(
            parse(stdout)?
                == json!({
                    "format": "pipelinr.detectr-alertr/1",
                    "handoff_id": id,
                    "committed": 2,
                    "match_receipt_sha256": inputs["match-receipt.json"],
                    "findings_sha256": inputs["findings.json"]
                }),
            "unexpected workflow stdout"
        );
        names.insert("dispatch.json".into());
    }
    ensure!(records == names, "unexpected workflow journal entries");
    Ok(())
}
fn execs(text: &str, program: &str) -> bool {
    let exec = format!("execve(\"{program}\",");
    let execat = format!(", \"{program}\",");
    text.lines()
        .any(|l| l.starts_with(&exec) || (l.starts_with("execveat(") && l.contains(&execat)))
}
fn group(tid: u32, parent: &BTreeMap<u32, u32>) -> Result<u32> {
    let mut process = tid;
    for _ in 0..=parent.len() {
        match parent.get(&process) {
            None => return Ok(process),
            Some(p) => process = *p,
        }
    }
    anyhow::bail!("cyclic thread ancestry in syscall trace")
}
pub(super) fn verify(dir: &Path, runtime: &Value, pipelinr: &Path, port: u16) -> Result<Value> {
    let mut traces = BTreeMap::new();
    let mut parent = BTreeMap::new();
    for file in fs::read_dir(dir)? {
        let path = file?.path();
        let Some(pid) = path
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(|n| n.strip_prefix("first.trace."))
        else {
            continue;
        };
        let pid = pid.parse::<u32>()?;
        let text = fs::read_to_string(path)?;
        for line in text
            .lines()
            .filter(|l| l.starts_with("clone") && l.contains("CLONE_THREAD"))
        {
            if let Some(tid) = line
                .rsplit_once(" = ")
                .and_then(|(_, n)| n.parse::<u32>().ok())
            {
                parent.insert(tid, pid);
            }
        }
        traces.insert(pid, text);
    }
    // reqwest may issue connect from an Alertr runtime thread. Assign thread
    // traces using clone flags; a forked or exec'd child remains a separate process.
    let mut groups = BTreeMap::<u32, String>::new();
    for (pid, text) in traces {
        let out = groups.entry(group(pid, &parent)?).or_default();
        out.push_str(&text);
        out.push('\n');
    }
    let launched = |program: &str| -> Result<u32> {
        let mut matches = groups
            .iter()
            .filter(|(_, t)| execs(t, program))
            .map(|(pid, _)| *pid);
        let id = matches
            .next()
            .context("missing executable in syscall trace")?;
        ensure!(
            matches.next().is_none(),
            "executable launched in multiple processes"
        );
        Ok(id)
    };
    let pipeline = launched(pipelinr.to_str().context("invalid Pipelinr path")?)?;
    let dispatch = launched(string(&runtime["dispatch"])?)?;
    ensure!(
        pipeline != dispatch,
        "Pipelinr and Alertr process identities overlap"
    );
    let dest = format!("\"{}\"", string(&runtime["destination"])?);
    let opens = |trace: &str| {
        trace
            .lines()
            .any(|l| l.starts_with("open") && l.contains(&dest))
    };
    let endpoint = format!("htons({port})");
    let parent = groups.get(&pipeline).context("missing Pipelinr trace")?;
    let child = groups.get(&dispatch).context("missing dispatch trace")?;
    ensure!(
        !opens(parent) && !parent.contains("connect("),
        "Pipelinr contacted a store"
    );
    ensure!(
        opens(child) && child.contains(&endpoint),
        "missing Alertr destination access"
    );
    ensure!(
        groups
            .iter()
            .all(|(p, t)| *p == dispatch || (!opens(t) && !t.contains(&endpoint))),
        "another process accessed the destination"
    );
    let detectr = string(&runtime["detectr"])?;
    for arg in ["match", "finding-publications"] {
        ensure!(
            groups.values().any(|t| t
                .lines()
                .any(|l| execs(l, detectr) && l.contains(&format!("\"{arg}\"")))),
            "missing native Detectr {arg}"
        );
    }
    Ok(json!({
        "pipelinr_connect_syscalls": parent.matches("connect(").count(),
        "alertr_destination_connect_syscalls": child.matches(&endpoint).count(),
        "processes_opening_destination": groups.values().filter(|t|opens(t)).count(),
        "processes_connecting_to_destination": groups.values().filter(|t|t.contains(&endpoint)).count()
    }))
}

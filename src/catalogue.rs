use std::{
    fs,
    io::Write,
    os::unix::process::CommandExt,
    path::Path,
    process::{Command, Stdio},
    time::Duration,
};

use crate::codec::{parse, require};
use anyhow::{Context, Result};
use rustix::{
    fs::{CWD, RenameFlags, renameat_with},
    process::{Pid, Signal, kill_process_group},
};
use serde_json::Value;
use tokio::io::AsyncReadExt;

const DATASET: &str = "datasets/detect/native_matches";
const NAME: &str = "detectr.matches";
const SELECTION: &str = "sigma_match";
const DATASET_SHA: &str = "2c62cf0a7a3b9000944736ecf870da5c5f809f9ee932bcba974c746beabd477f";

fn output(mut command: Command, timeout: u64, limit: usize) -> Result<Vec<u8>> {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .process_group(0);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(async {
        let mut child = tokio::process::Command::from(command)
            .kill_on_drop(true)
            .spawn()?;
        let pid = child
            .id()
            .and_then(|id| i32::try_from(id).ok())
            .and_then(Pid::from_raw)
            .context("missing process identity")?;
        let mut stdout = child
            .stdout
            .take()
            .context("missing ECSpect stdout")?
            .take(u64::try_from(limit)? + 1);
        let work = async {
            let mut data = Vec::new();
            stdout.read_to_end(&mut data).await?;
            require(data.len() <= limit, "oversized ECSpect output")?;
            let status = child.wait().await?;
            Ok::<_, anyhow::Error>((data, status))
        };
        let result = tokio::time::timeout(Duration::from_secs(timeout), work).await;
        let error = match result {
            Ok(Ok((data, status))) => {
                require(status.success(), "ECSpect refused the input")?;
                return Ok(data);
            }
            Ok(Err(error)) => error,
            Err(error) => anyhow::Error::new(error).context("ECSpect deadline exceeded"),
        };
        let _signal_result = kill_process_group(pid, Signal::KILL);
        child.wait().await?;
        Err(error)
    })
}

fn copy_area(source: &Path, target: &Path) -> Result<()> {
    fs::create_dir_all(target)?;
    for item in fs::read_dir(source)? {
        let item = item?;
        let dest = target.join(item.file_name());
        let kind = item.file_type()?;
        if kind.is_dir() {
            copy_area(&item.path(), &dest)?;
        } else {
            require(kind.is_file(), "unsupported catalogue input file")?;
            fs::copy(item.path(), dest)?;
        }
    }
    Ok(())
}

pub fn stage(source: &Path, target: &Path, binary: &Path) -> Result<()> {
    let mut command = Command::new(binary);
    command
        .arg("inspect")
        .arg(source.join("catalogue/manifest.ncl"));
    let manifest = parse(&output(command, 180, 16 << 20)?)?;
    let entries = manifest["entries"]
        .as_array()
        .context("missing catalogue entries")?;
    let release = serde_json::json!({"id":"release","kind":"release","module":"release/main.ncl"});
    require(
        manifest["format_version"] == 1
            && manifest["ecs_version"] == "9.5.0"
            && entries
                .iter()
                .filter(|v| v["id"] == "release")
                .eq([&release])
            && !entries.iter().any(|v| v["id"] == DATASET),
        "incompatible catalogue",
    )?;
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let resolved_parent = parent.canonicalize()?;
    require(
        !target.try_exists()?,
        "catalogue destination already exists",
    )?;
    let staging = tempfile::tempdir_in(parent)?;
    for area in [
        "catalogue",
        "reference",
        "correspondences",
        "crates/ecspect-core/reference",
    ] {
        let origin = source.join(area).canonicalize()?;
        require(
            !resolved_parent.starts_with(&origin),
            "catalogue output overlaps source",
        )?;
        copy_area(&origin, &staging.path().join(area))?;
    }
    let catalogue = staging.path().join("catalogue");
    let original = catalogue.join("detectr-original-manifest.ncl");
    let dataset = catalogue.join(format!("{DATASET}.ncl"));
    require(
        !original.try_exists()? && !dataset.try_exists()?,
        "catalogue already contains Detectr inputs",
    )?;
    let manifest = catalogue.join("manifest.ncl");
    fs::rename(&manifest, original)?;
    fs::create_dir_all(dataset.parent().context("missing dataset parent")?)?;
    fs::write(dataset, include_bytes!("../schema/native_matches.ncl"))?;
    fs::write(
        manifest,
        format!(
            "let base = import \"detectr-original-manifest.ncl\" in\nbase & {{ entries | force = base.entries @ [{{\n  id = \"{DATASET}\", kind = \"dataset_config\",\n  module = \"{DATASET}.ncl\",\n}}] }}\n"
        ),
    )?;
    renameat_with(CWD, staging.path(), CWD, target, RenameFlags::NOREPLACE)?;
    // The completed tree is now at the caller's destination.
    let _old_name = staging.keep();
    Ok(())
}

pub fn validate(
    binary: &Path,
    catalogue: &Path,
    scratch: &Path,
    items: &[Value],
    timeout: u64,
) -> Result<Value> {
    let dir = tempfile::tempdir_in(scratch)?;
    let path = dir.path().join("events.ndjson");
    let mut file = std::io::BufWriter::new(fs::File::create_new(&path)?);
    for item in items {
        serde_json::to_writer(&mut file, item)?;
        file.write_all(b"\n")?;
    }
    file.flush()?;
    drop(file);
    let mut command = Command::new(binary);
    command
        .arg("check-data")
        .arg(catalogue)
        .args(["release", DATASET, SELECTION])
        .arg(path);
    let data = output(command, timeout, 64 << 20)?;
    let bytes = data.strip_suffix(b"\n").unwrap_or(&data);
    let mut lines = bytes
        .split(|b| *b == b'\n')
        .take(items.len() + 2)
        .collect::<Vec<_>>();
    require(
        lines.len() == items.len() + 1,
        "ECSpect report count mismatch",
    )?;
    let summary = parse(lines.pop().context("missing ECSpect summary")?)?;
    let expected = u64::try_from(items.len())?;
    require(
        summary["kind"] == "summary"
            && summary["complete"] == true
            && summary["examined"] == expected
            && summary["accepted"] == expected
            && summary["refused"] == 0
            && summary["configuration"]["id"] == DATASET
            && summary["configuration"]["evaluated_sha256"] == DATASET_SHA
            && summary["dataset"] == NAME
            && summary["selection"] == SELECTION
            && summary["source_fingerprint"].is_string(),
        "incomplete ECSpect validation",
    )?;
    for (i, line) in lines.into_iter().enumerate() {
        let record = parse(line)?;
        require(
            record["kind"] == "record"
                && record["line"] == u64::try_from(i + 1)?
                && record["valid"] == true
                && record["source_fingerprint"] == summary["source_fingerprint"]
                && record["dataset"] == NAME
                && record["selection"] == SELECTION,
            "invalid ECSpect record report",
        )?;
    }
    Ok(summary)
}

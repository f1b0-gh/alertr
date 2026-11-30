//! Prepare a finite SDK control or verify its captured Elasticsearch replies.
#![forbid(unsafe_code)]

use ecspect_sdk_core::{
    catalogue::Catalogue, dataset::DatasetPlan, elastic::NativeMapping, publication,
    raw_document::RawDocument,
};
use std::collections::BTreeSet;
use std::error::Error;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::Path;
use std::{env, process::ExitCode};

const BATCH_BYTES: u64 = 16 << 20;
const RESPONSE_BYTES: u64 = 1 << 20;

fn limited(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)?.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(io::Error::other("input exceeds the qualification limit"));
    }
    Ok(bytes)
}

fn run() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = env::args().skip(1).collect();
    let [operation, index, input, directory, tail @ ..] = args.as_slice() else {
        return Err(io::Error::other(
            "expected prepare INDEX ALERTS NEW_DIR CATALOGUE or verify INDEX ALERTS DIR",
        )
        .into());
    };
    let dir = Path::new(directory);
    let events = String::from_utf8(limited(Path::new(input), BATCH_BYTES)?)?;
    let lines: Vec<_> = events.lines().take(65).collect();
    if lines.is_empty() || lines.len() > 64 || lines.iter().any(|line| line.len() > 256 << 10) {
        return Err(io::Error::other("expected 1..64 alert lines of at most 256 KiB").into());
    }

    let mut ids = Vec::new();
    for line in &lines {
        let doc = RawDocument::parse(line.as_bytes())?;
        let id = doc
            .root()
            .get("event")
            .and_then(|event| event.get("id"))
            .and_then(|id| id.string())
            .filter(|id| {
                id.len() == 64
                    && id
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            })
            .ok_or_else(|| io::Error::other("invalid canonical event ID"))?;
        ids.push(id.to_owned());
    }
    if ids.iter().collect::<BTreeSet<_>>().len() != ids.len() {
        return Err(io::Error::other("duplicate canonical event ID").into());
    }

    match (operation.as_str(), tail) {
        ("prepare", [catalogue]) => {
            let plan = DatasetPlan::compile(
                &Catalogue::load(Path::new(catalogue))?,
                "release",
                "datasets/detect/native_matches",
            )?;
            let mapping = NativeMapping::from_dataset(&plan)?;
            fs::create_dir(dir)?;
            fs::write(dir.join("mapping.json"), mapping.index_body().to_string())?;
            let mut bulk = File::create_new(dir.join("bulk.ndjson"))?;
            let mut receipts = File::create_new(dir.join("receipts.ndjson"))?;
            for (id, line) in ids.iter().zip(lines) {
                let doc = RawDocument::parse(line.as_bytes())?;
                let prepared =
                    mapping.prepare_dataset_create(&plan, "sigma_match", index, id, &doc)?;
                bulk.write_all(prepared.request().as_bytes())?;
                writeln!(receipts, "{}", prepared.receipt())?;
            }
            fs::write(dir.join("ids.txt"), ids.join("\n") + "\n")?;
        }
        ("verify", []) => {
            let expected: Vec<_> = ids.iter().map(|id| (index.as_str(), id.as_str())).collect();
            for (file, status) in [("first.json", "published"), ("replay.json", "reconcile")] {
                let bytes = limited(&dir.join(file), RESPONSE_BYTES)?;
                let results = publication::assess_bulk_raw(&expected, Some((200, &bytes)));
                if results.len() != expected.len()
                    || results.iter().any(|v| {
                        v["status"] != status
                            || (status == "reconcile" && v["reason"] != "create-conflict")
                    })
                {
                    return Err(io::Error::other("unexpected bulk results").into());
                }
            }
            for (id, line) in ids.iter().zip(lines) {
                let doc = RawDocument::parse(line.as_bytes())?;
                let bytes = limited(&dir.join(format!("get-{id}.json")), RESPONSE_BYTES)?;
                let result = publication::reconcile_raw(index, id, &doc, Some((200, &bytes)));
                if result["status"] != "reconciled" {
                    return Err(io::Error::other("GET identity or source differs").into());
                }
            }
            println!(
                "Verified {} creates, replay conflicts and exact sources.",
                ids.len()
            );
        }
        _ => return Err(io::Error::other("invalid operation or arguments").into()),
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            if let Some(local) = error.downcast_ref::<io::Error>() {
                eprintln!("{local}");
            } else {
                // SDK diagnostics can contain input fields.
                eprintln!("ECSpect refused the qualification input.");
            }
            ExitCode::FAILURE
        }
    }
}

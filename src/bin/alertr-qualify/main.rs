mod common;
mod dual;
mod gpu;
mod nanoseconds;
mod native;
mod siem;
mod workflow;

use anyhow::Result;
use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(about = "Reproduce Alertr qualifications against isolated fixtures")]
struct Cli {
    #[command(subcommand)]
    command: Trial,
}

#[derive(Subcommand)]
enum Trial {
    /// Rank one already-eligible worker-format ticket request from standard input with production BM25.
    TicketBm25,
    /// Rebuild the native Scenar findings from the pinned S3 acquisition.
    NativeFindings {
        archive_run: PathBuf,
        detectr: PathBuf,
        out: PathBuf,
    },
    /// Compare two adjacent native observations through both disposable SIEM destinations.
    NanosecondFindings {
        #[arg(long)]
        detectr: PathBuf,
        #[arg(long)]
        postgres: PathBuf,
        #[arg(long)]
        elastic: PathBuf,
    },
    /// Exercise the pinned WASI guest against the GPU worker's controlled HTTP handler.
    Wasi {
        #[arg(long)]
        runtime: PathBuf,
        #[arg(long)]
        component: PathBuf,
    },
    /// Exercise the GPU worker's citation parser against the sealed April archive.
    ReplayGpu {
        packets: PathBuf,
        generations: PathBuf,
    },
    /// Compare dispatch, PostgreSQL and Elasticsearch across provider failure and replay.
    DualStore(dual::Args),
    /// Run or compare independent single-destination dispatches.
    #[command(subcommand)]
    SiemDestination(siem::Action),
    /// Replay the predecessor detectr-alertr workflow on fresh Docker services under strace.
    WorkflowDelivery(workflow::Args),
}

fn main() -> Result<()> {
    rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o077));
    if workflow::fault_shim()? {
        return Ok(());
    }
    let report = match Cli::parse().command {
        Trial::TicketBm25 => gpu::ticket_bm25()?,
        Trial::NativeFindings {
            archive_run,
            detectr,
            out,
        } => native::run(&archive_run, &detectr, &out)?,
        Trial::NanosecondFindings {
            detectr,
            postgres,
            elastic,
        } => nanoseconds::run(&detectr, &postgres, &elastic)?,
        Trial::Wasi { runtime, component } => gpu::wasi(&runtime, &component)?,
        Trial::ReplayGpu {
            packets,
            generations,
        } => gpu::replay(&packets, &generations)?,
        Trial::DualStore(args) => return dual::run(args),
        Trial::SiemDestination(action) => return siem::execute(action),
        Trial::WorkflowDelivery(args) => return workflow::run(args),
    };
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

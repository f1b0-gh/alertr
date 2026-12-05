use alertr::{
    catalogue, codec,
    dispatch::{self, Process},
    store::{self, Store},
};
use anyhow::Result;
use clap::{Parser, Subcommand};
use std::{
    io::{self, Write},
    path::PathBuf,
    process::ExitCode,
};

#[derive(Parser)]
#[command(version, about = "Verify and publish Detectr findings")]
struct Cli {
    /// Deployment SIEM configuration (default /etc/alertr/alerts.json).
    #[arg(long, conflicts_with = "pg_service")]
    destination: Option<PathBuf>,
    /// Use a named PostgreSQL service for a legacy installation.
    #[arg(long)]
    pg_service: Option<String>,
    #[command(subcommand)]
    command: Operation,
}

#[derive(Subcommand)]
enum Operation {
    /// Read authorized investigation evidence or inspect a local analyst review.
    Investigation {
        #[command(subcommand)]
        operation: alertr::investigation::Operation,
    },
    /// Deliver a single immutable stream message.
    StreamDelivery {
        #[command(subcommand)]
        operation: alertr::stream::Operation,
    },
    /// Run one pinned WASI triage policy step.
    Triage(alertr::triage::Args),
    /// Provision the configured destination.
    Init {
        /// Provision the immutable stream store on this destination.
        #[arg(long)]
        stream: bool,
    },
    /// Register the trusted tenant and site binding for an acquired object.
    RegisterBinding {
        #[arg(long)]
        binding: PathBuf,
    },
    /// Verify a batch of findings and publish the resulting alerts.
    Process(Box<Process>),
    /// Stage an ECSpect catalogue with the Detectr match selection.
    PrepareCatalogue {
        source: PathBuf,
        target: PathBuf,
        #[arg(long)]
        ecspect: PathBuf,
    },
    /// Mirror the current PostgreSQL heads for one tenant and site to Elasticsearch.
    ElasticSync {
        #[arg(long)]
        pg_service: Option<String>,
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        index: String,
        #[arg(long)]
        tenant: String,
        #[arg(long)]
        site: String,
    },
}

fn run(cli: Cli) -> Result<()> {
    let output = io::stdout();
    let mut out = output.lock();
    let connect = || Store::open(cli.destination.as_deref(), cli.pg_service.as_deref());
    match cli.command {
        Operation::Investigation { operation } => {
            serde_json::to_writer(&mut out, &operation.run(&mut connect()?)?)?;
            writeln!(out)?;
        }
        Operation::StreamDelivery { operation } => {
            codec::require(
                cli.pg_service.is_none(),
                "stream delivery requires a SIEM destination profile",
            )?;
            writeln!(out, "{}", operation.run(cli.destination.as_deref())?)?;
        }
        Operation::Triage(args) => {
            let proposal = alertr::triage::run(&args)?;
            serde_json::to_writer(&mut out, &proposal)?;
            writeln!(out)?;
        }
        Operation::PrepareCatalogue {
            source,
            target,
            ecspect,
        } => catalogue::stage(&source, &target, &ecspect)?,
        Operation::ElasticSync {
            pg_service,
            config,
            index,
            tenant,
            site,
        } => {
            codec::require(
                cli.destination.is_none() && !(pg_service.is_some() && cli.pg_service.is_some()),
                "conflicting destination options",
            )?;
            let counts = store::sync(
                pg_service.as_deref().or(cli.pg_service.as_deref()),
                &config,
                &index,
                &tenant,
                &site,
            )?;
            writeln!(out, "{}", serde_json::to_string(&counts)?)?;
        }
        Operation::Init { stream } => {
            if stream {
                codec::require(
                    cli.pg_service.is_none(),
                    "stream delivery requires a SIEM destination profile",
                )?;
                connect()?.init_stream()?;
            } else {
                connect()?.init()?;
            }
        }
        Operation::RegisterBinding { binding } => {
            let bytes = codec::read(&binding, dispatch::INPUT_LIMIT)?;
            connect()?.register(&serde_json::from_value(codec::parse(&bytes)?)?)?;
        }
        Operation::Process(args) => {
            args.validate(cli.pg_service.is_some())?;
            for item in dispatch::process(&mut connect()?, &args)? {
                serde_json::to_writer(&mut out, &item)?;
                writeln!(out)?;
            }
        }
    }
    out.flush()?;
    Ok(())
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            if let Some(triage) = error.downcast_ref::<alertr::triage::TriageError>() {
                let diagnostic =
                    serde_json::json!({"format": "detectr.triage-error/1", "code": triage.code()});
                eprintln!("{diagnostic}");
                return ExitCode::from(2);
            }
            // Driver, JSON and subprocess errors can contain credentials and raw evidence.
            if let Some(message) = error.downcast_ref::<codec::Refusal>() {
                eprintln!("Alertr refused the request: {message}");
            } else {
                eprintln!("Alertr could not complete the request");
            }
            ExitCode::FAILURE
        }
    }
}

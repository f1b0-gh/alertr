use super::{common::*, siem::Dispatch};
use clap::Args as ClapArgs;
use std::io::Write;
mod service;
mod trace;

#[derive(ClapArgs)]
pub(crate) struct Args {
    #[arg(long)]
    workflow: PathBuf,
    #[arg(long)]
    alertr: PathBuf,
    #[arg(long)]
    detectr: PathBuf,
    #[arg(long)]
    native: PathBuf,
    /// Predecessor application executable providing the detectr-alertr command.
    #[arg(long)]
    pipelinr: PathBuf,
    #[arg(long)]
    migrations: PathBuf,
    #[arg(long)]
    out: PathBuf,
}
pub(crate) fn fault_shim() -> Result<bool> {
    let Some(argv0) = std::env::args_os().next() else {
        return Ok(false);
    };
    let path = Path::new(&argv0);
    if path.file_name().is_none_or(|s| s != "ack-channel") {
        return Ok(false);
    }
    let dir = path
        .parent()
        .context("missing acknowledgement fixture directory")?;
    let real = load(dir.join("runtime.json"))?;
    let run = Command::new(string(&real["dispatch"])?)
        .args(std::env::args_os().skip(1))
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::inherit())
        .output()?;
    ensure!(run.status.success(), "dispatch exited {}", run.status);
    let marker = match fs::read_to_string(dir.join("receipt-fault")) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e.into()),
    };
    let mut out = std::io::stdout().lock();
    match marker.as_str() {
        "wrong" => out.write_all(&fs::read(dir.join("initial/dispatch.json"))?)?,
        "lost" => (),
        "" => out.write_all(&run.stdout)?,
        _ => anyhow::bail!("unknown receipt fault"),
    }
    Ok(true)
}
struct Job<'a> {
    work: &'a Path,
    args: &'a Args,
    artifacts: &'a Path,
    base: Value,
    inputs: &'a Value,
}
impl Job<'_> {
    fn call(
        &self,
        label: &str,
        state: &str,
        cutoff: &str,
        overrides: Value,
        rejected: bool,
        runtime: &Path,
    ) -> Result<()> {
        let mut spec = self.base.clone();
        let fields = spec.as_object_mut().context("invalid workflow job")?;
        fields.extend(object(&overrides)?.clone());
        spec["cutoff"] = json!(cutoff);
        let file = self.work.join(format!("{state}.job.json"));
        save(&file, &spec)?;
        let state = self.work.join(state);
        let mut cmd = if label == "first" {
            let mut c = child("strace", 600);
            c.args([
                "-ff",
                "-s",
                "2048",
                "-e",
                "trace=execve,execveat,open,openat,openat2,connect,clone,clone3",
                "-o",
            ])
            .arg(self.work.join("first.trace"))
            .arg(&self.args.pipelinr);
            c
        } else {
            child(&self.args.pipelinr, 600)
        };
        cmd.env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("LANG", "C.UTF-8")
            .arg("detectr-alertr")
            .arg(runtime)
            .arg(file)
            .arg(&state);
        let run = cmd.output()?;
        fs::write(self.work.join(format!("{label}.stderr")), &run.stderr)?;
        fs::write(self.work.join(format!("{label}.stdout")), &run.stdout)?;
        ensure!(
            run.status.success() != rejected
                && run.status.code().is_some_and(|c| c != 124 && c != 137),
            "unexpected workflow exit at {label}: {}",
            run.status
        );
        trace::stages(&state, self.artifacts, self.inputs, &run.stdout, rejected)
    }
}
fn run_trial(
    a: &Args,
    target: &Target,
    destination: &Path,
    bin: &Path,
    mode: &str,
    port: u16,
    reference: &Value,
) -> Result<(Value, Value)> {
    let work = a.out.join(mode);
    fresh(&work)?;
    let normal = work.join("runtime.json");
    let disabled = work.join("executor.json");
    save(&disabled, &json!({"enabled": false}))?;
    let artifacts = work.join("producer-artifacts");
    let runtime = json!({
        "detectr_artifacts": artifacts,
        "detectr": a.detectr,
        "detectr_sha256": reference["detectr_sha256"],
        "python": "/usr/bin/env",
        "dispatch": bin,
        "foundation_executor": disabled,
        "destination": destination
    });
    save(&normal, &runtime)?;
    let mut base = json!({});
    for (key, name) in [
        ("package", "package.json"),
        ("batch", "batch.json"),
        ("binding", "binding.json"),
        ("raw_receipt", "raw-receipt.json"),
        ("raw", "raw.ndjson"),
        ("tickets", "tickets.json"),
    ] {
        base[key] = json!(a.native.join(name));
    }
    let job = Job {
        work: &work,
        args: a,
        artifacts: &artifacts,
        base,
        inputs: &reference["files"],
    };
    let pubs = by_id(
        array(&load(a.native.join("findings.json"))?)?,
        "/publication_id",
    )?;
    let binding = load(a.native.join("binding.json"))?;
    let heads = |generation| -> Result<Value> {
        let docs = target.search("acme", "north", Some(generation))?;
        ensure!(object(&docs)?.len() == 2, "wrong head count");
        for (id, doc) in object(&docs)? {
            native_events(doc, &pubs[id]["event"], &binding)?;
            ensure!(
                doc["alertr"]["evidence"]["facts"]["windows_event_id"] == "4697"
                    && *last_cap(doc)?
                        == json!({"capability": "related_change", "status": "disabled"}),
                "wrong canonical finding or capability"
            );
        }
        Ok(docs)
    };
    job.call("first", "initial", CUTOFFS[0], json!({}), false, &normal)?;
    let trace = trace::verify(&work, &runtime, &a.pipelinr, port)?;
    let initial = heads(1)?;
    job.call("replay", "initial", CUTOFFS[0], json!({}), false, &normal)?;
    ensure!(
        heads(1)? == initial,
        "exact retry changed initial generation"
    );
    let stale = work.join("bad.json");
    save(
        &stale,
        &Value::Object(
            object(&pubs)?
                .keys()
                .map(|id| (id.clone(), json!("a".repeat(64))))
                .collect(),
        ),
    )?;
    job.call(
        "missing",
        "no-predecessor",
        CUTOFFS[1],
        json!({}),
        true,
        &normal,
    )?;
    job.call(
        "incorrect",
        "wrong-predecessor",
        CUTOFFS[1],
        json!({"predecessors": stale}),
        true,
        &normal,
    )?;
    for (label, state, field, value) in [
        ("outside", "outside-site", "site_id", "unregistered-site"),
        ("unrelated", "outside-tenant", "tenant", "unrelated-tenant"),
    ] {
        let path = work.join(format!("{label}.json"));
        let mut changed = binding.clone();
        changed[field] = json!(value);
        save(&path, &changed)?;
        job.call(
            label,
            state,
            CUTOFFS[0],
            json!({"binding": path}),
            true,
            &normal,
        )?;
    }
    ensure!(heads(1)? == initial, "refused jobs changed the head");
    let previous = work.join("previous.json");
    save(&previous, &revisions(&initial)?)?;
    let shim = work.join("ack-channel");
    fs::copy(std::env::current_exe()?, &shim)?;
    let mut faulty = runtime;
    faulty["dispatch"] = json!(shim);
    let fault_runtime = work.join("fault-runtime.json");
    save(&fault_runtime, &faulty)?;
    let marker = work.join("receipt-fault");
    let revise = |label, rejected| {
        job.call(
            label,
            "revised",
            CUTOFFS[1],
            json!({"predecessors": previous}),
            rejected,
            &fault_runtime,
        )
    };
    fs::write(&marker, "lost")?;
    revise("lost-ack", true)?;
    let revised = heads(2)?;
    fs::write(&marker, "wrong")?;
    revise("wrong-ack", true)?;
    fs::remove_file(marker)?;
    revise("recovered", false)?;
    ensure!(
        heads(2)? == revised,
        "ack recovery changed committed documents"
    );
    job.call(
        "stale",
        "stale",
        CUTOFFS[2],
        json!({"predecessors": previous}),
        true,
        &normal,
    )?;
    job.call(
        "historical",
        "historical-retry",
        CUTOFFS[0],
        json!({}),
        false,
        &normal,
    )?;
    ensure!(
        heads(2)? == revised
            && target.search("unrelated-tenant", "north", None)? == json!({})
            && target.search("acme", "unregistered-site", None)? == json!({}),
        "replay or scope changed the result"
    );
    Ok((json!({"initial": initial, "revised": revised}), trace))
}
pub(crate) fn run(mut a: Args) -> Result<()> {
    for path in [
        &mut a.workflow,
        &mut a.alertr,
        &mut a.detectr,
        &mut a.native,
        &mut a.pipelinr,
        &mut a.migrations,
    ] {
        *path = path.canonicalize()?;
    }
    let help = Command::new(&a.pipelinr).arg("--help").output()?;
    ensure!(
        help.status.success() && String::from_utf8_lossy(&help.stdout).contains("detectr-alertr"),
        "workflow-delivery requires the predecessor application with the detectr-alertr command"
    );
    a.out = std::path::absolute(a.out)?;
    fresh(&a.out)?;
    let bin = binary()?.canonicalize()?;
    let runner = std::env::current_exe()?;
    let hashes = || -> Result<Value> {
        Ok(json!({
            "pipelinr_binary_sha256": hash(&a.pipelinr)?,
            "alertr_dispatch_sha256": hash(&bin)?,
            "measurement_runner_sha256": hash(&runner)?
        }))
    };
    let source = hashes()?;
    let reference = verify_native(&a.native)?;
    ensure!(
        reference["detectr_sha256"] == hash(&a.detectr)?,
        "pinned Detectr executable differs"
    );
    let pubs = by_id(
        array(&load(a.native.join("findings.json"))?)?,
        "/publication_id",
    )?;
    ensure!(
        object(&pubs)?.len() == 2
            && array(&load(a.native.join("batch.json"))?["events"])?.len() == 4,
        "wrong fixture"
    );
    let tag = format!("workflow-proof-{}", service::token(5)?);
    let mut pg_service = service::postgres(&a, &tag, &bin)?;
    service::projection(&pg_service.admin, &pubs, true)?;
    let (pg_docs, pg_trace) = run_trial(
        &a,
        &Target::Pg(pg_service.admin.clone()),
        &pg_service.writer_path,
        &bin,
        "postgresql",
        pg_service.container.port,
        &reference,
    )?;
    service::projection(&pg_service.admin, &pubs, false)?;
    let mut ledger = json!({});
    for row in pg(&pg_service.admin)?.query(
        "SELECT handoff_id,receipt->'ack' FROM alertr.workflow_receipt",
        &[],
    )? {
        ledger[row.try_get::<_, String>(0)?] = row.try_get(1)?;
    }
    let mut journal = json!({});
    for state in ["initial", "revised"] {
        let ack = load(a.out.join("postgresql").join(state).join("dispatch.json"))?;
        let id = string(&ack["handoff_id"])?.to_owned();
        journal[id] = ack;
    }
    ensure!(
        object(&ledger)?.len() == 2 && ledger == journal,
        "PostgreSQL receipt ledger differs from acknowledged operations"
    );
    output(
        child("docker", 120).args(["stop", &pg_service.container.id]),
        "stop PostgreSQL",
    )?;
    stopped(&pg_service.admin, Some(&pg_service.container.id))?;
    let mut container = service::Container::start(
        &format!("{tag}-es"),
        9200,
        "docker.elastic.co/elasticsearch/elasticsearch:9.5.6",
        &[
            "-e",
            "discovery.type=single-node",
            "-e",
            "xpack.security.enabled=false",
            "-e",
            "cluster.routing.allocation.disk.watermark.low=5gb",
            "-e",
            "cluster.routing.allocation.disk.watermark.high=3gb",
            "-e",
            "cluster.routing.allocation.disk.watermark.flood_stage=1gb",
            "-e",
            "ES_JAVA_OPTS=-Xms512m -Xmx512m -XX:ActiveProcessorCount=2",
        ],
    )?;
    let es_config = json!({
        "destination": "elasticsearch",
        "endpoint": format!("http://127.0.0.1:{}",container.port),
        "index": service::INDEX
    });
    let es = Elastic::new(&es_config, service::INDEX.into())?;
    let version = service::ready(|| es.request("GET", "/", None))?["version"]["number"].clone();
    ensure!(version == "9.5.6", "wrong Elasticsearch version");
    let path = service::profile(&a.out, "es.json", es_config)?;
    service::authority(&a, &path, &bin)?;
    service::no_custody(&es)?;
    let target = Target::Es(es);
    let (es_docs, es_trace) = run_trial(
        &a,
        &target,
        &path,
        &bin,
        "elasticsearch",
        container.port,
        &reference,
    )?;
    if let Target::Es(es) = &target {
        for state in ["initial", "revised"] {
            let ack = load(
                a.out
                    .join("elasticsearch")
                    .join(state)
                    .join("dispatch.json"),
            )?;
            let retained = es.request(
                "GET",
                &format!(
                    "/{}-alertr-state/_doc/handoff-{}",
                    service::INDEX,
                    string(&ack["handoff_id"])?
                ),
                None,
            )?;
            ensure!(
                retained["_source"]["generation"] == 2
                    && retained["_source"]["validated_with"]["ack"] == ack,
                "Elasticsearch receipt ledger differs"
            );
        }
        service::no_custody(es)?;
    }
    stopped(&pg_service.admin, Some(&pg_service.container.id))?;
    container.remove()?;
    pg_service.container.remove()?;
    ensure!(
        pg_docs == es_docs,
        "full canonical documents differ between stores"
    );
    let sums = json!({
        "initial": digests(&pg_docs["initial"])?,
        "revised": digests(&pg_docs["revised"])?
    });
    ensure!(
        sums == report("siem-destination-result.json")?["sha256_by_stage"],
        "canonical documents differ from Scenar baseline"
    );
    ensure!(
        source == hashes()?,
        "implementation changed during qualification"
    );
    let mut result = json!({
        "distributed_harness_sha256": source["measurement_runner_sha256"],
        "qualification": revision(&root()?)?,
        "alertr": revision(&a.alertr)?,
        "pipelinr": revision(&a.workflow)?,
        "detectr_binary_sha256": reference["detectr_sha256"],
        "detectr_producer": reference["producer"],
        "native_inputs_sha256": reference["files"],
        "projector_migrations_sha256": pg_service.migrations,
        "scope": {"tenant": "acme", "site_id": "north"},
        "sample": "Scenar office 9325011, four records in one integration batch, two Windows Security 4697 findings",
        "features": FEATURES,
        "comparison": "Complete canonical documents at generations 1 and 2, scoped backend reads and previous Scenar baseline.",
        "canonical_sha256": sums,
        "cutoffs": CUTOFFS,
        "postgres": {
            "version": pg_service.version,
            "first_delivery_trace": pg_trace,
            "native_lookout_rows": 2,
            "canonical_revisions": 4,
            "canonical_heads": 2,
            "acknowledged_handoffs": 2,
            "runtime_role": "alertr_writer",
            "projector_execute": true,
            "lookout_table_insert": false,
            "ingest_binding_insert": false,
            "pipelinr_custody_table": false
        },
        "elasticsearch": {
            "version": version,
            "fixture_disk_watermarks": {"low": "5gb", "high": "3gb", "flood_stage": "1gb"},
            "fixture_watermarks_applied": "Docker container startup",
            "acknowledged_handoffs_checked": 2,
            "authentication": "disabled on isolated loopback destination",
            "first_delivery_trace": es_trace,
            "canonical_heads": 2,
            "pipelinr_custody_index": false,
            "postgres_stopped_and_unreachable": true
        },
        "trace": "Both first deliveries ran pinned Detectr commands. Only Alertr opened the destination file or connected to its port. Pipelinr made zero connect calls.",
        "refused": [
            "missing_predecessor",
            "incorrect_predecessor",
            "stale_predecessor",
            "unregistered_site",
            "unregistered_tenant",
            "terminal_ack_lost_after_commit",
            "terminal_ack_wrong_job_after_commit"
        ],
        "state_contains_operational_receipts_only": true,
        "exact_detectr_outputs_verified": true,
        "recovered_terminal_ack": true,
        "exact_retry_preserved_generation": true,
        "historical_retry_preserved_head": true,
        "wrong_scope_hits": 0,
        "related_change": "disabled"
    });
    result
        .as_object_mut()
        .context("invalid summary")?
        .extend(object(&source)?.clone());
    save(a.out.join("summary.json"), &result)
}

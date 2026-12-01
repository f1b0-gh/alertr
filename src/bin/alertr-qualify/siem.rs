use super::common::*;
use clap::{Args, Subcommand};
use std::collections::BTreeMap;

#[derive(Subcommand)]
pub(crate) enum Action {
    Run(Run),
    Compare(Compare),
}
#[derive(Args)]
pub(crate) struct Run {
    #[arg(long)]
    destination: PathBuf,
    #[arg(long)]
    native: PathBuf,
    #[arg(long)]
    out: PathBuf,
    #[arg(long)]
    unavailable_postgres: Option<PathBuf>,
    #[arg(long)]
    stopped_pg_container: Option<String>,
}
#[derive(Args)]
pub(crate) struct Compare {
    #[arg(long)]
    postgres: PathBuf,
    #[arg(long)]
    elastic: PathBuf,
    #[arg(long)]
    out: PathBuf,
}
pub(crate) fn execute(action: Action) -> Result<()> {
    match action {
        Action::Run(a) => run(a),
        Action::Compare(a) => compare(a),
    }
}

pub(crate) struct Dispatch<'a> {
    pub(crate) native: &'a Path,
    pub(crate) destination: &'a Path,
    pub(crate) bin: PathBuf,
    pub(crate) environment: Option<BTreeMap<String, String>>,
}
impl Dispatch<'_> {
    fn command(&self, prog: &Path) -> Command {
        let mut cmd = child(prog, 600);
        if let Some(overrides) = &self.environment {
            for (key, _) in std::env::vars_os() {
                if key.as_encoded_bytes().starts_with(b"PG") {
                    cmd.env_remove(key);
                }
            }
            cmd.envs(overrides);
        }
        cmd
    }
    pub(crate) fn alertr(&self, op: &str) -> Command {
        let mut c = self.command(&self.bin);
        c.arg("--destination").arg(self.destination).arg(op);
        c
    }
    pub(crate) fn init(&self) -> Result<()> {
        output(&mut self.alertr("init"), "initialize Alertr destination")?;
        self.register(&self.native.join("binding.json"), &[])
    }
    fn register(&self, binding: &Path, reject: &[&str]) -> Result<()> {
        invocation(
            self.alertr("register-binding")
                .arg("--binding")
                .arg(binding),
            reject,
        )?;
        Ok(())
    }
    pub(crate) fn handoff(
        &self,
        mut cmd: Command,
        stage: &str,
        digest: &str,
        count: usize,
        reject: &[&str],
    ) -> Result<Value> {
        let id = sha(&canonical(&json!([
            "alertr.qualification-handoff/1",
            stage,
            digest
        ]))?);
        cmd.arg("--workflow-handoff")
            .arg("--handoff-id")
            .arg(&id)
            .arg("--findings")
            .arg(self.native.join("findings.json"));
        let data = invocation(&mut cmd, reject)?;
        if !reject.is_empty() {
            return Ok(Value::Null);
        }
        let ack = parse(&data)?;
        ensure!(
            ack == json!({
                "format": "alertr.workflow-ack/1",
                "handoff_id": id,
                "findings_sha256": digest,
                "committed": count
            }),
            "handoff acknowledgment differs"
        );
        Ok(ack)
    }
    pub(crate) fn process(&self, cutoff: &str, binding: &Path) -> Command {
        let mut c = self.alertr("process");
        c.arg("--binding").arg(binding).arg("--cutoff").arg(cutoff);
        for (flag, name) in [
            ("--raw", "raw.ndjson"),
            ("--raw-receipt", "raw-receipt.json"),
            ("--match-receipt", "match-receipt.json"),
        ] {
            c.arg(flag).arg(self.native.join(name));
        }
        c
    }
}
fn invocation(cmd: &mut Command, reasons: &[&str]) -> Result<Vec<u8>> {
    if reasons.is_empty() {
        return output(cmd, "Alertr dispatch");
    }
    let run = cmd.output()?;
    let error = std::str::from_utf8(&run.stderr)?;
    ensure!(
        run.status.code() == Some(1)
            && run.stdout.is_empty()
            && reasons.iter().any(|r| error.contains(r)),
        "unexpected dispatch refusal (exit {})",
        run.status
    );
    Ok(run.stdout)
}
fn run(a: Run) -> Result<()> {
    let config = load(&a.destination)?;
    let mode = string(&config["destination"])?;
    let container = a.stopped_pg_container.as_deref();
    let mut env = BTreeMap::from([
        (
            "PGHOST".into(),
            a.out.join("no-default-database").display().to_string(),
        ),
        ("PGCONNECT_TIMEOUT".into(), "2".into()),
    ]);
    let (target, version, offline) = match mode {
        "elasticsearch" => {
            let pg_config = load(
                a.unavailable_postgres
                    .as_ref()
                    .context("supply the offline PostgreSQL profile")?,
            )?;
            let pg: postgres::Config = string(&pg_config["connection_string"])?.parse()?;
            stopped(&pg_config, container)?;
            let host = pg.get_hosts().first().context("offline PG host missing")?;
            let address = match host {
                postgres::config::Host::Tcp(addr) => addr.clone(),
                postgres::config::Host::Unix(path) => path.to_string_lossy().into_owned(),
            };
            env.insert("PGHOST".into(), address);
            if let Some(port) = pg.get_ports().first() {
                env.insert("PGPORT".into(), port.to_string());
            }
            for (key, value) in [("PGDATABASE", pg.get_dbname()), ("PGUSER", pg.get_user())] {
                if let Some(v) = value {
                    env.insert(key.into(), v.into());
                }
            }
            let es = Elastic::new(&config, string(&config["index"])?.into())?;
            let version = es.request("GET", "/", None)?["version"]["number"].clone();
            (Target::Es(es), version, Some(pg_config))
        }
        "postgresql" => {
            let version: String = pg(&config)?
                .query_one("SHOW server_version", &[])?
                .try_get(0)?;
            (Target::Pg(config.clone()), json!(version), None)
        }
        _ => anyhow::bail!("unknown destination"),
    };
    let reference = verify_native(&a.native)?;
    let inputs = &reference["files"];
    let normal = a.native.join("binding.json");
    let binding = load(&normal)?;
    let tenant = string(&binding["tenant"])?;
    let site = string(&binding["site_id"])?;
    let findings = load(a.native.join("findings.json"))?;
    let pubs = by_id(array(&findings)?, "/publication_id")?;
    ensure!(object(&pubs)?.len() == 2, "expected two findings");
    fresh(&a.out)?;
    let cmd = Dispatch {
        native: &a.native,
        destination: &a.destination,
        bin: binary()?,
        environment: Some(env),
    };
    cmd.init()?;
    cmd.register(&normal, &[])?;
    let count = object(&pubs)?.len();
    let process =
        |stage: &str, cutoff: &str, binding: &Path, previous: Option<&Path>, reject: &[&str]| {
            let mut command = cmd.process(cutoff, binding);
            if let Some(prev) = previous {
                command.arg("--predecessors").arg(prev);
            }
            cmd.handoff(
                command,
                stage,
                string(&inputs["findings.json"])?,
                count,
                reject,
            )
        };
    let published = |generation| -> Result<Value> {
        let docs = target.search(tenant, site, Some(generation))?;
        ensure!(
            object(&docs)?.len() == count,
            "committed finding count differs"
        );
        for (id, doc) in object(&docs)? {
            let original = pubs.get(id).context("committed finding identity differs")?;
            native_events(doc, &original["event"], &binding)?;
        }
        Ok(docs)
    };
    let first = process("siem-initial", CUTOFFS[0], &normal, None, &[])?;
    let initial = published(1)?;
    let retry = process("siem-initial", CUTOFFS[0], &normal, None, &[])?;
    ensure!(
        first == retry && published(1)? == initial,
        "initial search or retry changed"
    );
    let heads = revisions(&initial)?;
    let previous = a.out.join("predecessors.json");
    save(&previous, &heads)?;
    process(
        "siem-missing-predecessor",
        CUTOFFS[1],
        &normal,
        None,
        &["predecessor"],
    )?;
    ensure!(published(1)? == initial, "missing predecessor changed head");
    let revised_ack = process("siem-revised", CUTOFFS[1], &normal, Some(&previous), &[])?;
    let revised = published(2)?;
    ensure!(
        object(&heads)?
            .iter()
            .all(|(id, prev)| revised[id]["alertr"]["revision"] != *prev),
        "revision did not advance"
    );
    ensure!(
        process("siem-revised", CUTOFFS[1], &normal, Some(&previous), &[])? == revised_ack
            && published(2)? == revised,
        "revised search or retry changed"
    );
    process(
        "siem-stale-predecessor",
        CUTOFFS[2],
        &normal,
        Some(&previous),
        &["predecessor"],
    )?;
    ensure!(
        process("siem-initial", CUTOFFS[0], &normal, None, &[])? == first
            && published(2)? == revised,
        "historical retry changed acknowledgment or head"
    );
    let outside_site = a.out.join("outside-site.json");
    let mut outside = binding.clone();
    outside["site_id"] = json!("unregistered-site");
    save(&outside_site, &outside)?;
    cmd.register(&outside_site, &["already bound", "binding absent"])?;
    process(
        "siem-unregistered-site",
        CUTOFFS[0],
        &outside_site,
        None,
        &["binding absent"],
    )?;
    let unrelated = a.out.join("outside-tenant.json");
    let mut outside = binding.clone();
    outside["tenant"] = json!("unrelated-tenant");
    save(&unrelated, &outside)?;
    cmd.register(&unrelated, &[])?;
    process(
        "siem-wrong-tenant",
        CUTOFFS[0],
        &unrelated,
        None,
        &["finding outside ingest tenant"],
    )?;
    ensure!(
        target.search("unrelated-tenant", site, None)? == json!({})
            && target.search(tenant, "unregistered-site", None)? == json!({}),
        "scope escaped"
    );
    ensure!(
        target.search(tenant, site, Some(2))? == revised,
        "refusal or historical retry changed head"
    );
    save(
        a.out.join("canonical.json"),
        &json!({"initial": initial, "revised": revised}),
    )?;
    let mut result = json!({
        "mode": mode,
        "version": version,
        "native_inputs_sha256": inputs,
        "first_ack": first,
        "retry_ack": retry,
        "revised_ack": revised_ack,
        "scope": {"tenant": tenant, "site_id": site},
        "sha256_by_stage": {"initial": digests(&initial)?, "revised": digests(&revised)?},
        "search_hits": count,
        "wrong_scope_search_hits": 0,
        "historical_retry_preserved_head": true,
        "refused": [
            "missing_predecessor",
            "stale_predecessor",
            "site_rebinding",
            "unregistered_site",
            "wrong_tenant"
        ]
    });
    if let (Target::Es(es), Some(pg)) = (target, offline) {
        stopped(&pg, container)?;
        let index = format!("{}-alertr", es.index);
        let schema = root()?.join("schema/elastic-siem-index.json");
        let live =
            es.request("GET", &format!("/{index}/_mapping"), None)?[&index]["mappings"].clone();
        ensure!(live == load(&schema)?["mappings"], "live mapping differs");
        result["canonical_index_definition_sha256"] = json!(hash(schema)?);
        result["live_mapping_sha256"] = json!(sha(&canonical(&live)?));
        result["postgres_unreachable_before_and_after"] = json!(true);
        result["postgres_container_observed_stopped"] = json!(container.is_some());
    }
    save(a.out.join("result.json"), &result)
}
fn compare(a: Compare) -> Result<()> {
    let pg = load(a.postgres.join("result.json"))?;
    let es = load(a.elastic.join("result.json"))?;
    ensure!(
        pg["mode"] == "postgresql" && es["mode"] == "elasticsearch",
        "wrong run directories"
    );
    for key in [
        "native_inputs_sha256",
        "scope",
        "sha256_by_stage",
        "first_ack",
        "retry_ack",
        "revised_ack",
        "refused",
        "search_hits",
        "wrong_scope_search_hits",
    ] {
        ensure!(
            pg.get(key).is_some() && pg[key] == es[key],
            "destinations differ on {key}"
        );
    }
    let documents = load(a.postgres.join("canonical.json"))?;
    ensure!(
        documents == load(a.elastic.join("canonical.json"))?,
        "canonical documents differ across stores"
    );
    for key in ["initial", "revised"] {
        ensure!(
            digests(&documents[key])? == pg["sha256_by_stage"][key],
            "retained documents differ from reported digests"
        );
    }
    ensure!(
        pg["sha256_by_stage"]["initial"]
            == report("dual-store-result.json")?["deterministic"]["sha256_by_finding"],
        "initial canonical baseline differs"
    );
    ensure!(
        pg["sha256_by_stage"] == report("siem-destination-result.json")?["sha256_by_stage"],
        "stored alerts differ from the qualified Scenar revisions"
    );
    let mut result = json!({
        "alertr": revision(&root()?)?,
        "data": "Scenar office 9325011, four records, two Windows 4697 service installations",
        "features": FEATURES,
        "split": "all four records in one integration batch",
        "cutoffs": CUTOFFS,
        "comparison": "Alertr acknowledgments and full stored alerts from scoped searches at two revisions.",
        "initial_matches_dual_store_baseline": true,
        "generations_verified": [1, 2],
        "postgresql_version": pg["version"],
        "elasticsearch_version": es["version"],
        "canonical_index_definition_sha256": es["canonical_index_definition_sha256"],
        "live_mapping_sha256": es["live_mapping_sha256"],
        "postgres_unreachable_during_elasticsearch": es["postgres_unreachable_before_and_after"],
        "postgres_container_observed_stopped": es["postgres_container_observed_stopped"]
    });
    for (key, val) in object(&pg)? {
        if !matches!(key.as_str(), "mode" | "version") {
            result[key] = val.clone();
        }
    }
    save(&a.out, &result)
}

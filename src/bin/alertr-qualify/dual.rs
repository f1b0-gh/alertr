use super::{common::*, siem::Dispatch};
use clap::Args as ClapArgs;
use std::io::{Read, Seek, SeekFrom};

#[derive(ClapArgs)]
pub(crate) struct Args {
    #[arg(long)]
    native: PathBuf,
    #[arg(long)]
    destination: PathBuf,
    #[arg(long)]
    elastic_config: PathBuf,
    #[arg(long)]
    index: String,
    #[arg(long)]
    out: PathBuf,
    #[arg(long)]
    foundation_executor: PathBuf,
    #[arg(long)]
    provider_access_log: PathBuf,
    #[arg(long, requires = "catalogue")]
    ecspect: Option<PathBuf>,
    #[arg(long, requires = "ecspect")]
    catalogue: Option<PathBuf>,
}
struct Trial<'a> {
    args: &'a Args,
    cmd: Dispatch<'a>,
    es: Elastic,
    binding: Value,
    pubs: Value,
    digest: String,
}
impl Trial<'_> {
    fn handoff(&self, stage: &str, flags: &[(&str, &Path)]) -> Result<Value> {
        let mut cmd = self
            .cmd
            .process(CUTOFFS[0], &self.args.native.join("binding.json"));
        if let (Some(ecspect), Some(catalogue)) = (&self.args.ecspect, &self.args.catalogue) {
            cmd.arg("--ecspect")
                .arg(ecspect)
                .arg("--catalogue")
                .arg(catalogue)
                .arg("--scratch")
                .arg(&self.args.out)
                .args(["--validation-timeout", "3600"]);
        }
        for (flag, value) in flags {
            cmd.arg(flag).arg(value);
        }
        self.cmd
            .handoff(cmd, stage, &self.digest, object(&self.pubs)?.len(), &[])
    }
    fn committed(&self, db: &mut postgres::Client, stage: &str, ack: &Value) -> Result<Value> {
        let id = string(&ack["handoff_id"])?;
        let tenant = string(&self.binding["tenant"])?;
        let site = string(&self.binding["site_id"])?;
        let mut documents = Vec::new();
        for row in db.query(
            "SELECT h.receipt, a.alert FROM alertr.workflow_receipt h
            CROSS JOIN LATERAL jsonb_each_text(h.revisions) r(finding_id,revision)
            JOIN alertr.alert a ON a.revision=r.revision AND a.finding_id=r.finding_id
            WHERE h.handoff_id=$1 AND a.tenant=$2 AND a.site_id=$3 ORDER BY a.finding_id",
            &[&id, &tenant, &site],
        )? {
            let receipt: Value = row.try_get(0)?;
            ensure!(receipt["ack"] == *ack, "stored acknowledgement differs");
            documents.push(row.try_get(1)?);
        }
        save(
            self.args.out.join(format!("{stage}-committed.json")),
            &json!(documents),
        )?;
        let docs = by_id(&documents, "/event/id")?;
        ensure!(object(&docs)?.len() == 2, "dispatch count mismatch");
        for (id, doc) in object(&docs)? {
            let original = self.pubs.get(id).context("dispatch identity mismatch")?;
            native_events(doc, &original["event"], &self.binding)?;
        }
        Ok(docs)
    }
    fn sync(&self, tenant: &str, site: &str) -> Result<Value> {
        parse(&output(
            child(&self.cmd.bin, 600)
                .arg("elastic-sync")
                .arg("--config")
                .arg(&self.args.elastic_config)
                .arg("--index")
                .arg(&self.es.index)
                .arg("--tenant")
                .arg(tenant)
                .arg("--site")
                .arg(site),
            "elastic sync",
        )?)
    }
    fn verify(
        &self,
        db: &mut postgres::Client,
        stage: &str,
        docs: &Value,
        generation: i64,
    ) -> Result<Value> {
        let tenant = string(&self.binding["tenant"])?;
        let site = string(&self.binding["site_id"])?;
        let stats = self.sync(tenant, site)?;
        let mut pg_docs = json!({});
        for row in db.query("SELECT finding_id, revision, generation::bigint, alert FROM alertr.current_alert WHERE tenant=$1 AND site_id=$2",&[&tenant,&site])?{
            let id:String=row.try_get(0)?;
            let doc:Value=row.try_get(3)?;
            ensure!(row.try_get::<_,i64>(2)?==generation && row.try_get::<_,String>(1)?==string(&doc["alertr"]["revision"])?,"unexpected PostgreSQL revision");
            pg_docs[id]=doc;
        }
        let index = &self.es.index;
        self.es
            .request("POST", &format!("/{index}/_refresh"), None)?;
        let reply = self.es.request(
            "POST",
            &format!("/{index}/_search"),
            Some(json!({
                "query": {
                    "bool": {
                        "filter": [{"term": {"tenant": tenant}}, {"term": {"site.id": site}}],
                        "must": [{"query_string": {"query": "event.kind:alert"}}]
                    }
                },
                "track_total_hits": true,
                "version": true
            })),
        )?;
        let hits = &reply["hits"];
        let count = object(docs)?.len();
        ensure!(
            hits["total"] == json!({"value": count, "relation": "eq"})
                && self.es.request("GET", &format!("/{index}/_count"), None)?["count"] == count,
            "Elasticsearch hit count differs"
        );
        let mut es_docs = json!({});
        for hit in array(&hits["hits"])? {
            ensure!(
                hit["_version"] == generation && hit["_id"] == hit["_source"]["event"]["id"],
                "Elasticsearch identity or generation changed"
            );
            es_docs[string(&hit["_id"])?] = hit["_source"].clone();
        }
        let hashes = digests(docs)?;
        ensure!(
            docs == &pg_docs
                && docs == &es_docs
                && digests(&pg_docs)? == hashes
                && digests(&es_docs)? == hashes,
            "canonical alert differs across reads"
        );
        save(
            self.args.out.join(format!("{stage}-postgres.json")),
            &pg_docs,
        )?;
        save(
            self.args.out.join(format!("{stage}-elasticsearch.json")),
            hits,
        )?;
        Ok(json!({
            "generation": generation,
            "search_hits": count,
            "sync": stats,
            "sha256_by_finding": hashes
        }))
    }
}
pub(crate) fn run(a: Args) -> Result<()> {
    let es = Elastic::new(&load(&a.elastic_config)?, a.index.clone())?;
    fresh(&a.out)?;
    let source = verify_native(&a.native)?;
    let inputs = &source["files"];
    let pubs = by_id(
        array(&load(a.native.join("findings.json"))?)?,
        "/publication_id",
    )?;
    ensure!(object(&pubs)?.len() == 2, "expected two findings");
    let binding = load(a.native.join("binding.json"))?;
    let cmd = Dispatch {
        native: &a.native,
        destination: &a.destination,
        bin: binary()?,
        environment: None,
    };
    let trial = Trial {
        args: &a,
        digest: string(&inputs["findings.json"])?.to_owned(),
        cmd,
        es,
        binding,
        pubs,
    };
    let tenant = string(&trial.binding["tenant"])?;
    let site = string(&trial.binding["site_id"])?;
    let mut db = pg(&load(&a.destination)?)?;
    trial.cmd.init()?;
    let first = trial.handoff("dual-initial", &[])?;
    let deterministic = trial.committed(&mut db, "deterministic", &first)?;
    let retry = trial.handoff("dual-initial", &[])?;
    ensure!(first == retry, "initial handoff retry differs");
    for doc in object(&deterministic)?.values() {
        ensure!(
            doc["alertr"]["outcome"] == "complete" && last_cap(doc)?["status"] == "disabled",
            "expected deterministic assessment"
        );
    }
    let initial = trial.verify(&mut db, "deterministic", &deterministic, 1)?;
    let changed = json!({"indexed": 2, "stale": 0, "replayed": 0});
    ensure!(initial["sync"] == changed, "expected initial inserts");
    let example_id = object(&trial.pubs)?
        .keys()
        .next()
        .context("missing finding")?;
    let example = trial.es.request(
        "GET",
        &format!(
            "/{}/_source/{example_id}?_source_excludes=alertr.evidence.ingest",
            a.index
        ),
        None,
    )?;
    let mut projection = deterministic[example_id].clone();
    projection["alertr"]["evidence"]
        .as_object_mut()
        .context("missing evidence")?
        .remove("ingest")
        .context("missing ingest")?;
    ensure!(
        example == projection,
        "source filtering changed other alert fields"
    );
    save(a.out.join("alert-example.json"), &example)?;
    let disabled = a.out.join("disabled-executor.json");
    save(&disabled, &json!({"enabled": false}))?;
    let disabled_ack = trial.handoff(
        "dual-explicit-disabled",
        &[("--foundation-executor", &disabled)],
    )?;
    ensure!(
        trial.committed(&mut db, "explicit-disabled", &disabled_ack)? == deterministic,
        "explicit disabled mode differs from the default"
    );
    let previous = a.out.join("predecessors.json");
    save(&previous, &revisions(&deterministic)?)?;
    let mut log = fs::File::open(&a.provider_access_log)?;
    log.seek(SeekFrom::End(0))?;
    let tickets = a.native.join("tickets.json");
    let optional_flags = [
        ("--predecessors", previous.as_path()),
        ("--tickets", tickets.as_path()),
        ("--foundation-executor", a.foundation_executor.as_path()),
    ];
    let optional_ack = trial.handoff("dual-unavailable", &optional_flags)?;
    let optional = trial.committed(&mut db, "unavailable", &optional_ack)?;
    ensure!(
        trial.handoff("dual-unavailable", &optional_flags)? == optional_ack,
        "provider handoff retry differs"
    );
    let mut receipt = Vec::new();
    log.take(1_048_577).read_to_end(&mut receipt)?;
    ensure!(receipt.len() <= 1_048_576, "oversized provider log");
    let requests: Vec<_> = std::str::from_utf8(&receipt)?.lines().collect();
    ensure!(
        requests.len() == 2
            && requests
                .iter()
                .all(|l| l.contains("\"POST ") && l.contains("\" 503 ")),
        "expected two HTTP 503 receipts in dispatch window"
    );
    let config = load(&a.foundation_executor)?;
    let executor = json!({
        "kind": "wasi-http/0.3",
        "component_sha256": config["component_sha256"],
        "runtime_sha256": config["runtime_sha256"]
    });
    let mut request_hashes = json!({});
    for (id, d) in object(&optional)? {
        let cap = last_cap(d)?;
        ensure!(
            d["alertr"]["outcome"] == "partial"
                && cap["status"] == "unavailable"
                && cap["executor"] == executor
                && array(&cap["candidates"])?.len() == 2,
            "unexpected partial capability"
        );
        ensure!(
            d["alertr"]["evidence"] == deterministic[id]["alertr"]["evidence"]
                && d["alertr"]["revision"] != deterministic[id]["alertr"]["revision"],
            "optional worker changed evidence or failed to advance revision"
        );
        request_hashes[id] = json!(string(&cap["request_sha256"])?);
    }
    let partial = trial.verify(&mut db, "unavailable", &optional, 2)?;
    ensure!(partial["sync"] == changed, "expected two updates");
    let old_ack = trial.handoff("dual-initial", &[])?;
    ensure!(
        old_ack == first && trial.committed(&mut db, "old-replay", &old_ack)? == deterministic,
        "immutable replay changed"
    );
    let latest = trial.verify(&mut db, "after-old-replay", &optional, 2)?;
    ensure!(
        latest["sync"] == json!({"indexed": 0, "stale": 0, "replayed": 2}),
        "repeat sync changed index"
    );
    let mut outside = json!({});
    for (key, t, s) in [
        ("other_tenant", "outside-trial", site),
        ("other_site", tenant, "outside-trial"),
    ] {
        let stats = trial.sync(t, s)?;
        ensure!(
            stats == json!({"indexed": 0, "stale": 0, "replayed": 0}),
            "outside-scope sync admitted alerts"
        );
        outside[key] = stats;
    }
    let version: String = db.query_one("SHOW server_version", &[])?.try_get(0)?;
    let history: i64 = db
        .query_one(
            "SELECT count(*) FROM alertr.alert WHERE tenant=$1 AND site_id=$2",
            &[&tenant, &site],
        )?
        .try_get(0)?;
    ensure!(history == 4, "expected exactly two revisions per finding");
    let provider = last_cap(&optional[example_id])?;
    let mut result = revision(&root()?)?;
    let evidence = json!({
        "example": {
            "file": "alert-example.json",
            "generation": 1,
            "source_excludes": ["alertr.evidence.ingest"]
        },
        "native_input_sha256": inputs,
        "first_ack": first,
        "retry_ack": retry,
        "unavailable_ack": optional_ack,
        "input_dataset": "Scenar office 9325011",
        "selection": "All four native envelopes; Windows Security EventID 4697 matched two service installations.",
        "evidence_features": FEATURES,
        "split": "all four records in one integration batch",
        "cutoff": CUTOFFS[0],
        "scope": {"tenant": tenant, "site_id": site},
        "records": source["records"],
        "matches": object(&trial.pubs)?.len(),
        "default_and_explicitly_disabled_equal": true,
        "elasticsearch_version": trial.es.request("GET","/",None)?["version"]["number"],
        "postgres_version": version,
        "total_alert_revisions": history,
        "validation_binary_sha256": a.ecspect.as_ref().map(hash).transpose()?,
        "comparison": "Exact JSON and sorted compact UTF-8 SHA-256 for the acknowledged revisions, current_alert.alert and Elasticsearch _source.",
        "elasticsearch_query": "event.kind:alert with tenant and site.id filters",
        "outside_scope_sync": outside,
        "optional_provider": {
            "status": "unavailable",
            "executor": executor,
            "eligible_authored_tickets": 2,
            "observed_http_post_count": requests.len(),
            "http_status": 503,
            "http_receipt_sha256": sha(&receipt),
            "model_generations": 0,
            "weight_updates": 0,
            "provider": provider["provider"],
            "model_revision": provider["model_revision"],
            "request_sha256_by_finding": request_hashes
        },
        "deterministic": initial,
        "unavailable": partial,
        "after_old_replay": latest
    });
    result
        .as_object_mut()
        .context("missing revision")?
        .extend(object(&evidence)?.clone());
    save(a.out.join("dual-store-result.json"), &result)
}

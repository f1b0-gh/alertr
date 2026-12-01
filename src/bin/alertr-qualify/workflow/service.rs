use super::*;
use std::io::Read;
use std::time::{Duration, Instant};

pub(super) const INDEX: &str = "workflow-scenar";
const TEAM: &str = "00000000-0000-0000-0000-000000000020";
pub(super) fn token(len: usize) -> Result<String> {
    let mut buffer = vec![0; len];
    fs::File::open("/dev/urandom")?.read_exact(&mut buffer)?;
    Ok(hex::encode(buffer))
}
pub(super) fn ready<T>(mut probe: impl FnMut() -> Result<T>) -> Result<T> {
    let start = Instant::now();
    loop {
        match probe() {
            Ok(v) => return Ok(v),
            Err(e) if start.elapsed() >= Duration::from_secs(900) => {
                return Err(e.context("service readiness deadline"));
            }
            Err(_) => std::thread::sleep(Duration::from_secs(1)),
        }
    }
}
pub(super) struct Container {
    pub(super) id: String,
    pub(super) port: u16,
    removed: bool,
}
impl Container {
    pub(super) fn start(name: &str, port: u16, image: &str, options: &[&str]) -> Result<Self> {
        let id = String::from_utf8(output(
            child("docker", 600)
                .args([
                    "run",
                    "-d",
                    "--name",
                    name,
                    "-p",
                    &format!("127.0.0.1::{port}"),
                ])
                .args(options)
                .arg(image),
            "start disposable container",
        )?)?;
        let mut service = Self {
            id: id.trim().into(),
            port: 0,
            removed: false,
        };
        ensure!(
            alertr::codec::is_digest(&service.id),
            "invalid Docker container ID"
        );
        let address = String::from_utf8(output(
            child("docker", 600).args(["port", &service.id, &format!("{port}/tcp")]),
            "inspect bound port",
        )?)?;
        let port = address
            .trim()
            .strip_prefix("127.0.0.1:")
            .context("container port not restricted to loopback")?
            .parse()?;
        service.port = port;
        Ok(service)
    }
    pub(super) fn remove(&mut self) -> Result<()> {
        output(
            child("docker", 600).args(["rm", "-fv", &self.id]),
            "remove qualification container",
        )?;
        self.removed = true;
        Ok(())
    }
}
impl Drop for Container {
    fn drop(&mut self) {
        if !self.removed && alertr::codec::is_digest(&self.id) && self.remove().is_err() {
            eprintln!("Could not remove qualification container {}", self.id);
        }
    }
}
pub(super) fn profile(out: &Path, name: &str, mut config: Value) -> Result<PathBuf> {
    config["timeout_ms"] = json!(120000);
    config["max_in_flight"] = json!(1);
    let path = out.join(name);
    save(&path, &config)?;
    Ok(path)
}
pub(super) fn authority(a: &Args, path: &Path, bin: &Path) -> Result<()> {
    Dispatch {
        native: &a.native,
        destination: path,
        bin: bin.to_owned(),
        environment: None,
    }
    .init()
}
pub(super) struct Postgres {
    pub(super) container: Container,
    pub(super) admin: Value,
    pub(super) writer_path: PathBuf,
    pub(super) version: String,
    pub(super) migrations: Value,
}
pub(super) fn postgres(a: &Args, tag: &str, bin: &Path) -> Result<Postgres> {
    let password = token(24)?;
    let env = a.out.join("pg-bootstrap.env");
    fs::write(&env, format!("POSTGRES_PASSWORD={password}\n"))?;
    let container = Container::start(
        &format!("{tag}-pg"),
        5432,
        "postgres:19.0",
        &[
            "--env-file",
            env.to_str().context("non-UTF8 Docker env path")?,
        ],
    )?;
    let config = |user: &str, secret: &str| {
        json!({
            "destination": "postgresql",
            "connection_string": format!("host=127.0.0.1 port={} dbname=postgres user={user} password={secret} sslmode=disable",container.port)
        })
    };
    let admin = config("postgres", &password);
    let mut db = ready(|| pg(&admin))?;
    let version: String = db.query_one("SHOW server_version", &[])?.try_get(0)?;
    ensure!(
        version.split_whitespace().next() == Some("19.0"),
        "expected PostgreSQL 19.0"
    );
    authority(
        a,
        &profile(&a.out, "pg-authority.json", admin.clone())?,
        bin,
    )?;
    let writer_password = token(24)?;
    let mut migrations = fs::read_dir(&a.migrations)?
        .map(|e| Ok(e?.path()))
        .collect::<Result<Vec<_>>>()?;
    migrations.retain(|p| p.extension().is_some_and(|s| s == "sql"));
    migrations.sort();
    ensure!(
        migrations
            .iter()
            .any(|p| p.ends_with("0008_detectr_publications.sql")),
        "missing Lookout projector migration"
    );
    let mut hashes = json!({});
    let mut tx = db.transaction()?;
    for migration in migrations {
        let name = migration
            .file_name()
            .and_then(|n| n.to_str())
            .context("invalid migration filename")?;
        let bytes = fs::read(&migration)?;
        tx.batch_execute(std::str::from_utf8(&bytes)?)?;
        hashes[name] = json!(sha(&bytes));
    }
    tx.execute(
        "INSERT INTO lookout.team (id,name) VALUES ($1::text::uuid,'SOC')",
        &[&TEAM],
    )?;
    tx.execute(
        "INSERT INTO lookout.registry_tenant (tenant,team_id) VALUES ('acme',$1::text::uuid)",
        &[&TEAM],
    )?;
    // The password here consists exclusively of our random hexadecimal bytes.
    tx.batch_execute(&format!(
        "CREATE ROLE alertr_writer LOGIN PASSWORD '{writer_password}'"
    ))?;
    tx.batch_execute("GRANT USAGE ON SCHEMA alertr,lookout TO alertr_writer;
        GRANT SELECT ON alertr.ingest_binding,alertr.current_alert TO alertr_writer;
        GRANT SELECT,INSERT ON alertr.alert,alertr.alert_head,alertr.workflow_receipt TO alertr_writer;
        GRANT UPDATE(revision) ON alertr.alert_head TO alertr_writer;
        GRANT EXECUTE ON FUNCTION lookout.project_detectr(text,text,text) TO alertr_writer;")?;
    tx.commit()?;
    let writer = config("alertr_writer", &writer_password);
    let rights=pg(&writer)?.query_one("SELECT current_user::text,rolsuper,rolcreaterole,rolcreatedb,rolbypassrls,
        has_table_privilege('lookout.detectr_finding','INSERT'),has_table_privilege('alertr.ingest_binding','INSERT'),
        has_function_privilege('lookout.project_detectr(text,text,text)','EXECUTE') FROM pg_roles WHERE rolname=current_user",&[])?;
    ensure!(
        rights.try_get::<_, String>(0)? == "alertr_writer" && rights.try_get::<_, bool>(7)?,
        "wrong PostgreSQL writer identity or missing projector permission"
    );
    for i in 1..=6 {
        ensure!(
            !rights.try_get::<_, bool>(i)?,
            "workflow role has excess privileges"
        );
    }
    Ok(Postgres {
        container,
        admin,
        writer_path: profile(&a.out, "pg-writer.json", writer)?,
        version,
        migrations: hashes,
    })
}
pub(super) fn projection(admin: &Value, pubs: &Value, empty: bool) -> Result<()> {
    let mut db = pg(admin)?;
    ensure!(
        db.query_one("SELECT to_regclass('public.pipelinr_alerts') IS NULL", &[])?
            .try_get::<_, bool>(0)?,
        "unexpected raw custody table"
    );
    let rows=db.query("SELECT d.finding,a.external_id,a.revision,a.source,d.team_id::text,encode(f.payload_sha256,'hex') FROM lookout.detectr_alert_overview d JOIN lookout.alert_reference a ON a.id=d.alert_id AND a.team_id=d.team_id JOIN lookout.detectr_finding f ON f.alert_id=d.alert_id ORDER BY d.finding->>'publication_id'",&[])?;
    let totals = db.query_one(
        "SELECT count(*), count(DISTINCT finding_id) FROM alertr.alert",
        &[],
    )?;
    let expected = if empty { (0_i64, 0_i64) } else { (4, 2) };
    ensure!(
        (totals.try_get(0)?, totals.try_get(1)?) == expected
            && rows.len() == usize::try_from(expected.1)?,
        "unexpected Lookout reference or canonical revision count"
    );
    for row in rows {
        let finding: Value = row.try_get(0)?;
        let native = &pubs[string(&finding["publication_id"])?];
        ensure!(
            row.try_get::<_, String>(5)? == sha(&serde_json::to_vec(native)?),
            "Lookout native object digest changed"
        );
        for key in [
            "tenant",
            "candidate_id",
            "receipt_sha256",
            "source_event_id",
            "observed_at",
        ] {
            ensure!(
                finding[key] == native[key],
                "Lookout source changed on {key}"
            );
        }
        ensure!(
            finding["rule_id"] == native["event"]["rule"]["id"]
                && row.try_get::<_, String>(1)? == string(&native["candidate_id"])?
                && row.try_get::<_, String>(2)? == string(&native["receipt_sha256"])?
                && row.try_get::<_, String>(3)? == "detectr:acme"
                && row.try_get::<_, String>(4)? == TEAM
                && finding["advice"] == json!([]),
            "incorrect Lookout routing"
        );
    }
    Ok(())
}
pub(super) fn no_custody(es: &Elastic) -> Result<()> {
    let reply = es.request("GET", "/_cat/indices?format=json&h=index", None)?;
    let mut names = std::collections::BTreeSet::new();
    for row in array(&reply)? {
        let name = string(&row["index"])?;
        if !name.starts_with('.') {
            names.insert(name.to_owned());
        }
    }
    ensure!(
        names
            == ["-alertr", "-alertr-bindings", "-alertr-state"]
                .map(|s| format!("{INDEX}{s}"))
                .into(),
        "unexpected index names for Alertr-only delivery"
    );
    Ok(())
}

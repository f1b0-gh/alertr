pub(crate) use alertr::codec::{canonical, parse, sha};
pub(crate) use anyhow::{Context, Result, ensure};
pub(crate) use serde_json::{Value, json};
use sha2::{Digest, Sha256};
pub(crate) use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};
use std::{
    io::{self, Write},
    os::unix::fs::DirBuilderExt,
    time::Duration,
};

pub(crate) fn root() -> Result<PathBuf> {
    match std::env::var_os("ALERTR_QUALIFICATION_ROOT") {
        Some(path) => Ok(PathBuf::from(path).canonicalize()?),
        None => Ok(std::env::current_dir()?),
    }
}
pub(crate) const CUTOFFS: [&str; 3] = [
    "2025-05-12T10:00:00Z",
    "2025-05-12T10:01:00Z",
    "2025-05-12T10:02:00Z",
];
pub(crate) const FEATURES: [&str; 6] = [
    "Computer",
    "EventID",
    "EventRecordID",
    "SystemTime",
    "ServiceName",
    "ServiceFileName",
];
pub(crate) const LIMIT: usize = 32 * 1024 * 1024;

pub(crate) fn load(path: impl AsRef<Path>) -> Result<Value> {
    let path = path.as_ref();
    parse(&alertr::codec::read(path, LIMIT)?)
        .with_context(|| format!("invalid JSON in {}", path.display()))
}
pub(crate) fn save(path: impl AsRef<Path>, data: &Value) -> Result<()> {
    let mut file = fs::File::create(path)?;
    serde_json::to_writer_pretty(&mut file, data)?;
    file.write_all(b"\n")?;
    Ok(())
}
pub(crate) fn report(name: &str) -> Result<Value> {
    let bytes: &[u8] = match name {
        "native-result.json" => include_bytes!("../../../qualification/native-result.json"),
        "dual-store-result.json" => include_bytes!("../../../qualification/dual-store-result.json"),
        "siem-destination-result.json" => {
            include_bytes!("../../../qualification/siem-destination-result.json")
        }
        _ => anyhow::bail!("unknown qualification baseline {name}"),
    };
    parse(bytes)
}
pub(crate) fn hash(path: impl AsRef<Path>) -> Result<String> {
    let mut file = fs::File::open(path)?;
    let mut digest = Sha256::new();
    io::copy(&mut file, &mut digest)?;
    Ok(hex::encode(digest.finalize()))
}
pub(crate) fn fresh(path: &Path) -> Result<()> {
    fs::DirBuilder::new()
        .mode(0o700)
        .create(path)
        .with_context(|| format!("creating fresh {}", path.display()))
}
pub(crate) fn string(v: &Value) -> Result<&str> {
    v.as_str().context("expected a string")
}
pub(crate) fn array(v: &Value) -> Result<&[Value]> {
    v.as_array().map(Vec::as_slice).context("expected an array")
}
pub(crate) fn object(v: &Value) -> Result<&serde_json::Map<String, Value>> {
    v.as_object().context("expected an object")
}
pub(crate) fn ndjson(input: &[u8]) -> Result<Vec<Value>> {
    std::str::from_utf8(input)?
        .lines()
        .map(|line| parse(line.as_bytes()))
        .collect()
}
pub(crate) fn by_id(rows: &[Value], pointer: &str) -> Result<Value> {
    let mut docs = serde_json::Map::new();
    for row in rows {
        let id = row
            .pointer(pointer)
            .and_then(Value::as_str)
            .context("missing document identity")?;
        ensure!(
            docs.insert(id.into(), row.clone()).is_none(),
            "duplicate document identity"
        );
    }
    Ok(Value::Object(docs))
}
pub(crate) fn revisions(docs: &Value) -> Result<Value> {
    object(docs)?
        .iter()
        .map(|(k, v)| Ok((k.clone(), Value::from(string(&v["alertr"]["revision"])?))))
        .collect()
}
pub(crate) fn digests(docs: &Value) -> Result<Value> {
    object(docs)?
        .iter()
        .map(|(k, v)| Ok((k.clone(), Value::from(sha(&canonical(v)?)))))
        .collect()
}
pub(crate) fn verify_native(dir: &Path) -> Result<Value> {
    let reference = report("native-result.json")?;
    for (name, digest) in object(&reference["files"])? {
        ensure!(
            hash(dir.join(name))? == string(digest)?,
            "native fixture differs on {name}"
        );
    }
    Ok(reference)
}
pub(crate) fn native_events(doc: &Value, native: &Value, binding: &Value) -> Result<()> {
    ensure!(
        object(native)?.iter().all(|(k, v)| doc.get(k) == Some(v)),
        "native event changed"
    );
    ensure!(
        doc["tenant"] == binding["tenant"] && doc["site"]["id"] == binding["site_id"],
        "scope changed"
    );
    ensure!(
        doc["alertr"]["evidence"]["ingest"] == *binding,
        "ingest binding changed"
    );
    Ok(())
}
pub(crate) fn last_cap(doc: &Value) -> Result<&Value> {
    array(&doc["alertr"]["capabilities"])?
        .last()
        .context("missing capability")
}
pub(crate) fn child(program: impl AsRef<std::ffi::OsStr>, seconds: u64) -> Command {
    let mut command = Command::new("timeout");
    command
        .arg("--kill-after=5")
        .arg(seconds.to_string())
        .arg(program);
    command
}
pub(crate) fn output(command: &mut Command, label: &str) -> Result<Vec<u8>> {
    let run = command
        .output()
        .with_context(|| format!("launching {label}"))?;
    ensure!(run.status.success(), "{label} exited with {}", run.status);
    Ok(run.stdout)
}
pub(crate) fn binary() -> Result<PathBuf> {
    if let Some(bin) = std::env::var_os("ALERTR_BIN") {
        return Ok(fs::canonicalize(bin)?);
    }
    Ok(std::env::current_exe()?.with_file_name("alertr"))
}
pub(crate) fn revision(workspace: &Path) -> Result<Value> {
    if !workspace.ancestors().any(|p| p.join(".jj").is_dir())
        || Command::new("jj").arg("--version").output().is_err()
    {
        let git = |args: &[&str]| -> Result<String> {
            let bytes = output(
                child("git", 30).current_dir(workspace).args(args),
                "Git provenance",
            )?;
            Ok(String::from_utf8(bytes)?.trim_end().to_owned())
        };
        return Ok(json!({
            "workspace": git(&["rev-parse","--abbrev-ref","HEAD"])?,
            "source_revision": git(&["rev-parse","HEAD"])?,
            "vcs": "git"
        }));
    }
    let jj = |template: &str| -> Result<String> {
        let data = output(
            child("jj", 30).current_dir(workspace).args([
                "log",
                "--ignore-working-copy",
                "-r",
                "@",
                "--no-graph",
                "-T",
                template,
            ]),
            "jj log",
        )?;
        Ok(String::from_utf8(data)?)
    };
    Ok(json!({
        "workspace": jj("working_copies.filter(|w| w.current_workspace()).map(|w| w.name())")?,
        "source_revision": jj("parents.first().commit_id()")?
    }))
}

pub(crate) struct Elastic {
    origin: String,
    key: Option<String>,
    pub(crate) index: String,
    client: reqwest::blocking::Client,
}
impl Elastic {
    pub(crate) fn new(profile: &Value, index: String) -> Result<Self> {
        let origin = url::Url::parse(string(&profile["endpoint"])?)?;
        ensure!(
            matches!(origin.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"))
                && matches!(origin.scheme(), "http" | "https")
                && origin.username().is_empty()
                && origin.password().is_none()
                && origin.query().is_none()
                && origin.fragment().is_none()
                && origin.path() == "/",
            "expected a loopback Elasticsearch origin"
        );
        let key = profile
            .get("api_key")
            .filter(|v| !v.is_null())
            .map(string)
            .transpose()?
            .map(String::from);
        ensure!(
            key.is_none() || origin.scheme() == "https",
            "API keys require HTTPS"
        );
        ensure!(
            !index.is_empty()
                && index
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b)),
            "invalid index name"
        );
        let client = reqwest::blocking::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(30))
            .build()?;
        Ok(Self {
            origin: origin.as_str().trim_end_matches('/').into(),
            index,
            key,
            client,
        })
    }
    pub(crate) fn request(&self, method: &str, path: &str, body: Option<Value>) -> Result<Value> {
        let mut req = self
            .client
            .request(method.parse()?, format!("{}{path}", self.origin));
        if let Some(key) = &self.key {
            req = req.header("Authorization", format!("ApiKey {key}"));
        }
        if let Some(body) = body {
            req = req.json(&body);
        }
        let reply = req.send()?.error_for_status()?;
        use std::io::Read;
        let mut data = Vec::new();
        reply.take((LIMIT + 1) as u64).read_to_end(&mut data)?;
        ensure!(data.len() <= LIMIT, "oversized search result");
        parse(&data)
    }
}
pub(crate) fn pg(profile: &Value) -> Result<postgres::Client> {
    let mut config = string(&profile["connection_string"])?.parse::<postgres::Config>()?;
    config.connect_timeout(Duration::from_secs(3));
    Ok(config.connect(postgres::NoTls)?)
}
pub(crate) enum Target {
    Pg(Value),
    Es(Elastic),
}
impl Target {
    pub(crate) fn search(
        &self,
        tenant: &str,
        site: &str,
        generation: Option<i64>,
    ) -> Result<Value> {
        let mut docs = json!({});
        match self {
            Self::Pg(profile)=>{
                for row in pg(profile)?.query("SELECT finding_id,alert,generation::bigint FROM alertr.current_alert WHERE tenant=$1 AND site_id=$2 AND alert#>>'{event,kind}'='alert'",&[&tenant,&site])?{
                    let id:String=row.try_get(0)?;
                    ensure!(Some(row.try_get(2)?)==generation,"unexpected PostgreSQL generation");
                    docs[id]=row.try_get(1)?;
                }
            }
            Self::Es(es)=>{
                let index=format!("{}-alertr",es.index);
                es.request("POST",&format!("/{index}/_refresh"),None)?;
                let result=es.request("POST",&format!("/{index}/_search"),Some(json!({
                    "query": {
                        "bool": {
                            "filter": [
                                {"term": {"tenant": tenant}},
                                {"term": {"site.id": site}},
                                {"term": {"event.kind": "alert"}}
                            ]
                        }
                    },
                    "track_total_hits": true,
                    "version": true
                })))?;
                let hits=&result["hits"];
                for hit in array(&hits["hits"])?{
                    let id=string(&hit["_id"])?;
                    ensure!(hit["_id"]==hit["_source"]["event"]["id"] && hit["_version"].as_i64()==generation,"unexpected Elasticsearch head");
                    docs[id]=hit["_source"].clone();
                }
                ensure!(hits["total"]==json!({"relation": "eq", "value": object(&docs)?.len()}),"incomplete search");
            }
        }
        Ok(docs)
    }
}
pub(crate) fn stopped(profile: &Value, container: Option<&str>) -> Result<()> {
    if let Some(id) = container {
        ensure!(
            String::from_utf8(output(
                child("docker", 600).args(["inspect", "--format", "{{.State.Status}}", id]),
                "inspect PostgreSQL"
            )?)?
            .trim()
                == "exited",
            "PostgreSQL container must be stopped"
        );
    }
    let conf = string(&profile["connection_string"])?.parse::<postgres::Config>()?;
    ensure!(
        !conf.get_hosts().is_empty(),
        "offline PostgreSQL must have an explicit host"
    );
    // Require a transport failure. A refused login or TLS failure still proves reachability.
    for (i, host) in conf.get_hosts().iter().enumerate() {
        let ports = conf.get_ports();
        let port = ports
            .get(i)
            .or_else(|| ports.first())
            .copied()
            .unwrap_or(5432);
        let reachable = match host {
            postgres::config::Host::Tcp(addr) => {
                use std::net::{TcpStream, ToSocketAddrs};
                let addresses = (addr.as_str(), port).to_socket_addrs()?.collect::<Vec<_>>();
                ensure!(!addresses.is_empty(), "offline host did not resolve");
                addresses
                    .iter()
                    .any(|a| TcpStream::connect_timeout(a, Duration::from_secs(2)).is_ok())
            }
            postgres::config::Host::Unix(path) => {
                std::os::unix::net::UnixStream::connect(path.join(format!(".s.PGSQL.{port}")))
                    .is_ok()
            }
        };
        ensure!(!reachable, "PostgreSQL still reachable");
    }
    Ok(())
}

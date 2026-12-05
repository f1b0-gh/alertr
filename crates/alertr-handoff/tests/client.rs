use std::{
    fs, io,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

use alertr_handoff::{Client, Config, Error, MAX_PAYLOAD_BYTES, validate_alert};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
const PAYLOAD: &str = "{\"π\":\"雪\"}\n";
const DIGEST: &str = "698a07021cec58bf8a6eb7ed9b7b82093200c1a71b65b041246bfd074ca47ea4";
const TENANT: &str = "Tenant_4";
const ID: &str = "event.A-2";

struct Stub {
    dir: TempDir,
    bin: PathBuf,
}
impl Stub {
    fn new() -> Result<Self> {
        let dir = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()?;
        let bin = dir.path().join("alertr stub");
        let executable =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/alertr-stub.sh");
        std::os::unix::fs::symlink(executable, &bin)?;
        let s = Self { dir, bin };
        s.script(
            "cat > \"$dir/request\"; printf '%s\\n' \"$@\" > \"$dir/argv\"; cat \"$dir/reply\"",
        )?;
        Ok(s)
    }
    fn script(&self, body: &str) -> Result {
        fs::write(self.file("behavior"), body)?;
        Ok(())
    }
    fn file(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }
    fn client(&self, profile: Option<PathBuf>) -> Result<Client> {
        Ok(Client::new(Config {
            alertr: self.bin.clone(),
            destination: profile,
            binding: "c".repeat(64),
        })?)
    }
    fn reply(&self, v: &Value) -> Result {
        Ok(fs::write(self.file("reply"), serde_json::to_vec(v)?)?)
    }
}

fn ack(status: &str) -> Value {
    json!({"format":"alertr.stream-ack/1","binding":"c".repeat(64),"tenant":TENANT,"id":ID,"payload_sha256":DIGEST,"status":status})
}

#[test]
fn config_and_record_validation_precede_process_spawn() -> Result {
    let c = Config {
        alertr: "/missing/alertr".into(),
        destination: None,
        binding: "a".repeat(64),
    };
    let valid = serde_json::to_value(&c)?;
    for (field, bad) in [
        ("alertr", json!("relative")),
        ("destination", json!("./relative")),
        ("binding", json!("F".repeat(64))),
        ("binding", json!("a".repeat(63))),
        ("endpoint", json!("hidden")),
    ] {
        let mut v = valid.clone();
        v[field] = bad;
        assert!(serde_json::from_value::<Config>(v).is_err());
    }
    let mut invalid = c.clone();
    invalid.alertr = PathBuf::from("a");
    assert!(matches!(Client::new(invalid), Err(Error::InvalidPath)));
    let invalid = Config {
        binding: "wrong".into(),
        ..c
    };
    assert!(matches!(Client::new(invalid), Err(Error::InvalidBinding)));
    for bad in ["", "a:b", "wrong/tenant", "snow雪", &"a".repeat(129)] {
        assert!(matches!(
            validate_alert(bad, ID, ""),
            Err(Error::InvalidIdentity)
        ));
        assert!(matches!(
            validate_alert(TENANT, bad, ""),
            Err(Error::InvalidIdentity)
        ));
    }
    assert!(validate_alert(&"t".repeat(128), &"-_.".repeat(42), "").is_ok());
    assert!(matches!(
        validate_alert(TENANT, ID, "x\0y"),
        Err(Error::InvalidPayload)
    ));
    assert!(matches!(
        validate_alert(TENANT, ID, &"é".repeat(MAX_PAYLOAD_BYTES / 2 + 1)),
        Err(Error::InvalidPayload)
    ));
    Ok(())
}

#[tokio::test]
async fn sends_only_opaque_destination_and_exact_utf8_envelope() -> Result {
    let s = Stub::new()?;
    let profile = s.file("nonexistent secret profile");
    let client = s.client(Some(profile.clone()))?;
    assert_eq!(client.binding(), "c".repeat(64));
    let identity = json!({"format":"alertr.stream-identity/1","binding":client.binding()});
    s.reply(&identity)?;
    client.verify_identity().await?;
    assert!(fs::read(s.file("request"))?.is_empty());
    assert_eq!(
        fs::read_to_string(s.file("argv"))?,
        format!(
            "--destination\n{}\nstream-delivery\nidentity\n",
            profile.display()
        )
    );
    for status in ["created", "already_present"] {
        s.reply(&ack(status))?;
        client.publish(TENANT, ID, PAYLOAD).await?;
    }
    assert_eq!(
        fs::read_to_string(s.file("argv"))?,
        format!(
            "--destination\n{}\nstream-delivery\npublish\n",
            profile.display()
        )
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&fs::read(s.file("request"))?)?,
        json!({"format":"alertr.stream-request/1","binding":client.binding(),"tenant":TENANT,"id":ID,"payload":PAYLOAD})
    );
    for (status, present) in [("present", true), ("absent", false)] {
        s.reply(&ack(status))?;
        assert_eq!(
            s.client(None)?.reconcile(TENANT, ID, PAYLOAD).await?,
            present
        );
    }
    assert_eq!(
        fs::read_to_string(s.file("argv"))?,
        "stream-delivery\nreconcile\n"
    );
    Ok(())
}

#[tokio::test]
async fn denies_mismatch_by_field_operation_and_closed_receipt_schema() -> Result {
    let s = Stub::new()?;
    let c = s.client(None)?;
    for (key, value) in [
        ("format", "alertr.stream-identity/1"),
        ("binding", &"d".repeat(64)),
        ("tenant", "other"),
        ("id", "another"),
        ("payload_sha256", &"0".repeat(64)),
        ("status", "present"),
        ("status", "absent"),
        ("status", "unknown"),
    ] {
        let mut changed = ack("created");
        changed[key] = json!(value);
        s.reply(&changed)?;
        assert!(c.publish(TENANT, ID, PAYLOAD).await.is_err(), "{key}");
    }
    for status in ["created", "already_present", "unknown"] {
        s.reply(&ack(status))?;
        assert!(matches!(
            c.reconcile(TENANT, ID, PAYLOAD).await,
            Err(Error::InvalidStatus)
        ));
    }
    let compact = serde_json::to_string(&ack("created"))?;
    let mut extra = ack("created");
    extra["credential"] = json!("opaque");
    for bytes in [
        format!("{compact}\n{compact}").into_bytes(),
        compact.replacen('{', "{\"id\":\"dup\",", 1).into_bytes(),
        b"{} trailing".to_vec(),
        serde_json::to_vec(&extra)?,
        vec![0xff],
        Vec::new(),
    ] {
        fs::write(s.file("reply"), bytes)?;
        let error = c
            .publish(TENANT, ID, PAYLOAD)
            .await
            .err()
            .ok_or("invalid receipt was accepted")?;
        assert!(matches!(error, Error::InvalidReceipt { .. }));
        assert!(
            std::error::Error::source(&error)
                .is_some_and(|source| source.is::<serde_json::Error>())
        );
        assert!(!error.to_string().contains("credential"));
    }
    s.reply(&json!({"format":"alertr.stream-identity/1","binding":"d".repeat(64)}))?;
    assert!(matches!(
        c.verify_identity().await,
        Err(Error::BindingMismatch)
    ));
    s.reply(&ack("created"))?;
    assert!(c.verify_identity().await.is_err());
    Ok(())
}

#[tokio::test]
async fn worst_case_escape_expansion_is_accepted_at_payload_limit() -> Result {
    let s = Stub::new()?;
    let c = s.client(None)?;
    let payload = "\u{0001}".repeat(MAX_PAYLOAD_BYTES);
    let mut reply = ack("created");
    let mut digest = String::new();
    use std::fmt::Write as _;
    for byte in Sha256::digest(payload.as_bytes()) {
        write!(&mut digest, "{byte:02x}")?;
    }
    reply["payload_sha256"] = json!(digest);
    s.reply(&reply)?;
    c.publish(TENANT, ID, &payload).await?;
    let wire = fs::read(s.file("request"))?;
    assert!(wire.len() > 6 * MAX_PAYLOAD_BYTES && wire.len() <= 6 * MAX_PAYLOAD_BYTES + 4096);
    assert_eq!(serde_json::from_slice::<Value>(&wire)?["payload"], payload);
    Ok(())
}

#[tokio::test]
async fn lost_reply_leaves_an_immutable_record_reconcilable() -> Result {
    let s = Stub::new()?;
    let c = s.client(None)?;
    s.script("case \"$2\" in publish) cat > \"$dir/committed\"; exit 7;; reconcile) cat > \"$dir/retry\"; cmp \"$dir/committed\" \"$dir/retry\" >/dev/null; cat \"$dir/reply\";; esac")?;
    let result = c.publish(TENANT, ID, PAYLOAD).await;
    assert!(
        matches!(result,Err(Error::Exit(status)) if status.code()==Some(7)),
        "{result:?}"
    );
    s.reply(&ack("present"))?;
    assert!(c.reconcile(TENANT, ID, PAYLOAD).await?);
    assert!(c.reconcile(TENANT, ID, "changed payload").await.is_err());
    Ok(())
}

#[tokio::test]
async fn response_cap_and_nonzero_exit_are_enforced_even_for_valid_json() -> Result {
    let s = Stub::new()?;
    let c = s.client(None)?;
    let v = serde_json::to_string(&ack("created"))?;
    let padded = format!("{v}{}", " ".repeat(4096 - v.len()));
    fs::write(s.file("reply"), padded.as_bytes())?;
    c.publish(TENANT, ID, PAYLOAD).await?;
    fs::write(s.file("reply"), format!("{padded} "))?;
    assert!(matches!(
        c.publish(TENANT, ID, PAYLOAD).await,
        Err(Error::ResponseLimit)
    ));
    s.script("cat >/dev/null; cat \"$dir/reply\"; printf 'private test data' >&2; exit 4")?;
    s.reply(&ack("created"))?;
    assert!(
        matches!(c.publish(TENANT,ID,PAYLOAD).await,Err(Error::Exit(status)) if status.code()==Some(4))
    );
    Ok(())
}

async fn wait_for_file(path: &Path) -> Result {
    tokio::time::timeout(std::time::Duration::from_secs(8), async {
        while !path.try_exists()? {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        Ok::<(), io::Error>(())
    })
    .await??;
    Ok(())
}

#[tokio::test]
async fn cancelling_caller_closes_pipes_kills_group_and_reaps_leader() -> Result {
    let s = Stub::new()?;
    let c = s.client(None)?;
    s.script("cat >/dev/null; (sleep .4; touch \"$dir/leak\") & echo $$ > \"$dir/pid\"; sleep 20")?;
    let task = tokio::spawn(async move { c.publish(TENANT, ID, PAYLOAD).await });
    wait_for_file(&s.file("pid")).await?;
    let pid: i32 = fs::read_to_string(s.file("pid"))?.trim().parse()?;
    let pid = rustix::process::Pid::from_raw(pid)
        .ok_or_else(|| io::Error::other("invalid fixture pid"))?;
    task.abort();
    assert!(task.await.is_err_and(|e| e.is_cancelled()));
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while rustix::process::test_kill_process(pid) != Err(rustix::io::Errno::SRCH) {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await
        }
    })
    .await?;
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    assert!(!s.file("leak").try_exists()?);
    Ok(())
}

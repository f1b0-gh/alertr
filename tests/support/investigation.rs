//! Optional live CLI acceptance against an operator-selected Ladyness binary.
use anyhow::{Context, Result, ensure};
use serde_json::Value;
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
};

pub struct Journey {
    dir: tempfile::TempDir,
    destination: String,
    ladyness: PathBuf,
}
fn run(mut cmd: Command) -> Result<Value> {
    let out = cmd.output()?;
    ensure!(
        out.status.success(),
        "host CLI failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(serde_json::from_slice(&out.stdout)?)
}
impl Journey {
    pub fn new(destination: &str, ladyness: &Path) -> Result<Self> {
        let dir = tempfile::tempdir()?;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
        let scope = dir.path().join("scope.json");
        fs::write(
            &scope,
            br#"{"tenant":"acme","site":"north","audience":"analysts"}"#,
        )?;
        fs::set_permissions(scope, fs::Permissions::from_mode(0o600))?;
        Ok(Self {
            dir,
            destination: destination.into(),
            ladyness: ladyness.into(),
        })
    }
    fn alertr(&self, op: &str) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_alertr"));
        c.args([
            "--destination",
            &self.destination,
            "investigation",
            op,
            "--scope-file",
        ])
        .arg(self.dir.path().join("scope.json"));
        c
    }
    fn ladyness(&self, args: &[&str]) -> Command {
        let mut c = Command::new(&self.ladyness);
        c.args(["investigation", "--root"])
            .arg(self.dir.path())
            .arg("--scope-file")
            .arg(self.dir.path().join("scope.json"))
            .args(args);
        c
    }
    pub fn review(&self, finding: &str, rev: &str, expected: &Value) -> Result<()> {
        let path = self.dir.path().join("input.json");
        let mut cmd = self.alertr("export");
        cmd.args(["--finding-id", finding, "--source-revision", rev]);
        let manifest = run(cmd)?;
        ensure!(
            &manifest == expected,
            "wire example differs from exported snapshot"
        );
        fs::write(&path, serde_json::to_vec(&manifest)?)?;
        let mut cmd = self.ladyness(&["open", "--manifest"]);
        cmd.arg(&path);
        let opened = run(cmd)?;
        let view = opened["view_id"].as_str().context("missing view")?;
        let args = [
            "draft",
            "--view",
            view,
            "--call-id",
            "trial",
            "--title",
            "Service installed",
            "--body",
            "Windows recorded the installation of AshLogRotate. Which deployment receipt authorized it?",
        ];
        let draft = run(self.ladyness(&args))?;
        ensure!(draft == run(self.ladyness(&args))?, "draft replay changed");
        let digest = draft["proposal_digest"]
            .as_str()
            .context("missing proposal")?;
        let review = run(self.ladyness(&[
            "review",
            "--view",
            view,
            "--digest",
            digest,
            "--decision",
            "accept",
            "--reviewer",
            "fixture-analyst",
        ]))?;
        fs::write(
            self.dir.path().join("review.json"),
            serde_json::to_vec(&review)?,
        )?;
        let summary = run(self.ladyness(&["inspect", "--view", view]))?;
        ensure!(
            summary["session_id"] == opened["session_id"]
                && summary["turns"] == 0
                && summary["reviews"]
                    .as_array()
                    .is_some_and(|r| r.len() == 1 && r[0] == review),
            "unexpected model-free review history"
        );
        self.check("current")
    }
    pub fn check(&self, status: &str) -> Result<()> {
        let mut cmd = self.alertr("inspect");
        cmd.arg("--review").arg(self.dir.path().join("review.json"));
        let displayed = run(cmd)?;
        ensure!(
            displayed["revision_status"] == status
                && displayed["review"]["decision"] == "accepted"
                && displayed["cited_facts"]
                    .as_array()
                    .is_some_and(|items| items.iter().any(|f| f["value"] == "AshLogRotate")),
            "incorrect reviewed evidence or revision status"
        );
        Ok(())
    }
}

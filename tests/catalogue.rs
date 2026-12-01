use alertr::catalogue;
use anyhow::Result;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

fn fake_inspector(path: &Path) -> Result<()> {
    fs::write(
        path,
        concat!(
            "#!/bin/sh\n",
            "printf '%s' '{\"format_version\":1,\"ecs_version\":\"9.5.0\",",
            "\"entries\":[{\"id\":\"release\",\"kind\":\"release\",\"module\":\"release/main.ncl\"}]}'\n"
        ),
    )?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

#[test]
fn catalogue_staging_is_complete_and_exclusive() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let source = dir.path().join("source");
    let staged = dir.path().join("staged");
    let inspector = dir.path().join("inspector");
    fake_inspector(&inspector)?;
    for area in ["catalogue", "reference", "correspondences"] {
        fs::create_dir_all(source.join(area))?;
    }
    fs::write(source.join("catalogue/manifest.ncl"), "{}\n")?;
    assert!(catalogue::stage(&source, &staged, &inspector).is_err());
    assert!(!staged.exists());
    fs::create_dir_all(source.join("crates/ecspect-core/reference"))?;
    catalogue::stage(&source, &staged, &inspector)?;
    assert_eq!(
        fs::read(staged.join("catalogue/detectr-original-manifest.ncl"))?,
        b"{}\n"
    );
    assert_eq!(
        fs::read(staged.join("catalogue/datasets/detect/native_matches.ncl"))?,
        include_bytes!("../schema/native_matches.ncl")
    );
    assert!(catalogue::stage(&source, &staged, &inspector).is_err());
    assert!(catalogue::stage(&source, &source.join("catalogue/nested"), &inspector).is_err());
    assert!(!source.join("catalogue/nested").exists());
    Ok(())
}

#[test]
fn validation_binds_each_record_and_the_selected_dataset() -> Result<()> {
    use serde_json::json;
    let dir = tempfile::tempdir()?;
    let checker = dir.path().join("checker");
    let report = dir.path().join("report");
    fs::write(
        &checker,
        concat!(
            "#!/bin/sh\nset -eu\n",
            "test \"$1\" = check-data && test \"$3\" = release && ",
            "test \"$4\" = datasets/detect/native_matches && test \"$5\" = sigma_match || exit 7\n",
            "test \"$(cat \"$6\")\" = '{\"event\":1}' || exit 8\n",
            "cat \"${0%/*}/report\"\n"
        ),
    )?;
    fs::set_permissions(&checker, fs::Permissions::from_mode(0o700))?;
    let items = [json!({"event":1})];
    let row = json!({"kind":"record","line":1,"valid":true,"dataset":"detectr.matches","selection":"sigma_match","source_fingerprint":"source"});
    let summary = json!({"kind":"summary","complete":true,"examined":1,"accepted":1,"refused":0,"dataset":"detectr.matches","selection":"sigma_match","source_fingerprint":"source","configuration":{"id":"datasets/detect/native_matches","evaluated_sha256":"2c62cf0a7a3b9000944736ecf870da5c5f809f9ee932bcba974c746beabd477f"}});
    let validate = || catalogue::validate(&checker, dir.path(), dir.path(), &items, 5);
    fs::write(&report, format!("{row}\n{summary}\n"))?;
    assert_eq!(validate()?, summary);
    let mut wrong_row = row.clone();
    wrong_row["source_fingerprint"] = json!("other");
    fs::write(&report, format!("{wrong_row}\n{summary}\n"))?;
    assert!(validate().is_err());
    let mut wrong_dataset = summary.clone();
    wrong_dataset["configuration"]["evaluated_sha256"] = json!("other");
    fs::write(&report, format!("{row}\n{wrong_dataset}\n"))?;
    assert!(validate().is_err());
    fs::write(&report, format!("{row}\n{row}\n{summary}\n"))?;
    assert!(validate().is_err());
    Ok(())
}

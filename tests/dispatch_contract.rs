use alertr::{codec, dispatch::native_objects};
use clap::Parser;

#[derive(Parser)]
struct ProcessCli {
    #[command(flatten)]
    process: alertr::dispatch::Process,
}

#[test]
fn guarded_decision_file_requires_an_independently_supplied_pin() {
    let args = [
        "alertr",
        "--binding",
        "b",
        "--match-receipt",
        "m",
        "--raw-receipt",
        "r",
        "--raw",
        "data",
        "--findings",
        "f",
        "--cutoff",
        "1970-01-01T00:00:20Z",
    ];
    let pin = "f".repeat(64);
    for (extra, valid) in [
        (vec![], true),
        (vec!["--guarded-decisions", "decisions"], false),
        (vec!["--guarded-decisions-sha256", &pin], false),
        (
            vec![
                "--guarded-decisions",
                "decisions",
                "--guarded-decisions-sha256",
                &pin,
            ],
            true,
        ),
    ] {
        assert_eq!(
            ProcessCli::try_parse_from(args.into_iter().chain(extra)).is_ok(),
            valid
        );
    }
}

#[test]
fn raw_publications_keep_the_exact_lookout_bytes() -> anyhow::Result<()> {
    let source = "[ \r\n {\"é\": \"\\u0041\"},\t{  \"b\":2 } \n]";
    let rows = native_objects(source.as_bytes())?;
    assert_eq!(rows[0].1, "{\"é\": \"\\u0041\"}");
    assert_eq!(rows[1].1, "{  \"b\":2 }");
    assert_eq!(rows[0].0["é"], "A");
    assert!(native_objects(b"[]")?.is_empty());
    Ok(())
}

#[test]
fn malformed_arrays_never_acknowledge() {
    for input in [
        "",
        "{}",
        "[[]]",
        "[{},]",
        "[{}{}]",
        "[{}] true",
        "[{\"nested\":{\"a\":0,\"a\":1}}]",
    ] {
        assert!(native_objects(input.as_bytes()).is_err(), "{input}");
    }
    let too_large = format!("[{{\"v\":\"{}\"}}]", "é".repeat(4096));
    assert!(native_objects(too_large.as_bytes()).is_err());
    let too_many = format!("[{}]", vec!["{}"; 4097].join(","));
    assert!(native_objects(too_many.as_bytes()).is_err());
}

#[test]
fn canonical_json_is_sorted_recursively_and_hashes_utf8() -> anyhow::Result<()> {
    let value = codec::parse(br#"{"z":[{"y":0,"x":1}],"a":"\u00e9"}"#)?;
    assert_eq!(
        codec::canonical(&value)?,
        "{\"a\":\"é\",\"z\":[{\"x\":1,\"y\":0}]}".as_bytes()
    );
    assert!(codec::parse(br#"{"data":[{"x":0,"x":1}]}"#).is_err());
    Ok(())
}

#[test]
fn batch_consultation_budget_is_opt_in_and_positive() {
    let args = [
        "alertr",
        "--binding",
        "b",
        "--match-receipt",
        "m",
        "--raw-receipt",
        "r",
        "--raw",
        "data",
        "--findings",
        "f",
        "--cutoff",
        "1970-01-01T00:00:20Z",
        "--foundation-executor",
        "cfg",
        "--consultation-budget",
    ];
    assert!(ProcessCli::try_parse_from(args.into_iter().chain(["90"])).is_ok());
    assert!(ProcessCli::try_parse_from(args.into_iter().chain(["0"])).is_err());
}

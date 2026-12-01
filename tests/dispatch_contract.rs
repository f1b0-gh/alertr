use alertr::{codec, dispatch::native_objects};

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

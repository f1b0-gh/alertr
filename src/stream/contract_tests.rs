use super::transport::{Alert, Delivery, Error, MAX_PAYLOAD_BYTES};
use crate::store::Destination;

#[test]
fn validates_identity_and_payload_before_io() -> Result<(), Error> {
    let alert = Alert::new("tenant".into(), "id".into(), "{}".into())?;
    assert_eq!(alert.tenant(), "tenant");
    assert!(Alert::new("".into(), "id".into(), "{}".into()).is_err());
    assert!(Alert::new("tenant/other".into(), "id".into(), "{}".into()).is_err());
    assert!(
        Alert::new(
            "tenant".into(),
            "id".into(),
            "a".repeat(MAX_PAYLOAD_BYTES + 1)
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn rejects_unbounded_configuration() {
    let config = Destination::Elasticsearch {
        endpoint: "http://127.0.0.1:9200".into(),
        index: "alerts".into(),
        api_key: None,
        timeout_ms: 0,
        max_in_flight: 1,
    };
    assert!(matches!(
        Delivery::new(config),
        Err(Error::InvalidConfig(_))
    ));
}

#[test]
fn destination_binding_excludes_credentials_and_operational_limits() -> Result<(), Error> {
    let postgres = |password, timeout_ms| Destination::Postgres {
        connection_string: format!("host=localhost user=app dbname=alerts password={password}"),
        timeout_ms,
        max_in_flight: 1,
    };
    assert_eq!(
        postgres("old", 10).identity()?,
        postgres("new", 20).identity()?
    );
    assert!(!postgres("secret", 10).identity()?.contains("secret"));
    let elastic = |key| Destination::Elasticsearch {
        endpoint: "https://example.com".into(),
        index: "alerts".into(),
        api_key: Some(key),
        timeout_ms: 10,
        max_in_flight: 1,
    };
    assert_eq!(
        elastic("old".into()).identity()?,
        elastic("new".into()).identity()?
    );
    Ok(())
}

#[test]
fn rejects_tls_downgrade_and_destination_redirection() {
    let postgres = Destination::Postgres {
        connection_string: "host=localhost user=app dbname=alerts sslmode=require".into(),
        timeout_ms: 100,
        max_in_flight: 1,
    };
    assert!(matches!(
        Delivery::new(postgres),
        Err(Error::InvalidConfig(_))
    ));
    for endpoint in [
        "http://user:secret@localhost",
        "http://localhost/proxy",
        "http://localhost?token=secret",
    ] {
        let config = Destination::Elasticsearch {
            endpoint: endpoint.into(),
            index: "alerts".into(),
            api_key: None,
            timeout_ms: 100,
            max_in_flight: 1,
        };
        assert!(matches!(
            Delivery::new(config),
            Err(Error::InvalidConfig(_))
        ));
    }
}

#[derive(Debug, thiserror::Error)]
enum TestError {
    #[error("request finished before the test server accepted it")]
    PrematureCompletion,
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Delivery(#[from] Error),
}

#[tokio::test]
async fn stalled_http_is_bounded_and_capacity_recovers() -> Result<(), TestError> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let endpoint = format!("http://{}", listener.local_addr()?);
    let delivery = Delivery::new(Destination::Elasticsearch {
        endpoint,
        index: "alerts".into(),
        api_key: None,
        timeout_ms: 50,
        max_in_flight: 1,
    })?;
    let alert = Alert::new("tenant".into(), "id".into(), "payload".into())?;
    let first = delivery.publish(&alert);
    tokio::pin!(first);
    // Accept only after the first request is admitted and actively polled.
    tokio::select! {
        _result = &mut first => return Err(TestError::PrematureCompletion),
        accepted = listener.accept() => {
            let (_stream, _) = accepted?;
            assert!(matches!(delivery.publish(&alert).await, Err(Error::Busy)));
            assert!(matches!(first.await, Err(Error::Deadline(_)) | Err(Error::Http(_))));
        }
    }
    // A later request reaches the transport, proving the permit was released.
    assert!(!matches!(delivery.publish(&alert).await, Err(Error::Busy)));
    Ok(())
}

#[test]
fn example_configuration_has_stable_wire_names() -> Result<(), Error> {
    let pg: Destination =
        serde_json::from_str(include_str!("../../tests/fixtures/stream/postgresql.json"))?;
    let es: Destination = serde_json::from_str(include_str!(
        "../../tests/fixtures/stream/elasticsearch.json"
    ))?;
    assert!(matches!(pg, Destination::Postgres { .. }));
    assert!(matches!(es, Destination::Elasticsearch { .. }));
    assert!(serde_json::from_str::<Destination>(r#"{"destination":"postgresql","connection_string":"","timeout_ms":10,"max_in_flight":1,"surprise":true}"#).is_err());
    Ok(())
}

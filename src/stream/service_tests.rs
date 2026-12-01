use super::transport::{Alert, Delivery, Error, PublishOutcome, ReconcileOutcome};
use crate::store::Destination;

use super::fault_tests::{Fault, Proxy, Service};
use anyhow::Result;
async fn qualify(config: Destination) -> Result<()> {
    let delivery = Delivery::new(config)?;
    let suffix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos();
    let id = format!("case-{suffix}");
    let alert = Alert::new("tenant-a".into(), id.clone(), "{\"event\":42}".into())?;
    assert_eq!(delivery.reconcile(&alert).await?, ReconcileOutcome::Absent);
    assert_eq!(delivery.publish(&alert).await?, PublishOutcome::Created);
    // Simulate a caller losing the successful result: recover only from storage.
    assert_eq!(delivery.reconcile(&alert).await?, ReconcileOutcome::Present);
    assert_eq!(
        delivery.publish(&alert).await?,
        PublishOutcome::AlreadyPresent
    );
    let collision = Alert::new("tenant-a".into(), id.clone(), "{\"event\":43}".into())?;
    assert!(matches!(
        delivery.publish(&collision).await,
        Err(Error::Collision)
    ));
    assert!(matches!(
        delivery.reconcile(&collision).await,
        Err(Error::Collision)
    ));
    assert_eq!(delivery.reconcile(&alert).await?, ReconcileOutcome::Present);
    let reserialized = Alert::new("tenant-a".into(), id.clone(), "{ \"event\": 42 }".into())?;
    assert!(matches!(
        delivery.reconcile(&reserialized).await,
        Err(Error::Collision)
    ));
    let other_tenant = Alert::new("tenant-b".into(), id, alert.payload().into())?;
    assert_eq!(
        delivery.publish(&other_tenant).await?,
        PublishOutcome::Created
    );
    let (left, right) = tokio::join!(delivery.publish(&alert), delivery.publish(&alert));
    assert_eq!(left?, PublishOutcome::AlreadyPresent);
    assert_eq!(right?, PublishOutcome::AlreadyPresent);
    let race = Alert::new("race".into(), format!("case-{suffix}"), "same".into())?;
    let (left, right) = tokio::join!(delivery.publish(&race), delivery.publish(&race));
    let outcomes = [left?, right?];
    assert!(outcomes.contains(&PublishOutcome::Created));
    assert!(outcomes.contains(&PublishOutcome::AlreadyPresent));
    let boundary = Alert::new(
        "boundary".into(),
        format!("case-{suffix}"),
        "x".repeat(super::transport::MAX_PAYLOAD_BYTES),
    )?;
    assert_eq!(delivery.publish(&boundary).await?, PublishOutcome::Created);
    assert_eq!(
        delivery.reconcile(&boundary).await?,
        ReconcileOutcome::Present
    );
    Ok(())
}
#[tokio::test]
#[ignore = "requires a disposable PostgreSQL stream profile"]
async fn postgres_immutable_delivery() -> Result<()> {
    qualify(Service::Postgres.profile()?).await
}
#[tokio::test]
#[ignore = "requires a disposable Elasticsearch stream profile"]
async fn elasticsearch_immutable_delivery() -> Result<()> {
    qualify(Service::Elastic.profile()?).await
}

async fn qualify_lost_reply(service: Service) -> Result<()> {
    let (mut proxy, config) = Proxy::start(service, Fault::LostReply).await?;
    let delivery = Delivery::new(config)?;
    let suffix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos();
    let alert = Alert::new(
        "lost-reply".into(),
        format!("case-{suffix}"),
        "immutable".into(),
    )?;
    let result = delivery.publish(&alert).await;
    proxy.saw_fault().await?;
    assert!(
        matches!(result, Err(ref error) if error.is_uncertain()),
        "fault proxy must drop a committed write reply: {result:?}"
    );
    assert_eq!(delivery.reconcile(&alert).await?, ReconcileOutcome::Present);
    assert_eq!(
        delivery.publish(&alert).await?,
        PublishOutcome::AlreadyPresent
    );
    Ok(())
}
#[tokio::test]
#[ignore = "requires a disposable PostgreSQL stream profile"]
async fn postgres_lost_reply() -> Result<()> {
    qualify_lost_reply(Service::Postgres).await
}
#[tokio::test]
#[ignore = "requires a disposable Elasticsearch stream profile"]
async fn elasticsearch_lost_reply() -> Result<()> {
    qualify_lost_reply(Service::Elastic).await
}

async fn qualify_recovery(service: Service) -> Result<()> {
    let (mut proxy, config) = Proxy::start(service, Fault::Unavailable).await?;
    let delivery = Delivery::new(config)?;
    let suffix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos();
    let alert = Alert::new(
        "unavailable".into(),
        format!("case-{suffix}"),
        "immutable".into(),
    )?;
    let result = delivery.publish(&alert).await;
    proxy.saw_fault().await?;
    assert!(
        matches!(result, Err(ref error) if error.is_uncertain()),
        "first connection must be unavailable: {result:?}"
    );
    assert_eq!(delivery.reconcile(&alert).await?, ReconcileOutcome::Absent);
    assert_eq!(delivery.publish(&alert).await?, PublishOutcome::Created);
    assert_eq!(delivery.reconcile(&alert).await?, ReconcileOutcome::Present);
    Ok(())
}
#[tokio::test]
#[ignore = "requires a disposable PostgreSQL stream profile"]
async fn postgres_unavailable_recovery() -> Result<()> {
    qualify_recovery(Service::Postgres).await
}
#[tokio::test]
#[ignore = "requires a disposable Elasticsearch stream profile"]
async fn elasticsearch_unavailable_recovery() -> Result<()> {
    qualify_recovery(Service::Elastic).await
}

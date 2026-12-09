BEGIN;
CREATE SCHEMA IF NOT EXISTS alertr;
CREATE TABLE IF NOT EXISTS alertr.ingest_binding (
    tenant text NOT NULL, endpoint text NOT NULL, bucket text NOT NULL,
    object_key text NOT NULL, version_id text NOT NULL, site_id text NOT NULL,
    receipt_sha256 text NOT NULL, binding jsonb NOT NULL,
    PRIMARY KEY (tenant, endpoint, bucket, object_key, version_id),
    UNIQUE (tenant, endpoint, receipt_sha256, site_id),
    CHECK (binding->>'site_id' IS NOT DISTINCT FROM site_id)
);
CREATE TABLE IF NOT EXISTS alertr.alert (
    tenant text NOT NULL, site_id text NOT NULL, finding_id text NOT NULL,
    revision text PRIMARY KEY, previous_revision text, generation bigint NOT NULL CHECK (generation > 0),
    endpoint text NOT NULL, receipt_sha256 text NOT NULL, alert jsonb NOT NULL, validated_with jsonb NOT NULL,
    UNIQUE (tenant, site_id, finding_id, revision),
    UNIQUE (tenant, finding_id, generation),
    FOREIGN KEY (tenant, endpoint, receipt_sha256, site_id)
        REFERENCES alertr.ingest_binding (tenant, endpoint, receipt_sha256, site_id),
    FOREIGN KEY (tenant, site_id, finding_id, previous_revision)
        REFERENCES alertr.alert (tenant, site_id, finding_id, revision),
    CHECK (alert#>>'{alertr,format}' IS NOT DISTINCT FROM 'alertr.alert/1'
       AND alert#>>'{alertr,revision}' IS NOT DISTINCT FROM revision
       AND alert#>>'{event,id}' IS NOT DISTINCT FROM finding_id
       AND alert#>>'{event,kind}' IS NOT DISTINCT FROM 'alert'
       AND alert#>>'{ecspect,class}' IS NOT DISTINCT FROM 'detection'
       AND alert#>>'{ecspect,activity}' IS NOT DISTINCT FROM 'alert'
       AND alert->>'tenant' IS NOT DISTINCT FROM tenant
       AND alert#>>'{site,id}' IS NOT DISTINCT FROM site_id)
);
CREATE TABLE IF NOT EXISTS alertr.alert_head (
    tenant text NOT NULL, site_id text NOT NULL, finding_id text NOT NULL, revision text NOT NULL,
    PRIMARY KEY (tenant, finding_id),
    FOREIGN KEY (tenant, site_id, finding_id, revision)
        REFERENCES alertr.alert (tenant, site_id, finding_id, revision)
);
CREATE TABLE IF NOT EXISTS alertr.consultation (
    call_id text PRIMARY KEY, task_sha256 text NOT NULL, capability jsonb
);
CREATE TABLE IF NOT EXISTS alertr.workflow_receipt (
    handoff_id text PRIMARY KEY,
    receipt jsonb NOT NULL,
    revisions jsonb NOT NULL,
    CHECK (receipt#>>'{ack,handoff_id}' IS NOT DISTINCT FROM handoff_id),
    CHECK (jsonb_typeof(revisions) = 'object')
);
CREATE OR REPLACE VIEW alertr.current_alert AS
    SELECT a.* FROM alertr.alert a JOIN alertr.alert_head h
        USING (tenant, site_id, finding_id, revision);
COMMIT;

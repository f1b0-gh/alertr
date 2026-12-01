-- Provision separately with an administrative principal. The delivery principal
-- needs INSERT and SELECT only. No UPDATE, DELETE, TRUNCATE or schema ownership.
CREATE TABLE IF NOT EXISTS public.pipelinr_alerts (
    tenant text COLLATE "C" NOT NULL CHECK (length(tenant) BETWEEN 1 AND 128),
    id text COLLATE "C" NOT NULL CHECK (length(id) BETWEEN 1 AND 128),
    payload text COLLATE "C" NOT NULL CHECK (octet_length(payload) <= 1048576),
    PRIMARY KEY (tenant, id)
);

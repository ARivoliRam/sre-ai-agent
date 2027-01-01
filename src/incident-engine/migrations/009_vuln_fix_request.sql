-- Fix requests: one row per CVE and image that a person asked the code analyser to fix. The pull request is the analyser's;
-- this row is the engine's record of who asked, what came of it and whether the budget was spent.

CREATE TABLE vuln_fix_request (
    id           text        PRIMARY KEY,
    cluster      text        NOT NULL,
    cve_id       text        NOT NULL,
    image_key    text        NOT NULL,
    image_ref    text        NOT NULL,
    namespace    text        NOT NULL DEFAULT '',
    workload     text        NOT NULL DEFAULT '',
    incident_id  text,
    ado_id       text,
    status       text        NOT NULL,
    detail       text        NOT NULL DEFAULT '',
    repository   text,
    branch       text,
    pr_id        integer,
    pr_url       text,
    recipe       text,
    requested_by text        NOT NULL DEFAULT '',
    source       text        NOT NULL DEFAULT 'ui',
    requested_at timestamptz NOT NULL,
    updated_at   timestamptz NOT NULL
);

CREATE INDEX vuln_fix_request_cve ON vuln_fix_request (cluster, cve_id, image_key, requested_at DESC);
CREATE INDEX vuln_fix_request_recent ON vuln_fix_request (cluster, requested_at DESC);

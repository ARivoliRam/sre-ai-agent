-- Tickets move from one per CVE to one per application (an image repository): a Product Backlog Item with a child Task for each
-- remediation action. Findings learn whether their package belongs to the operating system, a fix request is asked for one task of
-- one application, and the engine remembers the Task work items it created.

ALTER TABLE vuln_finding ADD COLUMN package_class text NOT NULL DEFAULT '';

ALTER TABLE vuln_fix_request RENAME COLUMN cve_id TO task_key;
ALTER TABLE vuln_fix_request ADD COLUMN app_key text NOT NULL DEFAULT '';
DROP INDEX vuln_fix_request_cve;
CREATE INDEX vuln_fix_request_task ON vuln_fix_request (cluster, app_key, task_key, image_key, requested_at DESC);

CREATE TABLE vuln_task (
    cluster     text        NOT NULL,
    app_key     text        NOT NULL,
    task_key    text        NOT NULL,
    incident_id text,
    ado_id      text,
    ado_url     text,
    title       text        NOT NULL,
    state       text        NOT NULL DEFAULT 'open',
    digest      text        NOT NULL DEFAULT '',
    created_at  timestamptz NOT NULL,
    updated_at  timestamptz NOT NULL,
    PRIMARY KEY (cluster, app_key, task_key)
);

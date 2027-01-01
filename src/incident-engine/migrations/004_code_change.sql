-- The pull request the code analyser opened for the incident, and what became of it (status, branch, pr_id, merged_at, verified_at).

ALTER TABLE incident
    ADD COLUMN code_change jsonb NOT NULL DEFAULT '{}'::jsonb;

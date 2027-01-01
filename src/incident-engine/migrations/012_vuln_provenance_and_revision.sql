-- Where a vulnerable package comes from (the package URL type: pypi, golang, deb, ...) so the CVE Remediation Agent is told what kind of
-- thing it is proposing a change for, and the code analyser's answer when it disagrees with a proposal, with the round it was given in.

ALTER TABLE vuln_finding ADD COLUMN ecosystem text NOT NULL DEFAULT '';
ALTER TABLE vuln_fix_request ADD COLUMN evidence text NOT NULL DEFAULT '';
ALTER TABLE vuln_fix_request ADD COLUMN fix_round integer NOT NULL DEFAULT 1;

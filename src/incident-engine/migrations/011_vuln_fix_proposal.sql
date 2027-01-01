-- The CVE Remediation Agent proposes the change before the code analyser is asked: its words are kept on the fix request so the
-- ticket, the page and the analyser's request all say the same thing.

ALTER TABLE vuln_fix_request ADD COLUMN proposal text NOT NULL DEFAULT '';

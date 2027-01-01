-- Shared-cause grouping: the parent incident (suspected node disruption) a child incident belongs to.
-- The link is also recorded in incident_link with relation_type 'shared_node'.

ALTER TABLE incident
    ADD COLUMN group_id text;

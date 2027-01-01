-- kagent was renamed k8sengine. Move its history and the incidents it still reports to the new source name, because
-- reconcile() only refreshes the keys whose recorded source matches the emitter that sends the list.

UPDATE signal SET source = 'k8sengine' WHERE source = 'kagent';

UPDATE incident
SET active_sources = (
    SELECT jsonb_object_agg(
        k.key,
        CASE WHEN k.meta->>'source' = 'kagent' THEN jsonb_set(k.meta, '{source}', '"k8sengine"') ELSE k.meta END
    )
    FROM jsonb_each(incident.active_sources) AS k(key, meta)
)
WHERE EXISTS (SELECT 1 FROM jsonb_each(incident.active_sources) AS k(key, meta) WHERE k.meta->>'source' = 'kagent');

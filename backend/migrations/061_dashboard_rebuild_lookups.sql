-- talonhound-migration: dashboard rebuild lookups
-- The first rebuild joined ioc_items to a set of observable keys. On the partitioned
-- IOC table that plan hash-scans every partition, exceeds the aggregation statement
-- timeout, and rolls the chunk back. The same chunk then retries. Lookups are per-key
-- index probes. Fact definitions are unchanged.
CREATE OR REPLACE FUNCTION public.dashboard_rebuild_keys(keys text[])
RETURNS integer
LANGUAGE plpgsql
AS $$
DECLARE
    arts uuid[];
    current_keys text[];
    n integer := 0;
BEGIN
    IF keys IS NULL OR cardinality(keys) = 0 THEN
        RETURN 0;
    END IF;

    -- The member set is tiny. A hash join would scan the full membership and tag
    -- tables, and that scan does not finish inside the aggregation statement timeout.
    PERFORM set_config('enable_hashjoin', 'off', true);
    PERFORM set_config('enable_mergejoin', 'off', true);

    SELECT COALESCE(array_agg(DISTINCT substring(k from 3)::uuid), ARRAY[]::uuid[])
      INTO arts
      FROM unnest(keys) AS u(k)
     WHERE k LIKE 'a:%'
       AND substring(k from 3) ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$';

    CREATE TEMP TABLE IF NOT EXISTS dashboard_rebuild_rows (
        id bigint,
        observable_type text,
        created_at timestamptz,
        canonical_key text,
        identity_type text,
        hash_rank integer
    ) ON COMMIT DROP;
    TRUNCATE dashboard_rebuild_rows;

    INSERT INTO dashboard_rebuild_rows (id, observable_type, created_at, canonical_key, identity_type, hash_rank)
    SELECT DISTINCT ON (src.id)
        src.id,
        src.observable_type,
        src.created_at,
        CASE
            WHEN fa.id IS NULL THEN 'o:' || src.observable_type || ':' || LOWER(src.observable)
            WHEN fa.status = 'merged' AND fa.merged_into_artifact_id IS NOT NULL THEN 'a:' || fa.merged_into_artifact_id::text
            ELSE 'a:' || fa.id::text
        END,
        CASE WHEN fa.id IS NULL THEN src.observable_type ELSE 'file' END,
        CASE LOWER(src.observable_type) WHEN 'sha256' THEN 0 WHEN 'sha1' THEN 1 WHEN 'md5' THEN 2 ELSE 9 END
    FROM (
        SELECT i.id, i.observable_type, i.observable, i.created_at
          FROM unnest(arts) AS art(id)
          JOIN public.file_artifact_ioc_links fal ON fal.artifact_id = art.id
          JOIN public.ioc_items i
            ON i.id = fal.ioc_item_id AND i.observable_type = fal.ioc_observable_type
        UNION
        SELECT i.id, i.observable_type, i.observable, i.created_at
          FROM unnest(arts) AS art(id)
          JOIN public.file_artifacts fa0 ON fa0.merged_into_artifact_id = art.id
          JOIN public.file_artifact_ioc_links fal ON fal.artifact_id = fa0.id
          JOIN public.ioc_items i
            ON i.id = fal.ioc_item_id AND i.observable_type = fal.ioc_observable_type
        UNION
        SELECT i.id, i.observable_type, i.observable, i.created_at
          FROM (
                SELECT (regexp_match(k, '^o:([^:]+):(.*)$'))[1] AS observable_type,
                       (regexp_match(k, '^o:([^:]+):(.*)$'))[2] AS observable
                  FROM unnest(keys) AS u(k)
                 WHERE k LIKE 'o:%'
               ) obs
          CROSS JOIN LATERAL (
                SELECT i.id, i.observable_type, i.observable, i.created_at
                  FROM public.ioc_items i
                 WHERE i.observable_type = obs.observable_type
                   AND lower(i.observable) = obs.observable
                   AND NOT EXISTS (
                        SELECT 1
                          FROM public.file_artifact_ioc_links fal
                         WHERE fal.ioc_item_id = i.id
                           AND fal.ioc_observable_type = i.observable_type
                       )
               ) i
    ) src
    LEFT JOIN LATERAL (
        SELECT fal.artifact_id
          FROM public.file_artifact_ioc_links fal
         WHERE fal.ioc_item_id = src.id AND fal.ioc_observable_type = src.observable_type
         ORDER BY fal.artifact_id
         LIMIT 1
    ) link ON TRUE
    LEFT JOIN public.file_artifacts fa ON fa.id = link.artifact_id
    ORDER BY src.id, (fa.id IS NULL), link.artifact_id;

    SELECT COALESCE(array_agg(DISTINCT k), ARRAY[]::text[])
      INTO current_keys
      FROM (
            SELECT unnest(keys) AS k
            UNION
            SELECT canonical_key FROM dashboard_rebuild_rows
           ) s
     WHERE k IS NOT NULL;

    DELETE FROM public.dashboard_ioc_tag_source_first WHERE canonical_key = ANY(current_keys);
    DELETE FROM public.dashboard_ioc_tag_first WHERE canonical_key = ANY(current_keys);
    DELETE FROM public.dashboard_source_associations WHERE canonical_key = ANY(current_keys);
    DELETE FROM public.dashboard_identity_members WHERE canonical_key = ANY(current_keys);
    DELETE FROM public.dashboard_canonical_identities WHERE canonical_key = ANY(current_keys);
    DELETE FROM public.dashboard_identity_members m
     USING dashboard_rebuild_rows r
     WHERE m.ioc_item_id = r.id AND m.observable_type = r.observable_type;

    INSERT INTO public.dashboard_identity_members (ioc_item_id, observable_type, canonical_key)
    SELECT id, observable_type, canonical_key
      FROM dashboard_rebuild_rows
     WHERE canonical_key = ANY(current_keys);

    INSERT INTO public.dashboard_canonical_identities (
        canonical_key, identity_type, representative_ioc_id, representative_type, identity_created_at
    )
    SELECT DISTINCT ON (canonical_key)
        canonical_key,
        identity_type,
        id,
        observable_type,
        MIN(created_at) OVER (PARTITION BY canonical_key)
      FROM dashboard_rebuild_rows
     WHERE canonical_key = ANY(current_keys)
     ORDER BY canonical_key, hash_rank, created_at, id;

    WITH raw AS (
        SELECT s.canonical_key,
               s.source_key,
               MIN(s.source_name) AS source_name,
               MIN(s.source_kind) AS source_kind,
               MIN(s.observed_at) AS first_observed_at
          FROM (
                SELECT m.canonical_key,
                       'feed:' || f.integration_id::text AS source_key,
                       COALESCE(NULLIF(btrim(f.name), ''), f.key) AS source_name,
                       'feed'::text AS source_kind,
                       fm.created_at AS observed_at
                  FROM public.dashboard_identity_members m
                  JOIN public.ioc_feed_memberships fm
                    ON fm.ioc_item_id = m.ioc_item_id
                   AND fm.ioc_observable_type = m.observable_type
                  JOIN public.integration_feeds f ON f.integration_id = fm.feed_id
                 WHERE m.canonical_key = ANY(current_keys)
                   AND fm.status IS DISTINCT FROM 'purged'
                   AND fm.purged_at IS NULL
                UNION ALL
                SELECT m.canonical_key,
                       'manual:' || COALESCE(ms.ioc_source_id::text, lower(btrim(ms.source_name))),
                       ms.source_name,
                       'manual'::text,
                       ms.created_at
                  FROM public.dashboard_identity_members m
                  JOIN public.ioc_manual_source_memberships ms
                    ON ms.ioc_item_id = m.ioc_item_id
                   AND ms.ioc_observable_type = m.observable_type
                 WHERE m.canonical_key = ANY(current_keys)
                   AND ms.status IN ('active', 'inactive')
               ) s
         GROUP BY s.canonical_key, s.source_key
    ),
    ranked AS (
        SELECT r.canonical_key,
               r.source_key,
               r.source_name,
               r.source_kind,
               r.first_observed_at,
               ident.identity_created_at,
               MIN(r.first_observed_at) OVER (PARTITION BY r.canonical_key) AS earliest,
               COUNT(*) OVER (PARTITION BY r.canonical_key, r.first_observed_at) AS tied
          FROM raw r
          JOIN public.dashboard_canonical_identities ident ON ident.canonical_key = r.canonical_key
    )
    INSERT INTO public.dashboard_source_associations (
        canonical_key, source_key, source_name, source_kind, first_observed_at, classification
    )
    SELECT canonical_key, source_key, source_name, source_kind, first_observed_at,
           CASE
               WHEN first_observed_at = earliest AND tied = 1 THEN 'establishing'
               WHEN first_observed_at = earliest AND tied > 1 THEN 'ambiguous'
               WHEN first_observed_at > identity_created_at AND first_observed_at > earliest THEN 'additional'
               ELSE 'ambiguous'
           END
      FROM ranked;

    INSERT INTO public.dashboard_ioc_tag_first (canonical_key, tag_id, first_assigned_at)
    SELECT m.canonical_key, it.tag_id, MIN(it.created_at)
      FROM public.dashboard_identity_members m
      JOIN public.ioc_tags it
        ON it.ioc_id = m.ioc_item_id
       AND it.ioc_observable_type = m.observable_type
     WHERE m.canonical_key = ANY(current_keys)
     GROUP BY m.canonical_key, it.tag_id;

    INSERT INTO public.dashboard_ioc_tag_source_first (
        canonical_key, tag_id, source_key, first_asserted_at
    )
    SELECT m.canonical_key,
           it.tag_id,
           CASE
               WHEN it.origin = 'manual' THEN 'analyst'
               ELSE 'integration:' || it.source_key
           END,
           MIN(it.created_at)
      FROM public.dashboard_identity_members m
      JOIN public.ioc_tags it
        ON it.ioc_id = m.ioc_item_id
       AND it.ioc_observable_type = m.observable_type
     WHERE m.canonical_key = ANY(current_keys)
     GROUP BY m.canonical_key, it.tag_id,
              CASE
                  WHEN it.origin = 'manual' THEN 'analyst'
                  ELSE 'integration:' || it.source_key
              END;

    GET DIAGNOSTICS n = ROW_COUNT;
    RETURN COALESCE(cardinality(current_keys), 0);
END;
$$;

COMMENT ON FUNCTION public.dashboard_rebuild_keys(text[]) IS
    'Replace dashboard facts for the given identity keys from authoritative IOC, artifact, membership and direct-tag rows.';

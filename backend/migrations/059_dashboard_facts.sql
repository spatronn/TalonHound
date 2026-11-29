-- 059_dashboard_facts.sql
--
-- Rebuildable dashboard facts. These tables are a projection of IOC identity,
-- first source association and first direct tag assignment. They are disposable:
-- dashboard_rebuild_keys() reconstructs them from ioc_items, file artifacts,
-- memberships and ioc_tags. Nothing here is source intelligence.
--
-- Identity keys match IOC Search (one-hop merged artifact, else o:type:lower(value)).
-- Three hashes of one file share one artifact key. A later hash alias does not
-- create a new identity and is not, by itself, a new source association.
--
-- Same-source repeated sightings are not reconstructed from last_seen.
-- Association time is the earliest TalonHound membership created_at.

CREATE TABLE IF NOT EXISTS public.dashboard_analytics_state (
    id smallint PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    contract_version text NOT NULL,
    backfill_complete boolean NOT NULL DEFAULT false,
    backfill_cursor bigint NOT NULL DEFAULT 0,
    last_reconciled_at timestamptz,
    last_success_at timestamptz,
    last_error text,
    pending_note text
);

INSERT INTO public.dashboard_analytics_state (id, contract_version)
VALUES (1, 'dashboard-v1')
ON CONFLICT (id) DO NOTHING;

CREATE TABLE IF NOT EXISTS public.dashboard_invalidations (
    id bigserial PRIMARY KEY,
    ioc_item_id bigint,
    reason text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_dashboard_invalidations_ioc
    ON public.dashboard_invalidations (ioc_item_id, id);

CREATE TABLE IF NOT EXISTS public.dashboard_canonical_identities (
    canonical_key text PRIMARY KEY,
    identity_type text NOT NULL,
    representative_ioc_id bigint NOT NULL,
    representative_type text NOT NULL,
    identity_created_at timestamptz NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_dashboard_identities_created
    ON public.dashboard_canonical_identities (identity_created_at);

CREATE TABLE IF NOT EXISTS public.dashboard_identity_members (
    ioc_item_id bigint NOT NULL,
    observable_type text NOT NULL,
    canonical_key text NOT NULL,
    PRIMARY KEY (ioc_item_id, observable_type)
);

CREATE INDEX IF NOT EXISTS idx_dashboard_identity_members_key
    ON public.dashboard_identity_members (canonical_key);

CREATE TABLE IF NOT EXISTS public.dashboard_source_associations (
    canonical_key text NOT NULL,
    source_key text NOT NULL,
    source_name text NOT NULL,
    source_kind text NOT NULL,
    first_observed_at timestamptz NOT NULL,
    classification text NOT NULL CHECK (classification = ANY (ARRAY['establishing'::text, 'additional'::text, 'ambiguous'::text])),
    PRIMARY KEY (canonical_key, source_key)
);

CREATE INDEX IF NOT EXISTS idx_dashboard_source_assoc_time
    ON public.dashboard_source_associations (first_observed_at);

CREATE INDEX IF NOT EXISTS idx_dashboard_source_assoc_class_time
    ON public.dashboard_source_associations (classification, first_observed_at);

CREATE INDEX IF NOT EXISTS idx_dashboard_source_assoc_source_time
    ON public.dashboard_source_associations (source_key, first_observed_at);

COMMENT ON COLUMN public.dashboard_source_associations.classification IS
    'Event-time class. establishing = the single earliest source. ambiguous = simultaneous sources or a source that is not strictly after identity creation. additional = a strictly later source on an identity that already existed. Not independent-corroboration proof.';

CREATE TABLE IF NOT EXISTS public.dashboard_ioc_tag_first (
    canonical_key text NOT NULL,
    tag_id bigint NOT NULL,
    first_assigned_at timestamptz NOT NULL,
    PRIMARY KEY (canonical_key, tag_id)
);

CREATE INDEX IF NOT EXISTS idx_dashboard_ioc_tag_first_time
    ON public.dashboard_ioc_tag_first (first_assigned_at);

CREATE INDEX IF NOT EXISTS idx_dashboard_ioc_tag_first_tag_time
    ON public.dashboard_ioc_tag_first (tag_id, first_assigned_at);

COMMENT ON TABLE public.dashboard_ioc_tag_first IS
    'First direct ioc_tags assignment of a tag on a canonical identity. Inherited report tags are not included.';

CREATE TABLE IF NOT EXISTS public.dashboard_ioc_tag_source_first (
    canonical_key text NOT NULL,
    tag_id bigint NOT NULL,
    source_key text NOT NULL,
    first_asserted_at timestamptz NOT NULL,
    PRIMARY KEY (canonical_key, tag_id, source_key)
);

CREATE INDEX IF NOT EXISTS idx_dashboard_ioc_tag_source_time
    ON public.dashboard_ioc_tag_source_first (tag_id, first_asserted_at);

-- ---------------------------------------------------------------------------
-- Invalidation triggers. Failures are swallowed so ingestion cannot depend on
-- dashboard bookkeeping. The worker rebuilds from authoritative tables.
-- ---------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION public.dashboard_note_ioc_change() RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    iid bigint;
    src record;
BEGIN
    BEGIN
        IF TG_OP = 'DELETE' THEN src := OLD; ELSE src := NEW; END IF;
        IF TG_TABLE_NAME = 'ioc_items' THEN
            iid := src.id;
        ELSIF TG_TABLE_NAME = 'ioc_tags' THEN
            iid := src.ioc_id;
        ELSE
            iid := src.ioc_item_id;
        END IF;
        INSERT INTO public.dashboard_invalidations (ioc_item_id, reason)
        VALUES (iid, TG_TABLE_NAME || ':' || TG_OP);
    EXCEPTION WHEN OTHERS THEN
        NULL;
    END;
    IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
    RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION public.dashboard_note_artifact_change() RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    aid uuid;
BEGIN
    BEGIN
        aid := CASE WHEN TG_OP = 'DELETE' THEN OLD.id ELSE NEW.id END;
        INSERT INTO public.dashboard_invalidations (ioc_item_id, reason)
        SELECT fal.ioc_item_id, 'file_artifacts:' || TG_OP
        FROM public.file_artifact_ioc_links fal
        WHERE fal.artifact_id = aid
           OR fal.artifact_id = CASE WHEN TG_OP = 'DELETE' THEN OLD.merged_into_artifact_id ELSE NEW.merged_into_artifact_id END
           OR fal.artifact_id IN (
                SELECT fa.id FROM public.file_artifacts fa
                WHERE fa.merged_into_artifact_id = aid
           );
    EXCEPTION WHEN OTHERS THEN
        NULL;
    END;
    IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_dashboard_ioc_items ON public.ioc_items;
CREATE TRIGGER trg_dashboard_ioc_items
    AFTER INSERT OR DELETE OR UPDATE OF created_at, observable, observable_type ON public.ioc_items
    FOR EACH ROW EXECUTE FUNCTION public.dashboard_note_ioc_change();

DROP TRIGGER IF EXISTS trg_dashboard_feed_memberships ON public.ioc_feed_memberships;
CREATE TRIGGER trg_dashboard_feed_memberships
    AFTER INSERT OR DELETE OR UPDATE OF status, purged_at, created_at ON public.ioc_feed_memberships
    FOR EACH ROW EXECUTE FUNCTION public.dashboard_note_ioc_change();

DROP TRIGGER IF EXISTS trg_dashboard_manual_memberships ON public.ioc_manual_source_memberships;
CREATE TRIGGER trg_dashboard_manual_memberships
    AFTER INSERT OR DELETE OR UPDATE OF status, created_at ON public.ioc_manual_source_memberships
    FOR EACH ROW EXECUTE FUNCTION public.dashboard_note_ioc_change();

DROP TRIGGER IF EXISTS trg_dashboard_ioc_tags ON public.ioc_tags;
CREATE TRIGGER trg_dashboard_ioc_tags
    AFTER INSERT OR DELETE ON public.ioc_tags
    FOR EACH ROW EXECUTE FUNCTION public.dashboard_note_ioc_change();

DROP TRIGGER IF EXISTS trg_dashboard_artifact_links ON public.file_artifact_ioc_links;
CREATE TRIGGER trg_dashboard_artifact_links
    AFTER INSERT OR DELETE OR UPDATE ON public.file_artifact_ioc_links
    FOR EACH ROW EXECUTE FUNCTION public.dashboard_note_ioc_change();

DROP TRIGGER IF EXISTS trg_dashboard_artifacts ON public.file_artifacts;
CREATE TRIGGER trg_dashboard_artifacts
    AFTER UPDATE OF status, merged_into_artifact_id ON public.file_artifacts
    FOR EACH ROW EXECUTE FUNCTION public.dashboard_note_artifact_change();

-- ---------------------------------------------------------------------------
-- Rebuild. keys are identity keys to refresh (old or new). The function
-- expands to every IOC that currently maps to those artifacts or observables,
-- drops the old and current keys, and writes the current projection.
-- ---------------------------------------------------------------------------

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
        SELECT i.id, i.observable_type, i.observable, i.created_at, fal.artifact_id
          FROM public.file_artifact_ioc_links fal
          JOIN public.file_artifacts fa0 ON fa0.id = fal.artifact_id
          JOIN public.ioc_items i
            ON i.id = fal.ioc_item_id AND i.observable_type = fal.ioc_observable_type
         WHERE cardinality(arts) > 0
           AND (fal.artifact_id = ANY(arts) OR fa0.merged_into_artifact_id = ANY(arts) OR fa0.id = ANY(arts))
        UNION ALL
        SELECT i.id, i.observable_type, i.observable, i.created_at, NULL::uuid
          FROM public.ioc_items i
          JOIN (
                SELECT (regexp_match(k, '^o:([^:]+):(.*)$'))[1] AS observable_type,
                       (regexp_match(k, '^o:([^:]+):(.*)$'))[2] AS observable
                  FROM unnest(keys) AS u(k)
                 WHERE k LIKE 'o:%'
               ) obs
            ON i.observable_type = obs.observable_type
           AND lower(i.observable) = obs.observable
         WHERE NOT EXISTS (
                SELECT 1 FROM public.file_artifact_ioc_links fal
                 WHERE fal.ioc_item_id = i.id AND fal.ioc_observable_type = i.observable_type
               )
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

-- talonhound-migration: concurrent-indexes
--
-- Time-range support for dashboard reconciliation against authoritative tables.
-- Fact tables are the read path; these indexes keep reference checks and
-- backfill joins from seq-scanning the large membership and tag tables.
-- Built outside a transaction (see migrate.js). Invalid leftovers are dropped
-- and rebuilt by the concurrent-index runner.

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_ioc_tags_created_at
    ON public.ioc_tags (created_at);

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_ioc_feed_memberships_created_at
    ON public.ioc_feed_memberships (created_at);

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_ioc_manual_source_memberships_created_at
    ON public.ioc_manual_source_memberships (created_at);

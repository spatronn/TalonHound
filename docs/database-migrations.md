# TalonHound database migrations

TalonHound uses forward-only SQL migrations executed explicitly via `npm run migrate` (not on container startup).

## Public baseline (v0.1.0-beta.1)

`backend/migrations/001_core.sql` is the **canonical database baseline** for the first public Beta release. It contains the complete TalonHound application schema and required product/bootstrap seed data.

Fresh installations apply the public forward migrations present in the repository, currently:

```text
001_core.sql
002_first_run_setup.sql
003_reliability_retention.sql
004_published_feed_window_incremental.sql
005_published_feed_reconciliation_cursor.sql
006_published_feed_reconciliation_bucket.sql
007_ioc_partition_active_watermark_index.sql
008_published_feed_generation_chunks_fk.sql
009_published_feed_snapshots_chunk_owned.sql
010_certpl_warning_list.sql
011_trust_level_english_values.sql
012_threat_actor_catalog_sources.sql
013_threat_actor_provenance_finalize.sql
014_threat_classification_taxonomy_mitre.sql
015_remap_legacy_c2_classification.sql
016_published_feed_projection_item_count.sql
017_user_ioc_watchlist.sql
018_mcp_server.sql
019_threat_library.sql
020_threat_library_ai_long_running.sql
021_threat_library_ai_validation.sql
022_threat_library_candidate_evidence.sql
023_threat_library_candidate_promotion.sql
024_threat_library_tlp_source.sql
025_ioc_source_last_seen.sql
026_threat_library_published_at_provenance.sql
027_reparent_merged_artifact_ioc_links.sql
028_file_artifact_ioc_links_ioc_item_id_idx.sql
029_align_seeded_sequences.sql
030_threat_report_tags.sql
031_threat_report_import_identity.sql
032_published_feed_failure_backoff.sql
033_threat_library_ai_concurrency.sql
034_threat_report_mitre_mappings.sql
035_ioc_feed_evidence_classification_index.sql
036_threat_library_job_modes.sql
037_enrichment_jobs.sql
038_mcp_enrichment_access_profile.sql
039_mcp_analyst_enrichment_scope.sql
040_mcp_tags_write_scope.sql
041_threat_report_ioc_sources.sql
042_ioc_source_attributions.sql
043_malware_family_reference_catalog.sql
044_source_attribution_resolution.sql
045_source_attribution_analyst_catalog_link.sql
046_mcp_threat_library_import_scope.sql
047_ioc_suppression_file_artifact.sql
048_mcp_threat_library_write_scope.sql
049_threat_library_ai_inference_scheduler.sql
050_threat_report_ioc_source_stix_types.sql
051_threat_report_catalog_keyset_index.sql
052_threat_library_extraction_ledger.sql
053_threat_library_source_discovery_ledger.sql
054_threat_report_finalize_exceptions.sql
055_published_feed_curated_and_mcp_scopes.sql
056_threat_report_source_identity.sql
057_email_ioc_observable_type.sql
058_threat_report_tag_provenance.sql
059_dashboard_facts.sql
060_dashboard_source_indexes.sql
061_dashboard_rebuild_lookups.sql
062_dashboard_observable_lookup_indexes.sql
```

`058` adds `threat_report_tag_assertions` beside the existing effective `threat_report_tags` row and backfills historical assertions as `unknown`. `059` adds rebuildable dashboard fact tables and invalidation triggers. It does not rewrite IOC, tag, or report rows. `060` builds `created_at` indexes with `CREATE INDEX CONCURRENTLY` and is applied outside the normal migration transaction. `061` replaces `dashboard_rebuild_keys` so identity lookups use per-key index probes. It does not change fact definitions. `062` adds `(observable_type, lower(observable))` indexes on each IOC partition, concurrently, so those probes do not scan the partition. Rollback is forward-only: drop the dashboard triggers and fact tables, and drop `threat_report_tag_assertions`. Effective report tags remain.

`002_first_run_setup.sql` adds Setup Wizard columns on top of the baseline. `003_reliability_retention.sql` adds retention/cleanup support indexes for operational history. Private-development migration history before this baseline is **not** part of the public repository.

`001_core.sql` restores the sequences of its explicit-id seed tables (`ioc_sources`, `tags`, `threat_feed_expiration_policies`, `threat_intel_provider_configs`). The originally released baseline omitted them because `scripts/baseline/build-001-core.sh` stripped pg_dump's `SELECT pg_catalog.setval(...)` lines, so a fresh install failed at `019_threat_library.sql` (`ioc_sources_pkey`). `029_align_seeded_sequences.sql` repairs databases built from that baseline; it only ever moves a sequence forward and is a no-op where sequences are already ahead of their tables.

## After the first public release

Shipped migration files are **immutable upgrade history**:

- Released migration files are not edited, deleted, or squashed.
- Add schema changes as new sequential files: `004_*.sql`, `005_*.sql`, …

Migration identity is the **full filename** stored in `schema_migrations.name`. There are no checksums; already-applied files are skipped by exact name match.

After SQL migrations complete, `npm run migrate` also reconciles the bundled Threat Actor catalog from `backend/seeds/threat-actors.json` (no Malpedia/network dependency; see [threat-actors-seed.md](./threat-actors-seed.md)) and the bundled Malware Families reference catalog from `backend/seeds/malware-families-mitre-attack.json` (MITRE ATT&CK, no network dependency; see [malware-families-seed.md](./malware-families-seed.md)).

## Existing installations

Installations that applied private-development migrations before the baseline squash may retain historical rows in `schema_migrations`. That is harmless: the runner only applies files present on disk that are not already recorded.

Backup manifests record the **repository** latest migration (public schema version), not the highest legacy row in `schema_migrations`.

## Validation tooling

Baseline validation scripts are under `scripts/baseline/`:

- `build-001-core.sh` — build baseline from a fully-migrated reference DB
- `compare-schema.sh` — normalized schema equivalence
- `compare-seed-data.sh` — canonical seed table equivalence
- `run-validation.sh` — full isolated validation suite

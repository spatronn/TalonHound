/**
 * Dashboard V1 metric contract.
 *
 * Counting units are exact. Distinct canonical identities are never produced by
 * summing per-bucket distinct counts. Derived tables store one row per identity,
 * per identity/source first association, or per identity/tag first direct
 * assignment, so any [start, end) window is a filter — not a rollup of rollups.
 */

export const DASHBOARD_CONTRACT_VERSION = 'dashboard-v1';

/** Longest custom window. Rolling presets are shorter than this. */
export const DASHBOARD_MAX_WINDOW_MS = 365 * 24 * 60 * 60 * 1000;

/** One source accounting for this share, with at least one other source, is source-dominated. */
export const SOURCE_DOMINANCE_SHARE = 0.75;

/** Rising/declining tags need a large enough sample before a change is shown. */
export const TAG_TREND_MIN_SAMPLE = 5;

/** Highlights refuse tiny samples. */
export const HIGHLIGHT_MIN_SAMPLE = 5;

export const METRICS = Object.freeze({
  reports_imported: {
    unit: 'reports',
    clock: 'imported',
    additive: true,
    summary: 'Non-deleted, non-superseded reports whose TalonHound import time (created_at) falls in the window.'
  },
  reports_finalized: {
    unit: 'reports',
    clock: 'latest_finalization',
    additive: true,
    summary: 'Non-deleted, non-superseded reports whose latest finalization timestamp falls in the window. Earlier finalizations of a reopened report are not retained.'
  },
  report_publication_lag: {
    unit: 'days',
    clock: 'imported',
    additive: false,
    summary: 'Median of (import time − publication time) for reports imported in the window that have a publication timestamp. Missing publication dates are counted separately and are not treated as zero lag.'
  },
  new_canonical_iocs: {
    unit: 'canonical_iocs',
    clock: 'identity_created',
    additive: false,
    summary: 'Canonical identities whose earliest member created_at falls in the window. File-hash aliases and merged artifacts count once. A new hash on an existing file is not a new identity.'
  },
  new_source_observations: {
    unit: 'source_associations',
    clock: 'association_recorded',
    additive: true,
    summary: 'First TalonHound recordings of a canonical-identity/source pair (membership created_at). Includes the establishing source and later sources. Not a unique-IOC count and not a repeated sighting count.'
  },
  additional_source_observations: {
    unit: 'source_associations',
    clock: 'association_recorded',
    additive: true,
    summary: 'Source associations whose event-time class is additional: a strictly later source on an identity that already existed. Same-timestamp multi-source arrivals are ambiguous and are excluded. This is not a claim of independent corroboration.'
  },
  corroborated_canonical_iocs: {
    unit: 'canonical_iocs',
    clock: 'association_recorded',
    additive: false,
    summary: 'Distinct canonical identities with at least one additional-source association recorded in the window.'
  },
  report_tag_rank: {
    unit: 'reports',
    clock: 'report_clock',
    additive: false,
    summary: 'Distinct non-deleted, non-superseded reports in the selected report clock that carry the tag. New means the tag’s first report assignment falls in the window, which is not the same as a new catalog entry.'
  },
  ioc_tag_rank: {
    unit: 'canonical_iocs',
    clock: 'direct_tag_assigned',
    additive: false,
    summary: 'Distinct canonical identities whose first direct ioc_tags assignment of the tag falls in the window. Inherited report tags are a separate view and are not mixed into this ranking.'
  },
  entity_rank: {
    unit: 'reports',
    clock: 'report_clock',
    additive: false,
    summary: 'AI-extracted entity mentions on reports in the selected report clock. Counts use the report clock, never the report/entity link timestamp. Names are not silently merged.'
  },
  feed_contribution: {
    unit: 'mixed',
    clock: 'association_recorded',
    additive: false,
    summary: 'Per-source association counts and distinct new identities. Those units are not added together.'
  },
  publisher_contribution: {
    unit: 'mixed',
    clock: 'imported',
    additive: false,
    summary: 'Per-publisher report counts and promoted canonical identities. A Threat Library promotion of an already-known IOC is not an additional-source observation.'
  },
  analyst_attention: {
    unit: 'current_state',
    clock: 'operational',
    additive: false,
    summary: 'Current operational conditions. They do not change when the historical window changes.'
  }
});

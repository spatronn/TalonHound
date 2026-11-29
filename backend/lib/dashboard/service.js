/**
 * Shared dashboard reads for the HTTP API and the MCP summary tool.
 * Sections fail independently so one slow or missing panel does not blank the rest.
 */

import { DASHBOARD_CONTRACT_VERSION } from './contract.js';
import { resolveDashboardWindow, windowBuckets } from './window.js';
import { readAnalyticsFreshness } from './facts.js';
import { buildHighlights } from './highlights.js';
import { cachedDashboardRead, dashboardCacheKey } from './cache.js';
import {
  applyComparisonFloor,
  readAttention,
  readCoverage,
  readEntityRanks,
  readEvidencePage,
  readFeedContribution,
  readIocIntake,
  readIocTagRanks,
  readPublisherContribution,
  readReportIntake,
  readReportSeries,
  readReportTagRanks,
  readSourceLabels
} from './readModel.js';

const TTL_MS = 20000;

function sectionError(err) {
  return { available: false, error: err?.message || 'query_failed' };
}

async function safe(fn) {
  try {
    return await fn();
  } catch (err) {
    if (err?.code === '42P01') return { available: false, reason: 'schema_missing' };
    return sectionError(err);
  }
}

export async function loadDashboardContext(pool, query) {
  const resolved = resolveDashboardWindow(query);
  if (!resolved.ok) return resolved;
  const coverage = await safe(() => readCoverage(pool));
  const floor = coverage?.threat_library_from || null;
  const comparison = applyComparisonFloor(resolved.window, floor);
  const window = {
    ...resolved.window,
    previous: { ...resolved.window.previous, comparison }
  };
  const freshness = await readAnalyticsFreshness(pool);
  return {
    ok: true,
    contract_version: DASHBOARD_CONTRACT_VERSION,
    generated_at: new Date().toISOString(),
    window,
    comparison,
    coverage,
    freshness,
    buckets: windowBuckets(window)
  };
}

export async function loadAttention(pool) {
  return cachedDashboardRead(dashboardCacheKey(['attention', DASHBOARD_CONTRACT_VERSION]), TTL_MS, async () => {
    const freshness = await readAnalyticsFreshness(pool);
    const attention = await safe(() => readAttention(pool));
    const actionable = attention && !attention.error && !attention.reason
      ? (attention.reports_awaiting_review
        + attention.failed_imports
        + attention.pending_actionable_candidates
        + attention.linked_sources_awaiting_decision
        + attention.failing_feeds
        + (attention.published_feeds_failing || []).length
        + (attention.feeds?.items || []).length) > 0
      : null;
    return {
      contract_version: DASHBOARD_CONTRACT_VERSION,
      generated_at: new Date().toISOString(),
      window_independent: true,
      freshness,
      all_clear: actionable === false,
      attention
    };
  });
}

export async function loadOverview(pool, query) {
  const ctx = await loadDashboardContext(pool, query);
  if (!ctx.ok) return ctx;
  const key = dashboardCacheKey(['overview', DASHBOARD_CONTRACT_VERSION, ctx.window.start, ctx.window.end, ctx.window.timezone, ctx.freshness?.status, ctx.freshness?.pending_invalidations]);
  return cachedDashboardRead(key, TTL_MS, async () => {
    const [reports, iocs, reportSeries, attention, risingReports, newTags, risingIoc, malware] = await Promise.all([
      safe(() => readReportIntake(pool, ctx.window, ctx.comparison)),
      safe(() => readIocIntake(pool, ctx.window, ctx.comparison, ctx.freshness)),
      safe(() => readReportSeries(pool, ctx.window, ctx.buckets.unit)),
      safe(() => readAttention(pool)),
      safe(() => readReportTagRanks(pool, ctx.window, ctx.comparison, { view: 'rising', clock: 'imported', limit: 5 })),
      ctx.freshness?.ioc_metrics === 'ready'
        ? safe(() => readIocTagRanks(pool, ctx.window, ctx.comparison, { view: 'new', limit: 8 }))
        : null,
      ctx.freshness?.ioc_metrics === 'ready' && ctx.comparison === 'available'
        ? safe(() => readIocTagRanks(pool, ctx.window, ctx.comparison, { view: 'rising', limit: 5 }))
        : null,
      safe(() => readEntityRanks(pool, ctx.window, { entityType: 'malware', clock: 'imported', limit: 5 }))
    ]);
    const fresh = (newTags?.items || []).find((row) => row.sources >= 2 && !row.source_dominated && row.first_ioc_assignment_in_window);
    const rising = (risingIoc?.items || [])[0];
    const theme = (risingReports?.items || [])[0];
    const mention = (malware?.items || []).find((row) => row.publishers >= 2);
    const highlights = buildHighlights({
      attention: attention?.error || attention?.reason ? null : attention,
      intake: iocs,
      comparison: ctx.comparison,
      window: ctx.window,
      new_multi_source_tag: fresh ? { name: fresh.name, iocs: fresh.current, sources: fresh.sources, source_dominated: fresh.source_dominated, href: fresh.href } : null,
      rising_ioc_tag: rising ? { name: rising.name, current: rising.current, absolute: rising.delta?.absolute, sources: rising.sources, source_dominated: rising.source_dominated, single_source: rising.single_source, href: rising.href } : null,
      rising_report_tag: theme ? { name: theme.name, reports: theme.current, publishers: theme.publishers, absolute: theme.delta?.absolute, href: theme.href } : null,
      mention: mention ? { name: mention.name, kind_label: 'Malware mention', reports: mention.reports, publishers: mention.publishers, href: mention.href } : null
    });
    return {
      ...ctx,
      intake: { reports, iocs, report_series: reportSeries, series_unit: ctx.buckets.unit },
      highlights
    };
  });
}

const TOPIC_VIEWS = new Set(['top', 'new', 'rising', 'declining']);
const ENTITY_TYPES = new Set(['malware', 'threat_actor', 'campaign']);

export async function loadTopics(pool, query) {
  const ctx = await loadDashboardContext(pool, query);
  if (!ctx.ok) return ctx;
  const kind = String(query.kind || 'report_tag');
  const view = TOPIC_VIEWS.has(query.view) ? query.view : 'top';
  const clock = query.clock === 'published' ? 'published' : 'imported';
  const limit = query.limit;
  const offset = query.offset;
  const key = dashboardCacheKey(['topics', DASHBOARD_CONTRACT_VERSION, kind, view, clock, ctx.window.start, ctx.window.end, limit || 25, offset || 0, ctx.freshness?.ioc_metrics]);
  return cachedDashboardRead(key, TTL_MS, async () => {
    let body;
    if (kind === 'report_tag') body = await safe(() => readReportTagRanks(pool, ctx.window, ctx.comparison, { view, clock, limit, offset }));
    else if (kind === 'ioc_tag') {
      body = ctx.freshness?.ioc_metrics === 'ready'
        ? await safe(() => readIocTagRanks(pool, ctx.window, ctx.comparison, { view, limit, offset }))
        : { available: false, reason: ctx.freshness?.note || 'ioc_facts_not_ready', items: [] };
    } else if (ENTITY_TYPES.has(kind)) {
      body = await safe(() => readEntityRanks(pool, ctx.window, { entityType: kind, clock, limit }));
    } else if (kind === 'source_malware' || kind === 'source_actor') {
      body = await safe(() => readSourceLabels(pool, ctx.window, ctx.freshness, kind === 'source_actor' ? 'threat_actor' : 'malware_family'));
    } else {
      return { ok: false, status: 400, message: 'Unsupported topic kind' };
    }
    return { ...ctx, kind, view, clock, topics: body };
  });
}

export async function loadSources(pool, query) {
  const ctx = await loadDashboardContext(pool, query);
  if (!ctx.ok) return ctx;
  const key = dashboardCacheKey(['sources', DASHBOARD_CONTRACT_VERSION, ctx.window.start, ctx.window.end, ctx.freshness?.ioc_metrics]);
  return cachedDashboardRead(key, TTL_MS, async () => {
    const [feeds, publishers] = await Promise.all([
      safe(() => readFeedContribution(pool, ctx.window, ctx.freshness)),
      safe(() => readPublisherContribution(pool, ctx.window, ctx.freshness))
    ]);
    return { ...ctx, feeds, publishers };
  });
}

export async function loadEvidence(pool, query) {
  const metric = String(query.metric || '');
  const start = String(query.start || '');
  const end = String(query.end || '');
  if (!['new_source_observations', 'additional_source_observations'].includes(metric)) {
    return { ok: false, status: 400, message: 'Unsupported evidence metric' };
  }
  const resolved = resolveDashboardWindow({ preset: 'custom', start, end, timezone: 'UTC' });
  if (!resolved.ok) return resolved;
  const freshness = await readAnalyticsFreshness(pool);
  if (freshness.ioc_metrics !== 'ready') {
    return { ok: true, contract_version: DASHBOARD_CONTRACT_VERSION, freshness, evidence: { available: false, reason: freshness.note, count: null, items: [] } };
  }
  const evidence = await readEvidencePage(pool, {
    metric,
    start: resolved.window.start,
    end: resolved.window.end,
    limit: 50
  });
  return {
    ok: true,
    contract_version: DASHBOARD_CONTRACT_VERSION,
    generated_at: new Date().toISOString(),
    window: resolved.window,
    freshness,
    evidence
  };
}

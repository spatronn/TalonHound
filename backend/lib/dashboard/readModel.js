/**
 * Dashboard reads. Threat Library and operational panels query authoritative
 * tables directly. IOC identity, source-association and direct-tag metrics
 * read the rebuildable fact tables and are withheld until backfill is complete.
 */

import { metricDelta } from './deltas.js';
import { comparisonAgainstFloor } from './window.js';
import { assessEntityMention } from './entityNoise.js';
import { SOURCE_DOMINANCE_SHARE, TAG_TREND_MIN_SAMPLE } from './contract.js';
import { dashboardEvidenceToken } from './evidencePredicate.js';
import { resolveFeedHealthState } from '../feedHealth.js';

const ACTIVE_REPORT = 'r.deleted_at IS NULL AND r.superseded_by_report_id IS NULL';

function clockColumn(clock) {
  return clock === 'published' ? 'r.published_at' : 'r.created_at';
}

async function q(pool, sql, params = []) {
  const { rows } = await pool.query(sql, params);
  return rows;
}

function n(row, key) {
  if (!row || row[key] == null) return 0;
  const v = Number(row[key]);
  return Number.isFinite(v) ? v : 0;
}

function dslQuote(value) {
  return `"${String(value).replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
}

export function iocEvidenceHref(metric, window, tag = null) {
  const token = dashboardEvidenceToken({ metric, tag, start: window.start, end: window.end });
  return `/ioc?q=${encodeURIComponent(`dashboard_evidence equals ${dslQuote(token)}`)}`;
}

export function reportHref(window, { clock = 'imported', tag = null, publisher = null, status = null, entity = null, entityType = null } = {}) {
  const params = new URLSearchParams();
  if (status) params.set('status', status);
  if (tag) params.set('tag', tag);
  if (publisher) params.set('publisher', publisher);
  if (entity) params.set('entity', entity);
  if (entityType) params.set('entity_type', entityType);
  const fromKey = clock === 'published' ? 'published_from' : clock === 'finalized' ? 'finalized_from' : 'imported_from';
  const toKey = clock === 'published' ? 'published_to' : clock === 'finalized' ? 'finalized_to' : 'imported_to';
  if (window?.start) params.set(fromKey, window.start);
  if (window?.end) params.set(toKey, window.end);
  const qs = params.toString();
  return `/threat-intelligence/threat-library${qs ? `?${qs}` : ''}`;
}

function measure(value, previous, comparison, extra = {}) {
  const delta = comparison === 'available' ? metricDelta(value, previous) : { absolute: null, percent: null, label: comparison || 'unavailable' };
  return { value, previous: comparison === 'available' ? previous : null, delta, comparison, ...extra };
}

export async function readCoverage(pool) {
  const reports = await q(pool, `SELECT MIN(created_at) AS floor FROM threat_reports WHERE deleted_at IS NULL`);
  let attributions = null;
  try {
    const rows = await q(pool, `SELECT MIN(first_ingested_at) AS floor FROM ioc_source_attributions WHERE is_backfill = FALSE`);
    attributions = rows[0]?.floor || null;
  } catch (err) {
    if (err?.code !== '42P01') throw err;
  }
  return {
    threat_library_from: reports[0]?.floor || null,
    source_attribution_from: attributions,
    limitations: [
      { code: 'report_tag_provenance', status: 'partial', detail: 'Report tags that existed before provenance was recorded are unknown. They are not labelled AI or analyst.' },
      { code: 'same_source_sightings', status: 'unavailable', detail: 'Repeated sightings from the same source are not a stored history. last_seen is not used as a sighting event.' },
      { code: 'ioc_status_transitions', status: 'unavailable', detail: 'Historical active/expired transitions are not a stored history. The dashboard does not report them.' },
      { code: 'entity_link_time', status: 'not_used', detail: 'Entity mention time is the report clock. The report/entity link timestamp is rewritten on re-analysis and is not an observation time.' },
      { code: 'latest_finalization', status: 'current_value_only', detail: 'finalized_at is the latest finalization. If a report is reopened and finalized again, the earlier finalization is not retained.' }
    ]
  };
}

export async function readReportIntake(pool, window, comparison) {
  const cur = await q(pool, `
    SELECT
      COUNT(*) FILTER (WHERE r.created_at >= $1 AND r.created_at < $2)::int AS imported,
      COUNT(*) FILTER (WHERE r.finalized_at >= $1 AND r.finalized_at < $2)::int AS finalized,
      COUNT(*) FILTER (WHERE r.created_at >= $1 AND r.created_at < $2 AND r.published_at IS NOT NULL AND r.published_at >= $1 AND r.published_at < $2)::int AS published_in_window,
      COUNT(*) FILTER (WHERE r.created_at >= $1 AND r.created_at < $2 AND r.published_at IS NULL)::int AS missing_publication,
      PERCENTILE_CONT(0.5) WITHIN GROUP (ORDER BY EXTRACT(EPOCH FROM (r.created_at - r.published_at)) / 86400.0)
        FILTER (WHERE r.created_at >= $1 AND r.created_at < $2 AND r.published_at IS NOT NULL) AS median_lag_days
    FROM threat_reports r
    WHERE ${ACTIVE_REPORT}
  `, [window.start, window.end]);
  let prev = [{ imported: null, finalized: null }];
  if (comparison === 'available') {
    prev = await q(pool, `
      SELECT
        COUNT(*) FILTER (WHERE r.created_at >= $1 AND r.created_at < $2)::int AS imported,
        COUNT(*) FILTER (WHERE r.finalized_at >= $1 AND r.finalized_at < $2)::int AS finalized
      FROM threat_reports r
      WHERE ${ACTIVE_REPORT}
    `, [window.previous.start, window.previous.end]);
  }
  const row = cur[0] || {};
  const previous = prev[0] || {};
  const lag = row.median_lag_days == null ? null : Math.round(Number(row.median_lag_days) * 10) / 10;
  return {
    reports_imported: measure(n(row, 'imported'), comparison === 'available' ? n(previous, 'imported') : null, comparison, {
      unit: 'reports',
      clock: 'imported',
      href: reportHref(window, { clock: 'imported' })
    }),
    reports_finalized: measure(n(row, 'finalized'), comparison === 'available' ? n(previous, 'finalized') : null, comparison, {
      unit: 'reports',
      clock: 'latest_finalization',
      href: reportHref(window, { clock: 'finalized' })
    }),
    published_in_import_window: {
      value: n(row, 'published_in_window'),
      unit: 'reports',
      detail: 'Imported in this window and also published inside the same window.'
    },
    missing_publication_dates: {
      value: n(row, 'missing_publication'),
      unit: 'reports',
      detail: 'Imported in this window with no publication timestamp. Not counted as zero lag.'
    },
    publication_lag: {
      value: lag,
      unit: 'days',
      detail: 'Median of import time minus publication time for reports imported in this window that have a publication timestamp. Negative means the stored publication time is after import.',
      sample: n(row, 'imported') - n(row, 'missing_publication')
    }
  };
}

export async function readReportSeries(pool, window, unit) {
  const rows = await q(pool, `
    SELECT to_char(date_trunc($3, r.created_at AT TIME ZONE $4), CASE WHEN $3 = 'hour' THEN 'YYYY-MM-DD HH24:00' ELSE 'YYYY-MM-DD' END) AS bucket,
           COUNT(*) FILTER (WHERE TRUE)::int AS imported,
           0::int AS finalized
      FROM threat_reports r
     WHERE ${ACTIVE_REPORT}
       AND r.created_at >= $1 AND r.created_at < $2
     GROUP BY 1
    UNION ALL
    SELECT to_char(date_trunc($3, r.finalized_at AT TIME ZONE $4), CASE WHEN $3 = 'hour' THEN 'YYYY-MM-DD HH24:00' ELSE 'YYYY-MM-DD' END),
           0,
           COUNT(*)::int
      FROM threat_reports r
     WHERE ${ACTIVE_REPORT}
       AND r.finalized_at >= $1 AND r.finalized_at < $2
     GROUP BY 1
  `, [window.start, window.end, unit, window.timezone]);
  const by = new Map();
  for (const row of rows) {
    const cur = by.get(row.bucket) || { bucket: row.bucket, imported: 0, finalized: 0 };
    cur.imported += n(row, 'imported');
    cur.finalized += n(row, 'finalized');
    by.set(row.bucket, cur);
  }
  return [...by.values()].sort((a, b) => a.bucket.localeCompare(b.bucket));
}

function unavailableIoc(reason) {
  return {
    available: false,
    reason,
    new_canonical_iocs: { value: null, unit: 'canonical_iocs', comparison: 'unavailable' },
    new_source_observations: { value: null, unit: 'source_associations', comparison: 'unavailable' },
    additional_source_observations: { value: null, unit: 'source_associations', comparison: 'unavailable' },
    corroborated_canonical_iocs: { value: null, unit: 'canonical_iocs', comparison: 'unavailable' },
    type_breakdown: [],
    series: []
  };
}

export async function readIocIntake(pool, window, comparison, freshness) {
  if (freshness?.ioc_metrics !== 'ready') return unavailableIoc(freshness?.note || 'ioc_facts_not_ready');
  const sql = `
    SELECT
      (SELECT COUNT(*)::int FROM dashboard_canonical_identities c
        WHERE c.identity_created_at >= $1 AND c.identity_created_at < $2) AS new_identities,
      (SELECT COUNT(*)::int FROM dashboard_source_associations a
        WHERE a.first_observed_at >= $1 AND a.first_observed_at < $2) AS associations,
      (SELECT COUNT(*)::int FROM dashboard_source_associations a
        WHERE a.classification = 'additional' AND a.first_observed_at >= $1 AND a.first_observed_at < $2) AS additional,
      (SELECT COUNT(DISTINCT a.canonical_key)::int FROM dashboard_source_associations a
        WHERE a.classification = 'additional' AND a.first_observed_at >= $1 AND a.first_observed_at < $2) AS corroborated,
      (SELECT COUNT(*)::int FROM dashboard_source_associations a
        WHERE a.classification = 'ambiguous' AND a.first_observed_at >= $1 AND a.first_observed_at < $2) AS ambiguous
  `;
  const cur = (await q(pool, sql, [window.start, window.end]))[0] || {};
  let prev = {};
  if (comparison === 'available') {
    prev = (await q(pool, sql, [window.previous.start, window.previous.end]))[0] || {};
  }
  const types = await q(pool, `
    SELECT identity_type, COUNT(*)::int AS n
      FROM dashboard_canonical_identities
     WHERE identity_created_at >= $1 AND identity_created_at < $2
     GROUP BY identity_type
     ORDER BY n DESC
  `, [window.start, window.end]);
  const bucketUnit = window.duration_ms <= 48 * 3600 * 1000 ? 'hour' : 'day';
  const seriesRows = await q(pool, `
    SELECT to_char(date_trunc($3, identity_created_at AT TIME ZONE $4), CASE WHEN $3 = 'hour' THEN 'YYYY-MM-DD HH24:00' ELSE 'YYYY-MM-DD' END) AS bucket,
           COUNT(*)::int AS new_canonical_iocs,
           0::int AS additional_source_observations
      FROM dashboard_canonical_identities
     WHERE identity_created_at >= $1 AND identity_created_at < $2
     GROUP BY 1
    UNION ALL
    SELECT to_char(date_trunc($3, first_observed_at AT TIME ZONE $4), CASE WHEN $3 = 'hour' THEN 'YYYY-MM-DD HH24:00' ELSE 'YYYY-MM-DD' END),
           0,
           COUNT(*)::int
      FROM dashboard_source_associations
     WHERE classification = 'additional'
       AND first_observed_at >= $1 AND first_observed_at < $2
     GROUP BY 1
  `, [window.start, window.end, bucketUnit, window.timezone]);
  const seriesMap = new Map();
  for (const row of seriesRows) {
    const cur = seriesMap.get(row.bucket) || { bucket: row.bucket, new_canonical_iocs: 0, additional_source_observations: 0 };
    cur.new_canonical_iocs += n(row, 'new_canonical_iocs');
    cur.additional_source_observations += n(row, 'additional_source_observations');
    seriesMap.set(row.bucket, cur);
  }
  const series = [...seriesMap.values()].sort((a, b) => a.bucket.localeCompare(b.bucket));
  const side = comparison === 'available' ? 'available' : comparison;
  return {
    available: true,
    ambiguous_source_observations: {
      value: n(cur, 'ambiguous'),
      unit: 'source_associations',
      detail: 'Same-timestamp multi-source arrivals, or associations that are not strictly after the identity was created. Excluded from additional-source observations.'
    },
    new_canonical_iocs: measure(n(cur, 'new_identities'), side === 'available' ? n(prev, 'new_identities') : null, side, {
      unit: 'canonical_iocs',
      clock: 'identity_created',
      href: iocEvidenceHref('new_canonical_iocs', window)
    }),
    new_source_observations: measure(n(cur, 'associations'), side === 'available' ? n(prev, 'associations') : null, side, {
      unit: 'source_associations',
      clock: 'association_recorded',
      href: `/overview/evidence?metric=new_source_observations&start=${encodeURIComponent(window.start)}&end=${encodeURIComponent(window.end)}`
    }),
    additional_source_observations: measure(n(cur, 'additional'), side === 'available' ? n(prev, 'additional') : null, side, {
      unit: 'source_associations',
      clock: 'association_recorded',
      href: `/overview/evidence?metric=additional_source_observations&start=${encodeURIComponent(window.start)}&end=${encodeURIComponent(window.end)}`
    }),
    corroborated_canonical_iocs: measure(n(cur, 'corroborated'), side === 'available' ? n(prev, 'corroborated') : null, side, {
      unit: 'canonical_iocs',
      clock: 'association_recorded',
      href: iocEvidenceHref('corroborated_canonical_iocs', window)
    }),
    type_breakdown: types.map((row) => ({ identity_type: row.identity_type, count: n(row, 'n'), unit: 'canonical_iocs' })),
    series
  };
}

function concentration(row) {
  const sources = n(row, 'sources');
  const top = n(row, 'top_cnt');
  const total = n(row, 'total_cnt');
  const share = total > 0 ? top / total : null;
  return {
    sources,
    single_source: sources === 1,
    source_dominated: sources > 1 && share != null && share >= SOURCE_DOMINANCE_SHARE,
    top_source_share: share == null ? null : Math.round(share * 1000) / 1000
  };
}

function boundedPage(limit, offset) {
  const lim = Number(limit);
  const off = Number(offset);
  return {
    limit: Number.isInteger(lim) ? Math.min(50, Math.max(1, lim)) : 25,
    offset: Number.isInteger(off) ? Math.min(500, Math.max(0, off)) : 0
  };
}

export async function readIocTagRanks(pool, window, comparison, { view = 'top', limit = 25, offset = 0 } = {}) {
  const page = boundedPage(limit, offset);
  limit = page.limit;
  offset = page.offset;
  const params = [window.start, window.end];
  let prevStart = null;
  let prevEnd = null;
  if (comparison === 'available') {
    prevStart = window.previous.start;
    prevEnd = window.previous.end;
    params.push(prevStart, prevEnd);
  }
  const prevJoin = comparison === 'available'
    ? `LEFT JOIN (
         SELECT tag_id, COUNT(*)::int AS n
           FROM dashboard_ioc_tag_first
          WHERE first_assigned_at >= $3 AND first_assigned_at < $4
          GROUP BY tag_id
       ) prev ON prev.tag_id = t.id`
    : '';
  const prevSelect = comparison === 'available' ? 'COALESCE(prev.n, 0)::int AS previous_n' : 'NULL::int AS previous_n';
  let having = '';
  if (view === 'new') having = 'AND born.first_ever >= $1 AND born.first_ever < $2';
  if (view === 'rising') having = `AND born.first_ever < $1 AND (COALESCE(cur.n, 0) - COALESCE(prev.n, 0)) > 0`;
  if (view === 'declining') having = `AND COALESCE(prev.n, 0) > 0 AND (COALESCE(cur.n, 0) - COALESCE(prev.n, 0)) < 0`;
  if ((view === 'rising' || view === 'declining') && comparison !== 'available') {
    return { view, unit: 'canonical_iocs', comparison, items: [], reason: 'previous_period_unsupported' };
  }
  const order = view === 'declining'
    ? '(COALESCE(cur.n, 0) - COALESCE(prev.n, 0)) ASC'
    : view === 'rising'
      ? '(COALESCE(cur.n, 0) - COALESCE(prev.n, 0)) DESC'
      : 'COALESCE(cur.n, 0) DESC';
  const rows = await q(pool, `
    SELECT t.id, t.name, t.created_at AS catalog_created_at,
           COALESCE(cur.n, 0)::int AS current_n,
           ${prevSelect},
           born.first_ever
      FROM tags t
      JOIN (
            SELECT tag_id, MIN(first_assigned_at) AS first_ever
              FROM dashboard_ioc_tag_first
             GROUP BY tag_id
           ) born ON born.tag_id = t.id
      LEFT JOIN (
            SELECT tag_id, COUNT(*)::int AS n
              FROM dashboard_ioc_tag_first
             WHERE first_assigned_at >= $1 AND first_assigned_at < $2
             GROUP BY tag_id
           ) cur ON cur.tag_id = t.id
      ${prevJoin}
     WHERE t.enabled = TRUE
       ${view === 'top' ? 'AND COALESCE(cur.n, 0) > 0' : having}
     ORDER BY ${order}, t.name
     LIMIT ${Number(limit)} OFFSET ${Number(offset)}
  `, params);
  const ids = rows.map((row) => Number(row.id));
  let conc = new Map();
  if (ids.length) {
    const crows = await q(pool, `
      SELECT tag_id,
             COUNT(*)::int AS sources,
             MAX(cnt)::int AS top_cnt,
             SUM(cnt)::int AS total_cnt
        FROM (
              SELECT tag_id, source_key, COUNT(DISTINCT canonical_key)::int AS cnt
                FROM dashboard_ioc_tag_source_first
               WHERE first_asserted_at >= $1 AND first_asserted_at < $2
                 AND tag_id = ANY($3::bigint[])
               GROUP BY tag_id, source_key
             ) s
       GROUP BY tag_id
    `, [window.start, window.end, ids]);
    conc = new Map(crows.map((row) => [Number(row.tag_id), concentration(row)]));
  }
  const items = rows.filter((row) => {
    if (view !== 'rising' && view !== 'declining') return true;
    const curN = n(row, 'current_n');
    const prevN = n(row, 'previous_n');
    return Math.max(curN, prevN) >= TAG_TREND_MIN_SAMPLE;
  }).map((row) => {
    const current = n(row, 'current_n');
    const previous = comparison === 'available' ? n(row, 'previous_n') : null;
    const meta = conc.get(Number(row.id)) || { sources: 0, single_source: false, source_dominated: false, top_source_share: null };
    const catalogNew = row.catalog_created_at && Date.parse(row.catalog_created_at) >= Date.parse(window.start) && Date.parse(row.catalog_created_at) < Date.parse(window.end);
    return {
      name: row.name,
      current,
      ...measure(current, previous, comparison),
      unit: 'canonical_iocs',
      first_observed_at: row.first_ever,
      new_catalog_entry: Boolean(catalogNew),
      first_ioc_assignment_in_window: row.first_ever && Date.parse(row.first_ever) >= Date.parse(window.start) && Date.parse(row.first_ever) < Date.parse(window.end),
      ...meta,
      href: iocEvidenceHref('ioc_tag_first', window, row.name)
    };
  });
  return {
    view,
    unit: 'canonical_iocs',
    clock: 'direct_tag_first_assignment',
    comparison,
    items
  };
}

export async function readReportTagRanks(pool, window, comparison, { view = 'top', clock = 'imported', limit = 25, offset = 0 } = {}) {
  const page = boundedPage(limit, offset);
  limit = page.limit;
  offset = page.offset;
  const col = clockColumn(clock);
  if ((view === 'rising' || view === 'declining') && comparison !== 'available') {
    return { view, unit: 'reports', comparison, items: [], reason: 'previous_period_unsupported' };
  }
  const params = [window.start, window.end];
  let prevSql = 'NULL::int AS previous_n';
  if (comparison === 'available') {
    params.push(window.previous.start, window.previous.end);
    prevSql = `COUNT(DISTINCT r.id) FILTER (WHERE ${col} >= $3 AND ${col} < $4)::int AS previous_n`;
  }
  // Top keeps previous-window rows in the scan so previous_n is a real count;
  // the current-window restriction is a HAVING on current_n, not a WHERE.
  const currentFilter = view === 'new'
    ? 'AND born.first_ever >= $1 AND born.first_ever < $2'
    : view === 'top'
      ? `AND ${col} >= ${comparison === 'available' ? '$3' : '$1'} AND ${col} < $2`
      : '';
  const havingSql = view === 'top'
    ? `HAVING COUNT(DISTINCT r.id) FILTER (WHERE ${col} >= $1 AND ${col} < $2) > 0`
    : '';
  const rows = await q(pool, `
    SELECT t.id, t.name, t.created_at AS catalog_created_at,
           COUNT(DISTINCT r.id) FILTER (WHERE ${col} >= $1 AND ${col} < $2)::int AS current_n,
           ${prevSql},
           born.first_ever,
           COUNT(DISTINCT COALESCE(NULLIF(btrim(r.source_name), ''), r.source_type))
             FILTER (WHERE ${col} >= $1 AND ${col} < $2)::int AS publishers
      FROM tags t
      JOIN threat_report_tags rt ON rt.tag_id = t.id
      JOIN threat_reports r ON r.id = rt.report_id AND ${ACTIVE_REPORT}
      JOIN (
            SELECT rt2.tag_id, MIN(rt2.created_at) AS first_ever
              FROM threat_report_tags rt2
              JOIN threat_reports r2 ON r2.id = rt2.report_id AND r2.deleted_at IS NULL AND r2.superseded_by_report_id IS NULL
             GROUP BY rt2.tag_id
           ) born ON born.tag_id = t.id
     WHERE t.enabled = TRUE
       ${currentFilter}
     GROUP BY t.id, t.name, t.created_at, born.first_ever
     ${havingSql}
     ORDER BY current_n DESC, t.name
     LIMIT ${Number(limit)} OFFSET ${Number(offset)}
  `, params);
  let items = rows.map((row) => ({
    name: row.name,
    current: n(row, 'current_n'),
    publishers: n(row, 'publishers'),
    ...measure(n(row, 'current_n'), comparison === 'available' ? n(row, 'previous_n') : null, comparison),
    unit: 'reports',
    new_catalog_entry: row.catalog_created_at && Date.parse(row.catalog_created_at) >= Date.parse(window.start) && Date.parse(row.catalog_created_at) < Date.parse(window.end),
    first_report_assignment_in_window: row.first_ever && Date.parse(row.first_ever) >= Date.parse(window.start) && Date.parse(row.first_ever) < Date.parse(window.end),
    href: reportHref(window, { clock, tag: row.name })
  }));
  if (view === 'new') items = items.filter((row) => row.first_report_assignment_in_window);
  if (view === 'rising') items = items.filter((row) => !row.first_report_assignment_in_window && (row.delta?.absolute || 0) > 0 && Math.max(row.current, row.previous || 0) >= TAG_TREND_MIN_SAMPLE);
  if (view === 'declining') items = items.filter((row) => (row.delta?.absolute || 0) < 0 && Math.max(row.current, row.previous || 0) >= TAG_TREND_MIN_SAMPLE);
  items.sort((a, b) => {
    if (view === 'rising' || view === 'declining') return (b.delta?.absolute || 0) - (a.delta?.absolute || 0) || b.current - a.current;
    return b.current - a.current;
  });
  const ids = rows.filter((row) => items.some((item) => item.name === row.name)).map((row) => Number(row.id));
  if (ids.length) {
    const prov = await q(pool, `
      SELECT t.name, a.provenance, COUNT(*)::int AS n
        FROM threat_report_tag_assertions a
        JOIN tags t ON t.id = a.tag_id
        JOIN threat_reports r ON r.id = a.report_id AND ${ACTIVE_REPORT}
       WHERE a.tag_id = ANY($3::bigint[])
         AND ${clockColumn(clock)} >= $1 AND ${clockColumn(clock)} < $2
       GROUP BY t.name, a.provenance
    `, [window.start, window.end, ids]);
    const byName = new Map();
    for (const row of prov) {
      if (!byName.has(row.name)) byName.set(row.name, {});
      byName.get(row.name)[row.provenance] = n(row, 'n');
    }
    for (const item of items) item.provenance = byName.get(item.name) || { unknown: null };
  }
  return { view, unit: 'reports', clock, comparison, items: items.slice(0, limit) };
}

export async function readEntityRanks(pool, window, { entityType, clock = 'imported', limit = 25 } = {}) {
  const col = clockColumn(clock);
  const rows = await q(pool, `
    SELECT e.id, e.name, e.entity_type,
           COUNT(DISTINCT r.id)::int AS reports,
           COUNT(DISTINCT COALESCE(NULLIF(btrim(r.source_name), ''), r.source_type))::int AS publishers
      FROM threat_report_entities re
      JOIN threat_entities e ON e.id = re.entity_id
      JOIN threat_reports r ON r.id = re.report_id AND ${ACTIVE_REPORT}
     WHERE e.entity_type = $3
       AND ${col} >= $1 AND ${col} < $2
     GROUP BY e.id, e.name, e.entity_type
     ORDER BY reports DESC, e.name
     LIMIT 80
  `, [window.start, window.end, entityType]);
  const kept = [];
  let suppressed = 0;
  for (const row of rows) {
    const verdict = assessEntityMention(row);
    if (!verdict.include) {
      suppressed += 1;
      continue;
    }
    if (n(row, 'reports') < 2) continue;
    kept.push(row);
    if (kept.length >= limit) break;
  }
  return {
    entity_type: entityType,
    label: 'AI-extracted mention',
    confirmed_attribution: false,
    unit: 'reports',
    clock,
    suppressed,
    items: kept.map((row) => ({
      name: row.name,
      reports: n(row, 'reports'),
      publishers: n(row, 'publishers'),
      catalog_resolved: false,
      href: reportHref(window, { clock, entity: row.name, entityType })
    }))
  };
}

export async function readAttention(pool) {
  const review = await q(pool, `
    SELECT COUNT(*)::int AS n, MIN(r.created_at) AS oldest
      FROM threat_reports r
     WHERE ${ACTIVE_REPORT} AND r.analysis_status = 'review_required'
  `);
  const oldest = await q(pool, `
    SELECT r.public_id, r.title, r.created_at
      FROM threat_reports r
     WHERE ${ACTIVE_REPORT} AND r.analysis_status = 'review_required'
     ORDER BY r.created_at ASC
     LIMIT 1
  `);
  const failed = await q(pool, `
    SELECT COUNT(*)::int AS n
      FROM threat_reports r
     WHERE ${ACTIVE_REPORT} AND r.analysis_status IN ('failed', 'cancelled')
  `);
  const reasons = await q(pool, `
    SELECT COALESCE(NULLIF(btrim(r.failure_reason), ''), '(no reason recorded)') AS reason, COUNT(*)::int AS n
      FROM threat_reports r
     WHERE ${ACTIVE_REPORT} AND r.analysis_status IN ('failed', 'cancelled')
     GROUP BY 1
     ORDER BY n DESC
     LIMIT 5
  `);
  const pending = await q(pool, `
    SELECT COUNT(*)::int AS n
      FROM threat_report_candidates c
      JOIN threat_reports r ON r.id = c.report_id
     WHERE ${ACTIVE_REPORT}
       AND r.analysis_status = 'review_required'
       AND c.review_status = 'pending'
       AND c.match_state IN ('new', 'needs_review')
  `);
  const linked = await q(pool, `
    SELECT COUNT(*)::int AS n
      FROM threat_report_ioc_sources s
      JOIN threat_reports r ON r.id = s.report_id
     WHERE ${ACTIVE_REPORT}
       AND s.approved_at IS NULL
       AND s.dismissed_at IS NULL
       AND s.lifecycle_status IN ('discovered', 'inspected')
  `);
  const feeds = await readFeedHealth(pool);
  const published = await q(pool, `
    SELECT name, consecutive_failures, first_failure_error, last_status
      FROM published_feeds
     WHERE enabled = TRUE
       AND (consecutive_failures > 0 OR last_status = 'failed')
     ORDER BY consecutive_failures DESC, name
     LIMIT 20
  `);
  const oldestAt = review[0]?.oldest || null;
  const ageHours = oldestAt ? Math.max(0, (Date.now() - Date.parse(oldestAt)) / 3600000) : null;
  return {
    window_independent: true,
    reports_awaiting_review: n(review[0], 'n'),
    oldest_review_at: oldestAt,
    oldest_review_age_hours: ageHours == null ? null : Math.round(ageHours * 10) / 10,
    oldest_review_href: oldest[0]?.public_id ? `/threat-intelligence/threat-library/${oldest[0].public_id}` : null,
    review_href: '/threat-intelligence/threat-library?status=review_ready',
    pending_actionable_candidates: n(pending[0], 'n'),
    failed_imports: n(failed[0], 'n'),
    failure_reasons: reasons.map((row) => ({ reason: row.reason, count: n(row, 'n') })),
    failed_href: '/threat-intelligence/threat-library?status=failed',
    linked_sources_awaiting_decision: n(linked[0], 'n'),
    feeds,
    failing_feeds: feeds.items.filter((row) => row.health === 'failed').length,
    published_feeds_failing: published.map((row) => ({
      name: row.name,
      consecutive_failures: n(row, 'consecutive_failures'),
      error: row.first_failure_error || null,
      href: '/threat-intelligence/published-feeds'
    }))
  };
}

async function readFeedHealth(pool) {
  const rows = await q(pool, `
    SELECT f.key, f.name, f.active, f.schedule_cron,
           j.status, j.finished_at, j.started_at, j.error_message,
           j.records_inserted, j.records_unchanged
      FROM integration_feeds f
      LEFT JOIN LATERAL (
            SELECT status, finished_at, started_at, error_message, records_inserted, records_unchanged
              FROM integration_queue_jobs q
             WHERE q.integration_key = f.key
             ORDER BY q.queued_at DESC
             LIMIT 1
           ) j ON TRUE
     WHERE f.archived_at IS NULL
     ORDER BY f.name
  `);
  const items = rows.map((row) => {
    const health = resolveFeedHealthState(row.active !== false, row.status || 'never', 0, []);
    const last = row.finished_at || row.started_at || null;
    const ageDays = last ? (Date.now() - Date.parse(last)) / 86400000 : null;
    const frequent = isLikelyFrequentCron(row.schedule_cron);
    const silence = health === 'success' && frequent && ageDays != null && ageDays > 3;
    return {
      key: row.key,
      name: row.name,
      health,
      last_terminal_status: row.status || 'never',
      last_success_at: ['success', 'skipped'].includes(String(row.status || '')) ? last : null,
      last_event_at: last,
      error: health === 'failed' ? (row.error_message || null) : null,
      silence: silence ? 'unexpected_for_frequent_schedule' : null,
      href: '/threat-intelligence/feeds'
    };
  });
  return {
    items: items.filter((row) => row.health === 'failed' || row.health === 'warning' || row.silence),
    failing: items.filter((row) => row.health === 'failed'),
    detail: 'Health uses the latest queue outcome. A successful empty or unchanged sync is healthy. Silence is flagged only for cron schedules that look more frequent than weekly, after three days without a terminal run.'
  };
}

function isLikelyFrequentCron(cron) {
  const parts = String(cron || '').trim().split(/\s+/);
  if (parts.length < 5) return false;
  const dayOfMonth = parts[2];
  const dayOfWeek = parts[4];
  return dayOfMonth === '*' && dayOfWeek === '*';
}

export async function readFeedContribution(pool, window, freshness) {
  if (freshness?.ioc_metrics !== 'ready') {
    return { available: false, reason: freshness?.note || 'ioc_facts_not_ready', items: [] };
  }
  const rows = await q(pool, `
    SELECT a.source_key,
           MIN(a.source_name) AS source_name,
           COUNT(*) FILTER (WHERE a.first_observed_at >= $1 AND a.first_observed_at < $2)::int AS new_source_observations,
           COUNT(*) FILTER (WHERE a.classification = 'additional' AND a.first_observed_at >= $1 AND a.first_observed_at < $2)::int AS additional_source_observations,
           COUNT(DISTINCT a.canonical_key) FILTER (
             WHERE a.first_observed_at >= $1 AND a.first_observed_at < $2
               AND c.identity_created_at >= $1 AND c.identity_created_at < $2
           )::int AS new_canonical_contribution,
           COUNT(*) FILTER (
             WHERE a.first_observed_at >= $1 AND a.first_observed_at < $2
               AND c.identity_created_at < $1
           )::int AS known_ioc_observations
      FROM dashboard_source_associations a
      JOIN dashboard_canonical_identities c ON c.canonical_key = a.canonical_key
     WHERE a.first_observed_at >= $1 AND a.first_observed_at < $2
     GROUP BY a.source_key
     ORDER BY new_source_observations DESC
     LIMIT 25
  `, [window.start, window.end]);
  const body = {
    available: true,
    units: {
      new_source_observations: 'source_associations',
      new_canonical_contribution: 'canonical_iocs',
      additional_source_observations: 'source_associations',
      known_ioc_observations: 'source_associations'
    },
    items: rows.map((row) => ({
      source_key: row.source_key,
      source_name: row.source_name,
      new_source_observations: n(row, 'new_source_observations'),
      new_canonical_contribution: n(row, 'new_canonical_contribution'),
      additional_source_observations: n(row, 'additional_source_observations'),
      known_ioc_observations: n(row, 'known_ioc_observations'),
      last_success_at: null,
      health: null,
      href: '/threat-intelligence/feeds'
    }))
  };
  try {
    return await attachFeedHealth(pool, body);
  } catch (err) {
    if (err?.code === '42P01' || err?.code === '42703') return body;
    throw err;
  }
}

async function attachFeedHealth(pool, body) {
  const keys = body.items.map((row) => String(row.source_key || '')).filter((key) => key.startsWith('feed:'));
  if (!keys.length) return body;
  const rows = await q(pool, `
    SELECT f.integration_id::text AS integration_id, f.active, f.schedule_cron,
           latest.status AS latest_status, latest.finished_at AS latest_finished,
           ok.finished_at AS last_success_at
      FROM integration_feeds f
      LEFT JOIN LATERAL (
        SELECT status, finished_at
          FROM integration_queue_jobs q
         WHERE q.integration_key = f.key
         ORDER BY q.queued_at DESC
         LIMIT 1
      ) latest ON TRUE
      LEFT JOIN LATERAL (
        SELECT finished_at
          FROM integration_queue_jobs q
         WHERE q.integration_key = f.key
           AND q.status IN ('success', 'skipped')
         ORDER BY q.finished_at DESC NULLS LAST
         LIMIT 1
      ) ok ON TRUE
     WHERE f.integration_id::text = ANY($1::text[])
  `, [keys.map((key) => key.slice(5))]);
  const byId = new Map(rows.map((row) => [`feed:${row.integration_id}`, row]));
  for (const item of body.items) {
    const row = byId.get(item.source_key);
    if (!row) continue;
    const health = resolveFeedHealthState(row.active !== false, row.latest_status || 'never', 0, []);
    item.health = health;
    item.last_success_at = row.last_success_at || null;
    const last = row.latest_finished ? Date.parse(row.latest_finished) : NaN;
    const ageDays = Number.isFinite(last) ? (Date.now() - last) / 86400000 : null;
    item.silence = health === 'success' && isLikelyFrequentCron(row.schedule_cron) && ageDays != null && ageDays > 3
      ? 'unexpected_for_frequent_schedule'
      : null;
  }
  return body;
}

export async function readPublisherContribution(pool, window, freshness) {
  const reports = await q(pool, `
    SELECT COALESCE(NULLIF(btrim(r.source_name), ''), '(unnamed publisher)') AS publisher,
           COUNT(*) FILTER (WHERE r.created_at >= $1 AND r.created_at < $2)::int AS reports_imported,
           COUNT(*) FILTER (WHERE r.finalized_at >= $1 AND r.finalized_at < $2)::int AS reports_finalized
      FROM threat_reports r
     WHERE ${ACTIVE_REPORT}
       AND (
         (r.created_at >= $1 AND r.created_at < $2)
         OR (r.finalized_at >= $1 AND r.finalized_at < $2)
       )
     GROUP BY 1
     ORDER BY reports_imported DESC, publisher
     LIMIT 25
  `, [window.start, window.end]);
  let promotions = new Map();
  if (freshness?.ioc_metrics === 'ready') {
    const rows = await q(pool, `
      SELECT publisher,
             COUNT(DISTINCT canonical_key) FILTER (WHERE identity_created_at >= $1 AND identity_created_at < $2)::int AS new_identities,
             COUNT(DISTINCT canonical_key) FILTER (WHERE identity_created_at < $1)::int AS previously_known
        FROM (
              SELECT COALESCE(NULLIF(btrim(r.source_name), ''), '(unnamed publisher)') AS publisher,
                     c.canonical_key,
                     c.identity_created_at
                FROM threat_reports r
                JOIN threat_report_candidates cand ON cand.report_id = r.id
                JOIN dashboard_identity_members m
                  ON m.ioc_item_id = cand.matched_ioc_id
                 AND m.observable_type = cand.matched_ioc_observable_type
                JOIN dashboard_canonical_identities c ON c.canonical_key = m.canonical_key
               WHERE ${ACTIVE_REPORT}
                 AND r.created_at >= $1 AND r.created_at < $2
                 AND cand.review_status IN ('approved', 'created_ioc')
                 AND cand.matched_ioc_id IS NOT NULL
             ) s
       GROUP BY publisher
    `, [window.start, window.end]);
    promotions = new Map(rows.map((row) => [row.publisher, row]));
  }
  return {
    available: true,
    ioc_promotion_available: freshness?.ioc_metrics === 'ready',
    detail: 'Previously known promotions are canonical identities that already existed before the window. They are not additional-source observations. Novelty is a share of promoted identities, not a quality score.',
    items: reports.map((row) => {
      const promo = promotions.get(row.publisher);
      const created = promo ? n(promo, 'new_identities') : null;
      const known = promo ? n(promo, 'previously_known') : null;
      const denom = created != null && known != null ? created + known : null;
      return {
        publisher: row.publisher,
        reports_imported: n(row, 'reports_imported'),
        reports_finalized: n(row, 'reports_finalized'),
        new_canonical_ioc_contribution: created,
        previously_known_ioc_contribution: known,
        novelty_ratio: denom != null && denom >= 10 ? Math.round((created / denom) * 1000) / 1000 : null,
        novelty_sample: denom,
        href: reportHref(window, { clock: 'imported', publisher: row.publisher })
      };
    })
  };
}

export async function readSourceLabels(pool, window, freshness, entityKind) {
  if (freshness?.ioc_metrics !== 'ready') {
    return { available: false, reason: freshness?.note || 'ioc_facts_not_ready', items: [] };
  }
  try {
    const rows = await q(pool, `
      SELECT a.source_label,
             COUNT(DISTINCT m.canonical_key)::int AS iocs,
             COUNT(DISTINCT a.feed_key)::int AS sources,
             BOOL_OR(a.resolution_status = 'resolved' AND a.entity_id IS NOT NULL) AS catalog_resolved
        FROM ioc_source_attributions a
        JOIN dashboard_identity_members m
          ON m.ioc_item_id = a.ioc_id AND m.observable_type = a.ioc_observable_type
       WHERE a.withdrawn_at IS NULL
         AND a.is_backfill = FALSE
         AND a.entity_kind = $3
         AND a.first_ingested_at >= $1 AND a.first_ingested_at < $2
       GROUP BY a.source_label
      HAVING COUNT(DISTINCT m.canonical_key) >= 3
       ORDER BY iocs DESC, a.source_label
       LIMIT 15
    `, [window.start, window.end, entityKind]);
    return {
      available: true,
      label: 'Source-reported label',
      confirmed_attribution: false,
      unit: 'canonical_iocs',
      clock: 'first_ingested',
      detail: 'Feed-reported labels ingested in the window, excluding backfill rows. A label is not a confirmed catalog attribution.',
      items: rows.map((row) => ({
        name: row.source_label,
        iocs: n(row, 'iocs'),
        sources: n(row, 'sources'),
        catalog_resolved: row.catalog_resolved === true
      }))
    };
  } catch (err) {
    if (err?.code === '42P01') return { available: false, reason: 'source_attributions_unavailable', items: [] };
    throw err;
  }
}

export function applyComparisonFloor(window, floorIso) {
  return comparisonAgainstFloor(window, floorIso);
}

export async function readEvidencePage(pool, { metric, start, end, limit = 50 }) {
  const bounds = [start, end, limit];
  if (metric === 'new_source_observations' || metric === 'additional_source_observations') {
    const where = metric === 'additional_source_observations'
      ? `a.classification = 'additional' AND a.first_observed_at >= $1 AND a.first_observed_at < $2`
      : `a.first_observed_at >= $1 AND a.first_observed_at < $2`;
    const count = await q(pool, `SELECT COUNT(*)::int AS n FROM dashboard_source_associations a WHERE ${where}`, [start, end]);
    const items = await q(pool, `
      SELECT a.source_name, a.source_key, a.classification, a.first_observed_at,
             i.observable, i.observable_type, i.public_id
        FROM dashboard_source_associations a
        JOIN dashboard_canonical_identities c ON c.canonical_key = a.canonical_key
        JOIN ioc_items i ON i.id = c.representative_ioc_id AND i.observable_type = c.representative_type
       WHERE ${where}
       ORDER BY a.first_observed_at DESC
       LIMIT $3
    `, bounds);
    return {
      metric,
      unit: 'source_associations',
      count: n(count[0], 'n'),
      items: items.map((row) => ({
        source_name: row.source_name,
        classification: row.classification,
        recorded_at: row.first_observed_at,
        observable: row.observable,
        observable_type: row.observable_type,
        href: row.public_id ? `/ioc/details/${row.public_id}` : null
      }))
    };
  }
  return { metric, unit: null, count: null, items: [], reason: 'unsupported_metric' };
}

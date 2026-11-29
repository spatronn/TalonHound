/**
 * Read-only MCP intelligence summary. Uses the same dashboard services as the UI.
 */

import { METRICS, DASHBOARD_CONTRACT_VERSION } from './contract.js';
import { loadAttention, loadOverview, loadSources, loadTopics } from './service.js';

const SECTIONS = new Set([
  'overview', 'reports', 'iocs', 'highlights', 'attention',
  'report_tags', 'ioc_tags', 'malware', 'threat_actors', 'campaigns',
  'sources', 'publishers', 'definitions'
]);

function slim(items, limit) {
  return Array.isArray(items) ? items.slice(0, limit) : [];
}

export async function getIntelligenceSummary(pool, args = {}) {
  const preset = args.preset || (args.start && args.end ? 'custom' : '7d');
  const query = {
    preset,
    start: args.start,
    end: args.end,
    from: args.from,
    to: args.to,
    timezone: args.timezone || 'UTC',
    clock: args.clock || 'imported'
  };
  const requested = Array.isArray(args.sections) && args.sections.length
    ? args.sections.filter((name) => SECTIONS.has(name))
    : [...SECTIONS];
  const limit = Math.min(15, Math.max(1, Number(args.limit) || 8));
  const want = (name) => requested.includes(name);

  const overview = await loadOverview(pool, query);
  if (!overview.ok) {
    return { error: { code: 'INVALID_INPUT', message: overview.message || 'Invalid window' } };
  }
  const out = {
    contract_version: DASHBOARD_CONTRACT_VERSION,
    question: 'What changed in TalonHound during the selected window?',
    window: overview.window,
    comparison: overview.comparison,
    freshness: overview.freshness,
    coverage: overview.coverage,
    read_only: true,
    sections: {}
  };
  if (want('overview') || want('reports') || want('iocs')) {
    out.sections.intake = overview.intake;
  }
  if (want('highlights')) out.sections.highlights = overview.highlights;
  if (want('attention')) {
    const attention = await loadAttention(pool);
    out.sections.attention = attention.attention;
    out.sections.all_clear = attention.all_clear;
  }
  const clock = query.clock === 'published' ? 'published' : 'imported';
  if (want('report_tags')) {
    const body = await loadTopics(pool, { ...query, kind: 'report_tag', view: 'top', clock, limit });
    out.sections.report_tags = { top: slim(body.topics?.items, limit) };
  }
  if (want('ioc_tags')) {
    const [top, fresh, rising, declining] = await Promise.all(['top', 'new', 'rising', 'declining'].map((view) =>
      loadTopics(pool, { ...query, kind: 'ioc_tag', view, limit })
    ));
    out.sections.ioc_tags = {
      top: slim(top.topics?.items, limit),
      new: slim(fresh.topics?.items, limit),
      rising: slim(rising.topics?.items, limit),
      declining: slim(declining.topics?.items, limit),
      available: top.topics?.available !== false && !top.topics?.reason
    };
  }
  if (want('malware') || want('threat_actors') || want('campaigns')) {
    out.sections.mentions = {};
    for (const kind of ['malware', 'threat_actors', 'campaigns']) {
      if (!want(kind) && !(want('malware') && kind === 'malware')) continue;
      if (!want(kind)) continue;
      const entity = kind === 'threat_actors' ? 'threat_actor' : kind === 'campaigns' ? 'campaign' : 'malware';
      const body = await loadTopics(pool, { ...query, kind: entity, clock, limit });
      out.sections.mentions[entity] = {
        label: 'AI-extracted mention',
        confirmed_attribution: false,
        items: slim(body.topics?.items, limit)
      };
    }
  }
  if (want('sources') || want('publishers')) {
    const sources = await loadSources(pool, query);
    if (want('sources')) out.sections.feeds = sources.feeds;
    if (want('publishers')) out.sections.publishers = sources.publishers;
  }
  if (want('definitions')) out.sections.definitions = METRICS;
  return out;
}

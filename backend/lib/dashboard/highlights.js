/**
 * Deterministic, evidence-backed highlights. No model calls.
 * A highlight is emitted only when its sample floor is met. At most five,
 * in a fixed priority order.
 */

import { HIGHLIGHT_MIN_SAMPLE } from './contract.js';

function num(value) {
  const n = Number(value);
  return Number.isFinite(n) ? n : null;
}

/**
 * @param {object} input
 * @returns {object[]}
 */
export function buildHighlights(input = {}) {
  const out = [];
  const push = (row) => {
    if (out.length >= 5) return;
    out.push(row);
  };

  const review = num(input.attention?.reports_awaiting_review);
  const oldestHours = num(input.attention?.oldest_review_age_hours);
  if (review != null && review >= HIGHLIGHT_MIN_SAMPLE && oldestHours != null && oldestHours >= 72) {
    push({
      id: 'review_backlog',
      title: 'Analyst review backlog is aging',
      detail: `${review} reports are awaiting review. The oldest has been waiting about ${Math.round(oldestHours)} hours. This is current operational state, not the selected history window.`,
      numbers: [
        { label: 'Reports awaiting review', value: review, unit: 'reports' },
        { label: 'Oldest waiting', value: Math.round(oldestHours), unit: 'hours' }
      ],
      href: input.attention?.review_href || '/threat-intelligence/threat-library?status=review_ready',
      comparison: null
    });
  }

  const failed = num(input.attention?.failed_imports);
  if (failed != null && failed >= 3) {
    push({
      id: 'failed_imports',
      title: 'Threat Library imports are failing',
      detail: `${failed} reports are in a failed state. Open the failed list for the recorded failure reasons.`,
      numbers: [{ label: 'Failed reports', value: failed, unit: 'reports' }],
      href: input.attention?.failed_href || '/threat-intelligence/threat-library?status=failed',
      comparison: null
    });
  }

  const feeds = num(input.attention?.failing_feeds);
  if (feeds != null && feeds >= 1) {
    push({
      id: 'failing_feeds',
      title: 'Intelligence feeds need attention',
      detail: `${feeds} enabled feed${feeds === 1 ? ' is' : 's are'} in a failed health state. An empty or unchanged successful sync is not counted as a failure.`,
      numbers: [{ label: 'Failing feeds', value: feeds, unit: 'feeds' }],
      href: '/threat-intelligence/feeds',
      comparison: null
    });
  }

  const extra = input.intake?.additional_source_observations;
  const extraCur = num(extra?.value);
  const extraPrev = num(extra?.previous);
  const extraDelta = extraCur != null && extraPrev != null ? extraCur - extraPrev : null;
  if (extraCur != null && extraCur >= 20 && extraDelta != null && extraDelta >= 10 && input.comparison === 'available') {
    push({
      id: 'additional_sources',
      title: 'More existing IOCs were seen from an additional source',
      detail: `${extraCur} additional-source observations were recorded in this window, ${extraDelta} more than the previous window. Each observation is one identity/source association, not a unique IOC and not proof the sources are independent.`,
      numbers: [
        { label: 'Additional-source observations', value: extraCur, unit: 'source_associations' },
        { label: 'Change vs previous window', value: extraDelta, unit: 'source_associations' }
      ],
      href: extra?.href || null,
      comparison: extra?.delta || null,
      window: input.window || null
    });
  }

  const freshTag = input.new_multi_source_tag;
  if (freshTag && num(freshTag.iocs) >= 10 && num(freshTag.sources) >= 2 && !freshTag.source_dominated) {
    push({
      id: 'new_multisource_tag',
      title: `New IOC tag “${freshTag.name}” has multi-source coverage`,
      detail: `${freshTag.iocs} canonical IOCs received “${freshTag.name}” for the first time in this window, from ${freshTag.sources} sources. This is a new direct tag assignment pattern, not a new catalog entry unless marked.`,
      numbers: [
        { label: 'Canonical IOCs', value: freshTag.iocs, unit: 'canonical_iocs' },
        { label: 'Sources', value: freshTag.sources, unit: 'sources' }
      ],
      href: freshTag.href || null,
      window: input.window || null
    });
  }

  const rising = input.rising_ioc_tag;
  if (rising && num(rising.absolute) >= 15 && num(rising.sources) >= 2 && !rising.source_dominated && !rising.single_source) {
    push({
      id: 'rising_ioc_tag',
      title: `Direct tag “${rising.name}” is covering more IOCs`,
      detail: `${rising.current} canonical IOCs were first assigned “${rising.name}” in this window, ${rising.absolute} more than the previous window, across ${rising.sources} sources.`,
      numbers: [
        { label: 'Canonical IOCs this window', value: rising.current, unit: 'canonical_iocs' },
        { label: 'Change', value: rising.absolute, unit: 'canonical_iocs' }
      ],
      href: rising.href || null,
      window: input.window || null
    });
  }

  const theme = input.rising_report_tag;
  if (theme && num(theme.reports) >= 3 && num(theme.publishers) >= 2 && num(theme.absolute) > 0) {
    push({
      id: 'rising_report_theme',
      title: `Report tag “${theme.name}” is showing up across publishers`,
      detail: `${theme.reports} reports in this window carry “${theme.name}”, from ${theme.publishers} publishers. This describes the imported reporting, not global attacker activity.`,
      numbers: [
        { label: 'Reports', value: theme.reports, unit: 'reports' },
        { label: 'Publishers', value: theme.publishers, unit: 'publishers' }
      ],
      href: theme.href || null,
      window: input.window || null
    });
  }

  const mention = input.mention;
  if (mention && num(mention.reports) >= 3 && num(mention.publishers) >= 2) {
    push({
      id: 'repeated_mention',
      title: `${mention.kind_label} “${mention.name}” is mentioned across publishers`,
      detail: `AI-extracted mention only — not confirmed attribution. ${mention.reports} reports from ${mention.publishers} publishers in this window. Names are shown as extracted.`,
      numbers: [
        { label: 'Reports', value: mention.reports, unit: 'reports' },
        { label: 'Publishers', value: mention.publishers, unit: 'publishers' }
      ],
      href: mention.href || null,
      window: input.window || null
    });
  }

  return out;
}

import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { api } from '../lib/api.js';
import { catchupStorageKey, readCatchup, writeCatchup } from '../lib/dashboardCheckpoint.js';
import {
  OVERVIEW_PRESETS,
  alignSeries,
  bucketAxisLabel,
  bucketLabelOf,
  formatAgo,
  formatCount,
  formatDelta,
  formatInstant,
  formatWindowRange,
  groupedBarLayout,
  intelligenceHighlights,
  overviewSearchParams,
  parseOverviewUrl,
  plural
} from '../lib/dashboardView.js';
import './overview.css';

const TABLE_PREVIEW_ROWS = 10;
const ERROR_LABELS = {
  attention: 'Needs attention',
  overview: 'Intake and highlights',
  sources: 'Source contribution',
  reportTags: 'Report tags',
  iocTags: 'IOC tags',
  threats: 'Named threats'
};

function useOverviewState() {
  const [params, setParams] = useSearchParams();
  const state = useMemo(() => parseOverviewUrl(params), [params]);
  const setState = useCallback((patch) => {
    const next = { ...state, ...patch };
    setParams(overviewSearchParams(next), { replace: true });
  }, [setParams, state]);
  return [state, setState];
}

function queryOf(state, checkpoint) {
  const q = { timezone: state.timezone, clock: state.clock };
  if (state.preset === 'custom') {
    q.preset = 'custom';
    q.from = state.from;
    q.to = state.to;
  } else if (state.preset === 'since_checkpoint') {
    q.preset = 'since_checkpoint';
    q.start = checkpoint?.at || '';
  } else {
    q.preset = state.preset;
  }
  return q;
}

function deltaTone(delta) {
  if (!delta) return '';
  if (delta.label === 'new') return 'is-new';
  if (delta.absolute > 0) return 'is-up';
  if (delta.absolute < 0) return 'is-down';
  return '';
}

/**
 * A KPI tile. Clickable tiles are whole-card links with an arrow affordance;
 * the long metric definition is the tooltip and the accessible description.
 */
function Metric({ label, metric, note, size = 'lg' }) {
  const value = metric?.value;
  const delta = formatDelta(metric?.delta);
  const definition = metric?.detail || '';
  const previous = metric?.previous != null ? `Previous window ${formatCount(metric.previous)}` : '';
  const title = [definition, previous].filter(Boolean).join('\n');
  const clickable = Boolean(metric?.href) && value != null;
  const body = (
    <>
      <span className="ov-kpi-label">{label}{clickable ? <span className="ov-kpi-go" aria-hidden="true">→</span> : null}</span>
      <span className="ov-kpi-value" title={value == null ? 'Unavailable' : String(value)}>
        {formatCount(value)}
        {metric?.unit === 'days' && value != null ? <span className="ov-kpi-unit"> days</span> : null}
      </span>
      <span className="ov-kpi-meta">
        {delta ? <span className={`ov-delta ${deltaTone(metric?.delta)}`}>{delta}</span> : null}
        {note ? <span className="ov-kpi-note">{note}</span> : null}
      </span>
      {definition ? <span className="ov-sr">{definition}</span> : null}
    </>
  );
  const cls = `ov-kpi ov-kpi-${size}${clickable ? ' is-link' : ''}`;
  if (clickable) return <Link className={cls} to={metric.href} title={title || undefined}>{body}</Link>;
  return <div className={cls} title={title || undefined}>{body}</div>;
}

function AttentionCard({ label, value, note, href, tone }) {
  const body = (
    <>
      <span className="ov-kpi-label">{label}{href ? <span className="ov-kpi-go" aria-hidden="true">→</span> : null}</span>
      <span className={`ov-kpi-value${tone ? ` ${tone}` : ''}`}>{value}</span>
      {note ? <span className="ov-kpi-meta"><span className="ov-kpi-note">{note}</span></span> : null}
    </>
  );
  if (href) return <Link className="ov-kpi ov-kpi-md is-link" to={href}>{body}</Link>;
  return <div className="ov-kpi ov-kpi-md">{body}</div>;
}

/** Grouped bar chart with a zero-based axis, legend, per-bar tooltips and an exact-value table. */
function useMeasuredWidth(fallback = 480) {
  const ref = useRef(null);
  const [width, setWidth] = useState(fallback);
  useEffect(() => {
    const el = ref.current;
    if (!el || typeof ResizeObserver === 'undefined') return undefined;
    const ro = new ResizeObserver(([entry]) => {
      const w = Math.round(entry.contentRect.width);
      if (w > 0) setWidth((prev) => (Math.abs(prev - w) > 1 ? w : prev));
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, []);
  return [ref, width];
}

function BarChart({ title, rows, series, unit, timezone, note }) {
  const keys = series.map((s) => s.key);
  const [boxRef, boxWidth] = useMeasuredWidth();
  // The viewBox follows the rendered width so axis text stays at its CSS size.
  const layout = groupedBarLayout(rows, keys, { width: Math.max(240, boxWidth), height: 180 });
  const every = Math.max(1, Math.ceil(rows.length / Math.max(2, Math.floor(layout.innerW / 56))));
  const hasValue = rows.some((row) => keys.some((key) => row[key] != null && row[key] > 0));
  const summary = `${title}. ${rows.length} ${unit === 'hour' ? 'hourly' : 'daily'} buckets in ${timezone}. Highest value ${formatCount(layout.max)}.`;
  return (
    <figure className="ov-chart" ref={boxRef}>
      <figcaption className="ov-chart-head">
        <span className="ov-chart-title">{title}</span>
        <span className="ov-legend">
          {series.map((s) => (
            <span key={s.key} className="ov-legend-item"><span className={`ov-swatch ${s.className}`} aria-hidden="true" />{s.label}</span>
          ))}
        </span>
      </figcaption>
      {!rows.length || !hasValue ? <p className="ov-muted">No values in this window.</p> : (
        <svg viewBox={`0 0 ${layout.width} ${layout.height}`} width={layout.width} height={layout.height} role="img" aria-label={summary}>
          <line className="ov-axis" x1={layout.padLeft} x2={layout.padLeft + layout.innerW} y1={layout.baseline} y2={layout.baseline} />
          <line className="ov-grid" x1={layout.padLeft} x2={layout.padLeft + layout.innerW} y1={layout.padTop} y2={layout.padTop} />
          <text className="ov-tick" x={layout.padLeft - 6} y={layout.padTop + 4} textAnchor="end">{formatCount(layout.max)}</text>
          <text className="ov-tick" x={layout.padLeft - 6} y={layout.baseline + 4} textAnchor="end">0</text>
          {layout.groups.map((group, index) => (
            <g key={group.bucket}>
              {group.bars.map((bar, k) => (bar.value == null ? (
                <rect key={bar.key} className="ov-bar-missing" x={bar.x} y={layout.padTop} width={bar.w} height={layout.baseline - layout.padTop}>
                  <title>{`${group.bucket} · ${series[k].label}: no history`}</title>
                </rect>
              ) : (
                <rect key={bar.key} className={`ov-bar ${series[k].className}`} x={bar.x} y={bar.y} width={bar.w} height={Math.max(bar.h, 0)} rx="1.5">
                  <title>{`${group.bucket} · ${series[k].label}: ${formatCount(bar.value)}`}</title>
                </rect>
              )))}
              {(layout.groups.length - 1 - index) % every === 0 ? (
                <text className="ov-tick" x={group.x + group.w / 2} y={layout.height - 6} textAnchor="middle">{bucketAxisLabel(group.bucket, unit)}</text>
              ) : null}
            </g>
          ))}
        </svg>
      )}
      {note ? <p className="ov-muted ov-chart-note">{note}</p> : null}
      {rows.length ? (
        <details className="ov-details">
          <summary>Exact values</summary>
          <table className="ov-table ov-table-compact">
            <thead><tr><th>Bucket</th>{series.map((s) => <th key={s.key} className="num">{s.label}</th>)}</tr></thead>
            <tbody>
              {rows.map((row) => (
                <tr key={row.bucket}>
                  <td>{row.bucket}</td>
                  {keys.map((key) => <td key={key} className="num">{row[key] == null ? 'No history' : formatCount(row[key])}</td>)}
                </tr>
              ))}
            </tbody>
          </table>
        </details>
      ) : null}
    </figure>
  );
}

function Segmented({ label, options, value, onChange }) {
  return (
    <div className="ov-seg" role="group" aria-label={label}>
      {options.map(([id, text]) => (
        <button key={id} type="button" aria-pressed={value === id} onClick={() => onChange(id)}>{text}</button>
      ))}
    </div>
  );
}

const TREND_VIEWS = [['top', 'Top'], ['new', 'New'], ['rising', 'Rising'], ['declining', 'Declining']];

function SourceNotes({ row }) {
  return (
    <>
      {row.publishers != null ? <span className="ov-chip">{plural(row.publishers, 'publisher')}</span> : null}
      {row.sources != null ? <span className="ov-chip">{plural(row.sources, 'source')}</span> : null}
      {row.single_source ? <span className="ov-chip is-caution" title="Exactly one contributing source">Single source</span> : null}
      {row.source_dominated ? <span className="ov-chip is-caution" title="One source accounts for at least 75 percent">Source-dominated</span> : null}
      {row.new_catalog_entry ? <span className="ov-chip">New catalog entry</span> : null}
      {row.catalog_resolved ? <span className="ov-chip">Catalog match</span> : null}
    </>
  );
}

/** Ranked trend table: current vs previous window. */
function TrendTable({ rows, unitLabel, caption, loading }) {
  const [expanded, setExpanded] = useState(false);
  if (!rows) return <Pending loading={loading} />;
  if (rows.reason || rows.available === false) {
    return <p className="ov-muted">{rows.reason === 'previous_period_unsupported' ? 'The previous window is before recorded history, so trends are not shown.' : (rows.reason || 'This ranking is not available for the selected window.')}</p>;
  }
  if (!rows.items?.length) return <p className="ov-muted">Nothing in this view for the selected window.</p>;
  const visible = expanded ? rows.items : rows.items.slice(0, TABLE_PREVIEW_ROWS);
  return (
    <>
      <div className="ov-table-wrap">
        <table className="ov-table">
          <caption className="ov-sr">{caption}</caption>
          <thead>
            <tr>
              <th>Name</th>
              <th className="num">{unitLabel}</th>
              <th className="num">Previous</th>
              <th className="num">Change</th>
              <th>Sources</th>
            </tr>
          </thead>
          <tbody>
            {visible.map((row) => (
              <tr key={row.name}>
                <td className="ov-name">{row.href ? <Link to={row.href}>{row.name}</Link> : row.name}</td>
                <td className="num" title={String(row.current)}>{formatCount(row.current ?? row.reports ?? row.iocs)}</td>
                <td className="num">{row.previous == null ? '—' : formatCount(row.previous)}</td>
                <td className={`num ov-delta ${deltaTone(row.delta)}`} title={row.delta?.label === 'new' ? 'None in the previous window' : undefined}>
                  {row.delta?.label === 'new' ? 'New' : formatDelta(row.delta)}
                </td>
                <td><SourceNotes row={row} /></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {rows.items.length > TABLE_PREVIEW_ROWS ? (
        <button type="button" className="ov-more" aria-expanded={expanded} onClick={() => setExpanded((v) => !v)}>
          {expanded ? 'Show fewer' : `Show all ${rows.items.length}`}
        </button>
      ) : null}
    </>
  );
}

/** Named threats have no previous-window comparison; show reports and publishers only. */
function MentionTable({ rows, loading }) {
  const [expanded, setExpanded] = useState(false);
  if (!rows) return <Pending loading={loading} />;
  if (rows.reason || rows.available === false) return <p className="ov-muted">{rows.reason || 'Not available for the selected window.'}</p>;
  if (!rows.items?.length) return <p className="ov-muted">No mentions in this window.</p>;
  const visible = expanded ? rows.items : rows.items.slice(0, TABLE_PREVIEW_ROWS);
  return (
    <>
      <div className="ov-table-wrap">
        <table className="ov-table">
          <caption className="ov-sr">AI-extracted named threat mentions</caption>
          <thead><tr><th>Name as extracted</th><th className="num">Reports</th><th className="num">Publishers</th><th>Notes</th></tr></thead>
          <tbody>
            {visible.map((row) => (
              <tr key={row.name}>
                <td className="ov-name">{row.href ? <Link to={row.href}>{row.name}</Link> : row.name}</td>
                <td className="num">{formatCount(row.reports ?? row.current)}</td>
                <td className="num">{formatCount(row.publishers)}</td>
                <td>
                  {row.publishers === 1 ? <span className="ov-chip is-caution">One publisher</span> : null}
                  {row.catalog_resolved ? <span className="ov-chip">Catalog match</span> : null}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {rows.items.length > TABLE_PREVIEW_ROWS ? (
        <button type="button" className="ov-more" aria-expanded={expanded} onClick={() => setExpanded((v) => !v)}>
          {expanded ? 'Show fewer' : `Show all ${rows.items.length}`}
        </button>
      ) : null}
    </>
  );
}

/** Skeleton while loading; a plain statement once the request has failed. */
function Pending({ loading }) {
  if (loading) return <div className="ov-skel" aria-busy="true" />;
  return <p className="ov-muted">Not loaded. Use Retry above.</p>;
}

function When({ iso, timezone }) {
  if (!iso) return null;
  return <time dateTime={iso} title={`${formatInstant(iso, timezone)} (${iso})`}>{formatAgo(iso) || formatInstant(iso, timezone)}</time>;
}

export function OverviewPage({ userId = null }) {
  const [state, setState] = useOverviewState();
  const [attention, setAttention] = useState(null);
  const [overview, setOverview] = useState(null);
  const [topics, setTopics] = useState({});
  const [sources, setSources] = useState(null);
  const [errors, setErrors] = useState({});
  const [loading, setLoading] = useState(true);
  const [tick, setTick] = useState(0);
  const key = userId == null ? null : catchupStorageKey(window.location.origin, userId);
  const checkpoint = key ? readCatchup(window.localStorage, key) : { status: 'unavailable', at: null };

  const load = useCallback(async () => {
    setLoading(true);
    if (state.preset === 'since_checkpoint' && checkpoint.status !== 'ok') {
      setOverview(null);
      setSources(null);
      setTopics({});
      setErrors({ overview: 'Use Mark caught up first. Opening the page does not set the mark.' });
      setLoading(false);
      const att = await api.get('/dashboard/attention').then((r) => r.data).catch(() => null);
      setAttention(att);
      return;
    }
    const q = queryOf(state, checkpoint);
    const nextErrors = {};
    const grab = async (name, path, params) => {
      try {
        const { data } = await api.get(path, { params });
        return data;
      } catch (err) {
        nextErrors[name] = err?.response?.data?.message || err.message || 'Request failed';
        return null;
      }
    };
    const [att, ov, feeds, reportTags, iocTags, threats] = await Promise.all([
      grab('attention', '/dashboard/attention'),
      grab('overview', '/dashboard/overview', q),
      grab('sources', '/dashboard/sources', q),
      grab('reportTags', '/dashboard/topics', { ...q, kind: 'report_tag', view: state.reportView, clock: state.clock, limit: 25 }),
      grab('iocTags', '/dashboard/topics', { ...q, kind: 'ioc_tag', view: state.iocView, limit: 25 }),
      grab('threats', '/dashboard/topics', { ...q, kind: state.threat, clock: state.clock, limit: 15 })
    ]);
    setAttention(att);
    setOverview(ov);
    setSources(feeds);
    setTopics({ reportTags: reportTags?.topics, iocTags: iocTags?.topics, threats: threats?.topics });
    setErrors(nextErrors);
    setLoading(false);
  }, [state, checkpoint.at, checkpoint.status]);

  useEffect(() => { load(); }, [load, tick]);

  function markCaughtUp() {
    const boundary = overview?.window?.end;
    if (!key || !boundary) return;
    writeCatchup(window.localStorage, key, boundary);
    setTick((n) => n + 1);
  }

  const reports = overview?.intake?.reports;
  const iocs = overview?.intake?.iocs;
  const freshness = overview?.freshness;
  const tz = overview?.window?.timezone || state.timezone;
  const att = attention?.attention;
  const highlights = intelligenceHighlights(overview?.highlights);
  const unit = overview?.intake?.series_unit || overview?.buckets?.unit || 'day';
  // One bucket set for every chart so the x-axes line up (the server's label
  // list omits a partial last bucket that a series can still return).
  const labels = [...new Set([
    ...(overview?.buckets?.labels || []),
    ...(overview?.intake?.report_series || []).map((row) => row.bucket),
    ...(iocs?.series || []).map((row) => row.bucket)
  ])].sort();
  const reportRows = alignSeries(overview?.intake?.report_series, labels, ['imported', 'finalized'], {
    floorLabel: bucketLabelOf(overview?.coverage?.threat_library_from, tz, unit)
  });
  const iocRows = alignSeries(iocs?.series, labels, ['new_canonical_iocs', 'additional_source_observations'], {
    floorLabel: bucketLabelOf(overview?.coverage?.source_attribution_from, tz, unit)
  });
  const partialNote = unit === 'day' ? 'The first and last days are partial: the window starts and ends at the current time of day.' : null;
  const silentFeeds = (att?.feeds?.items || []).filter((row) => row.silence);

  return (
    <div className="ov">
      <header className="ov-head">
        <div className="ov-head-text">
          <h1 className="ov-title">Overview</h1>
          <p className="ov-window">
            {overview?.window ? (
              <span title={`${overview.window.start} → ${overview.window.end} (half-open)`}>{formatWindowRange(overview.window)}</span>
            ) : <span className="ov-muted">{loading ? 'Resolving window…' : 'Window unavailable'}</span>}
            <span className="ov-dot" aria-hidden="true">·</span>
            <span>{tz}</span>
            {freshness ? (
              <>
                <span className="ov-dot" aria-hidden="true">·</span>
                <span className={freshness.status === 'ready' ? 'ov-ok' : 'ov-warn'} title={freshness.note || freshness.last_success_at || ''}>
                  {freshness.status === 'ready'
                    ? <>IOC facts current{freshness.last_success_at ? <> as of {formatInstant(freshness.last_success_at, tz, { withYear: false }).split(', ')[1]}</> : null}</>
                    : `IOC facts ${freshness.status}`}
                </span>
              </>
            ) : null}
          </p>
        </div>
        <div className="ov-controls">
          <Segmented
            label="Time window"
            value={state.preset}
            onChange={(preset) => setState({ preset })}
            options={OVERVIEW_PRESETS.map((p) => [p.id, p.id === 'since_checkpoint' ? 'Since caught up' : p.label.replace('Last ', '')])}
          />
          {state.preset === 'custom' ? (
            <span className="ov-dates">
              <input aria-label="From date" type="date" value={state.from} onChange={(e) => setState({ from: e.target.value })} />
              <input aria-label="To date" type="date" value={state.to} onChange={(e) => setState({ to: e.target.value })} />
            </span>
          ) : null}
          <label className="ov-tz">
            <span className="ov-sr">Timezone</span>
            <input aria-label="Timezone" value={state.timezone} onChange={(e) => setState({ timezone: e.target.value })} size={16} />
          </label>
          <button type="button" onClick={() => setTick((n) => n + 1)} disabled={loading}>{loading ? 'Loading…' : 'Refresh'}</button>
          <button
            type="button"
            onClick={markCaughtUp}
            disabled={!overview?.window?.end}
            title="Saves the end of this window in this browser for your account. Since caught up then starts there. Opening the page never moves it."
          >
            Mark caught up
          </button>
        </div>
      </header>
      {checkpoint.status === 'ok' ? (
        <p className="ov-muted ov-checkpoint">Caught up to <time dateTime={checkpoint.at} title={checkpoint.at}>{formatInstant(checkpoint.at, tz)}</time> in this browser.</p>
      ) : null}
      {checkpoint.status === 'invalid' || checkpoint.status === 'future' ? (
        <p className="ov-warn ov-checkpoint">The saved caught-up mark was ignored because it is invalid or in the future.</p>
      ) : null}
      {checkpoint.status === 'unavailable' && state.preset === 'since_checkpoint' ? (
        <p className="ov-warn ov-checkpoint">Browser storage is unavailable, so a caught-up mark cannot be saved.</p>
      ) : null}

      {Object.keys(errors).length ? (
        <p className="ov-error" role="alert">
          {Object.keys(errors).length === 1
            ? `${ERROR_LABELS[Object.keys(errors)[0]] || Object.keys(errors)[0]}: ${Object.values(errors)[0]}`
            : `Could not load ${Object.keys(errors).map((name) => ERROR_LABELS[name] || name).join(', ')}. ${[...new Set(Object.values(errors))].join(' ')}`}
          <button type="button" onClick={() => setTick((n) => n + 1)}>Retry</button>
        </p>
      ) : null}

      <section className="ov-band" aria-labelledby="ov-h-attention">
        <h2 id="ov-h-attention">Needs attention <span className="ov-h-note">current state, not the selected window</span></h2>
        {!attention ? <Pending loading={loading} /> : attention.all_clear ? (
          <p className="ov-ok">All clear. No review backlog, failed imports, pending linked sources or failing feeds.</p>
        ) : (
          <div className="ov-kpis">
            {att?.reports_awaiting_review > 0 ? (
              <AttentionCard
                label="Reports awaiting review"
                value={formatCount(att.reports_awaiting_review)}
                note={att.oldest_review_age_hours != null ? `Oldest waiting ${Math.round(att.oldest_review_age_hours)} h` : null}
                href={att.review_href}
              />
            ) : null}
            {att?.failed_imports > 0 ? (
              <AttentionCard
                label="Failed imports"
                value={formatCount(att.failed_imports)}
                tone="ov-warn"
                note={(att.failure_reasons || []).slice(0, 2).map((r) => `${r.count}× ${r.reason}`).join(' · ') || null}
                href={att.failed_href}
              />
            ) : null}
            {att?.pending_actionable_candidates > 0 ? (
              <AttentionCard label="IOC candidates awaiting a decision" value={formatCount(att.pending_actionable_candidates)} href={att.review_href} note="In reports under review" />
            ) : null}
            {att?.linked_sources_awaiting_decision > 0 ? (
              <AttentionCard label="Linked sources awaiting a decision" value={formatCount(att.linked_sources_awaiting_decision)} />
            ) : null}
            {att?.failing_feeds > 0 ? (
              <AttentionCard label="Failing feeds" value={formatCount(att.failing_feeds)} tone="ov-warn" href="/threat-intelligence/feeds" />
            ) : null}
            {silentFeeds.map((row) => (
              <AttentionCard key={row.key} label="Feed unexpectedly quiet" value={row.name} href={row.href} note="Frequent schedule, no finished run for over 3 days. Not a failure." />
            ))}
            {(att?.published_feeds_failing || []).map((row) => (
              <AttentionCard key={row.name} label="Published feed failing" value={row.name} tone="ov-warn" href={row.href} note={row.error || `${row.consecutive_failures} consecutive failures`} />
            ))}
          </div>
        )}
      </section>

      <section className="ov-band" aria-labelledby="ov-h-highlights">
        <h2 id="ov-h-highlights">Intelligence highlights</h2>
        {!overview ? <Pending loading={loading} /> : highlights.length ? (
          <ul className="ov-highlights">
            {highlights.map((row) => (
              <li key={row.id} className="ov-highlight">
                <div>
                  <strong>{row.title}</strong>
                  <p className="ov-muted">{row.detail}</p>
                </div>
                {row.href ? <Link className="ov-go" to={row.href}>Open evidence →</Link> : null}
              </li>
            ))}
          </ul>
        ) : (
          <p className="ov-muted">No intelligence change met its evidence threshold in this window.</p>
        )}
      </section>

      <section className="ov-band" aria-labelledby="ov-h-intake">
        <h2 id="ov-h-intake">Intelligence intake</h2>
        {!reports && !iocs ? <Pending loading={loading} /> : (
          <>
            <div className="ov-kpis">
              <Metric label="Reports imported" metric={reports?.reports_imported} />
              <Metric label="Reports finalized" metric={reports?.reports_finalized} note="Latest finalization" />
              <Metric label="New canonical IOCs" metric={iocs?.new_canonical_iocs} />
              <Metric label="IOCs gaining an additional source" metric={iocs?.corroborated_canonical_iocs} />
            </div>
            <div className="ov-kpis ov-kpis-secondary">
              <Metric size="sm" label="Additional-source observations" metric={iocs?.additional_source_observations} note="Associations, not unique IOCs" />
              <Metric size="sm" label="Published inside the window" metric={reports?.published_in_import_window} note="Of the reports imported" />
              <Metric size="sm" label="Median publication lag" metric={reports?.publication_lag} note={reports?.publication_lag?.sample != null ? `${formatCount(reports.publication_lag.sample)} reports with a date` : null} />
              <Metric size="sm" label="Missing publication dates" metric={reports?.missing_publication_dates} note="Not counted as zero lag" />
            </div>
            {iocs?.available === false ? <p className="ov-warn">{iocs.reason || 'IOC metrics are still being built and are not shown as complete.'}</p> : null}
            {iocs?.type_breakdown?.length ? (
              <p className="ov-types">
                <span className="ov-muted">New canonical IOCs by type</span>
                {iocs.type_breakdown.map((row) => (
                  <span key={row.identity_type} className="ov-chip">{row.identity_type} {formatCount(row.count)}</span>
                ))}
              </p>
            ) : null}
            <div className="ov-charts">
              <BarChart
                title={unit === 'hour' ? 'Reports per hour' : 'Reports per day'}
                rows={reportRows}
                unit={unit}
                timezone={tz}
                series={[{ key: 'imported', label: 'Imported', className: 's1' }, { key: 'finalized', label: 'Finalized', className: 's2' }]}
                note={partialNote}
              />
              <BarChart
                title="New canonical IOCs"
                rows={iocRows}
                unit={unit}
                timezone={tz}
                series={[{ key: 'new_canonical_iocs', label: 'New canonical IOCs', className: 's1' }]}
              />
              <BarChart
                title="Additional-source observations"
                rows={iocRows}
                unit={unit}
                timezone={tz}
                series={[{ key: 'additional_source_observations', label: 'Additional-source observations', className: 's2' }]}
              />
            </div>
          </>
        )}
      </section>

      <section className="ov-band" aria-labelledby="ov-h-topics">
        <div className="ov-band-head">
          <h2 id="ov-h-topics">Tags and named threats</h2>
          <div className="ov-clock">
            <span className="ov-muted" id="ov-clock-label">Report clock for report tags and named threats</span>
            <Segmented
              label="Report clock for report tags and named threats"
              value={state.clock}
              onChange={(clock) => setState({ clock })}
              options={[['imported', 'Imported'], ['published', 'Published']]}
            />
          </div>
        </div>
        <div className="ov-panels">
          <div className="ov-panel">
            <div className="ov-panel-head">
              <h3>Report tags</h3>
              <Segmented label="Report tag view" value={state.reportView} onChange={(reportView) => setState({ reportView })} options={TREND_VIEWS} />
            </div>
            <TrendTable rows={topics.reportTags} loading={loading} unitLabel="Reports" caption="Report tags by reports in the window" />
          </div>
          <div className="ov-panel">
            <div className="ov-panel-head">
              <h3>IOC tags</h3>
              <Segmented label="IOC tag view" value={state.iocView} onChange={(iocView) => setState({ iocView })} options={TREND_VIEWS} />
            </div>
            <p className="ov-muted ov-panel-note">Canonical IOCs that first received the tag directly. Inherited report tags are not counted.</p>
            <TrendTable rows={topics.iocTags} loading={loading} unitLabel="Canonical IOCs" caption="IOC tags by first direct assignment in the window" />
          </div>
          <div className="ov-panel">
            <div className="ov-panel-head">
              <h3>Named threats</h3>
              <Segmented
                label="Named threat kind"
                value={state.threat}
                onChange={(threat) => setState({ threat })}
                options={[['malware', 'Malware'], ['threat_actor', 'Threat actors'], ['campaign', 'Campaigns']]}
              />
            </div>
            <p className="ov-muted ov-panel-note">AI-extracted mentions in report text. Not confirmed attribution; names are not merged.</p>
            <MentionTable rows={topics.threats} loading={loading} />
          </div>
        </div>
      </section>

      <section className="ov-band" aria-labelledby="ov-h-sources">
        <h2 id="ov-h-sources">Source contribution</h2>
        {!sources ? <Pending loading={loading} /> : (
          <div className="ov-panels">
            <div className="ov-panel">
              <h3>Feeds</h3>
              {sources.feeds?.available === false ? <p className="ov-warn">{sources.feeds.reason}</p> : (
                <div className="ov-table-wrap">
                  <table className="ov-table">
                    <thead>
                      <tr>
                        <th>Source</th>
                        <th className="num" title="Source associations recorded in the window">Observations</th>
                        <th className="num" title="Canonical identities this source established in the window">New IOCs</th>
                        <th className="num" title="Associations to an IOC another source reported first">Additional source</th>
                        <th>Health</th>
                      </tr>
                    </thead>
                    <tbody>
                      {(sources.feeds?.items || []).map((row) => (
                        <tr key={row.source_key}>
                          <td className="ov-name"><Link to={row.href || '/threat-intelligence/feeds'}>{row.source_name}</Link></td>
                          <td className="num">{formatCount(row.new_source_observations)}</td>
                          <td className="num">{formatCount(row.new_canonical_contribution)}</td>
                          <td className="num">{formatCount(row.additional_source_observations)}</td>
                          <td>
                            <span className={row.health === 'success' ? 'ov-ok' : row.health === 'failed' ? 'ov-error' : ''}>{row.health === 'success' ? 'Healthy' : (row.health || '—')}</span>
                            {row.last_success_at ? <span className="ov-muted"> · <When iso={row.last_success_at} timezone={tz} /></span> : null}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
            <div className="ov-panel">
              <h3>Threat Library publishers</h3>
              <div className="ov-table-wrap">
                <table className="ov-table">
                  <thead>
                    <tr>
                      <th>Publisher</th>
                      <th className="num">Imported</th>
                      <th className="num">Finalized</th>
                      <th className="num" title="Promoted canonical IOCs first seen in this window">New IOCs</th>
                      <th className="num" title="Promoted canonical IOCs TalonHound already had before the window">Already known</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(sources.publishers?.items || []).map((row) => (
                      <tr key={row.publisher}>
                        <td className="ov-name">{row.href ? <Link to={row.href}>{row.publisher}</Link> : row.publisher}</td>
                        <td className="num">{formatCount(row.reports_imported)}</td>
                        <td className="num">{formatCount(row.reports_finalized)}</td>
                        <td className="num">{formatCount(row.new_canonical_ioc_contribution)}</td>
                        <td className="num">{formatCount(row.previously_known_ioc_contribution)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <p className="ov-muted ov-panel-note">IOC columns count candidates an analyst promoted from reports imported in the window.</p>
            </div>
          </div>
        )}
      </section>

      {overview?.coverage ? (
        <details className="ov-band ov-coverage">
          <summary><h2>About these numbers</h2></summary>
          <p className="ov-muted">
            Threat Library history starts {overview.coverage.threat_library_from ? formatInstant(overview.coverage.threat_library_from, tz) : 'at an unknown time'}.
            {' '}Source-attribution history starts {overview.coverage.source_attribution_from ? formatInstant(overview.coverage.source_attribution_from, tz) : 'at an unknown time'}.
            {' '}IOC metrics use TalonHound recording time; report import time is not threat activity time.
          </p>
          {overview.coverage.limitations?.length ? (
            <ul>
              {overview.coverage.limitations.map((row) => (
                <li key={row.code}><strong>{row.status.replace(/_/g, ' ')}.</strong> {row.detail}</li>
              ))}
            </ul>
          ) : null}
        </details>
      ) : null}
    </div>
  );
}

export function DashboardEvidencePage() {
  const [params] = useSearchParams();
  const [body, setBody] = useState(null);
  const [error, setError] = useState('');
  useEffect(() => {
    let live = true;
    api.get('/dashboard/evidence', { params: { metric: params.get('metric'), start: params.get('start'), end: params.get('end') } })
      .then(({ data }) => { if (live) setBody(data); })
      .catch((err) => { if (live) setError(err?.response?.data?.message || err.message); });
    return () => { live = false; };
  }, [params]);
  const tz = body?.window?.timezone || 'UTC';
  return (
    <div className="ov">
      <h1 className="ov-title">Observation evidence</h1>
      <p className="ov-muted">
        These rows are source associations, not unique IOCs.
        {body?.window ? <> <span title={`${body.window.start} → ${body.window.end}`}>{formatWindowRange({ ...body.window, timezone: tz })}</span></> : null}
      </p>
      {error ? <p className="ov-error">{error}</p> : null}
      {!body ? <div className="ov-skel" /> : (
        <div className="ov-table-wrap">
          <table className="ov-table">
            <thead><tr><th>IOC</th><th>Source</th><th>Class</th><th>First observed</th></tr></thead>
            <tbody>
              {(body.evidence?.items || []).map((row, index) => (
                <tr key={`${row.observable || index}:${row.source_name}:${row.recorded_at}`}>
                  <td className="ov-name">{row.href ? <Link to={row.href}>{row.observable}</Link> : row.observable}</td>
                  <td>{row.source_name}</td>
                  <td>{row.classification}</td>
                  <td><time dateTime={row.recorded_at} title={row.recorded_at}>{formatInstant(row.recorded_at, tz)}</time></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {body?.evidence?.count != null ? <p className="ov-muted">{formatCount(body.evidence.count)} associations. The table shows the first page.</p> : null}
    </div>
  );
}

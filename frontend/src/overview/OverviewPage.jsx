import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { api } from '../lib/api.js';
import { catchupStorageKey, readCatchup, writeCatchup } from '../lib/dashboardCheckpoint.js';
import {
  OVERVIEW_PRESETS,
  barChartLayout,
  formatCount,
  formatDelta,
  overviewSearchParams,
  parseOverviewUrl
} from '../lib/dashboardView.js';
import './overview.css';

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

function Metric({ label, metric, detail }) {
  const value = metric?.value;
  const body = (
    <>
      <div className="k">{label}</div>
      <div className="v" title={value == null ? 'Unavailable' : String(value)}>{formatCount(value)}</div>
      <div className="d">{detail || metric?.detail || formatDelta(metric?.delta) || metric?.unit || ''}</div>
    </>
  );
  if (metric?.href && value != null) return <Link className="ov-card" to={metric.href}>{body}</Link>;
  return <div className="ov-card">{body}</div>;
}

function Bars({ points, className = '' }) {
  const layout = barChartLayout(points);
  if (!layout.bars.length) return <p className="ov-sub">No bucketed values in this window.</p>;
  return (
    <div className="ov-chart">
      <svg viewBox={`0 0 ${layout.width} ${layout.height}`} role="img" aria-label="Arrival chart">
        {layout.bars.map((bar) => (
          <g key={bar.label}>
            <rect className={className} x={bar.x} y={bar.y} width={bar.w} height={Math.max(bar.h, 0)} rx="2">
              <title>{`${bar.label}: ${bar.value}`}</title>
            </rect>
          </g>
        ))}
      </svg>
      <table className="ov-table">
        <caption className="ov-sub">Exact bucket values</caption>
        <tbody>
          {layout.bars.map((bar) => (
            <tr key={bar.label}><td>{bar.label}</td><td className="num">{formatCount(bar.value)}</td></tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function RankTable({ rows, unit }) {
  if (!rows) return <div className="ov-skel" />;
  if (rows.reason || rows.available === false) {
    return <p className="ov-sub">{rows.reason || 'This ranking is not available for the selected window.'}</p>;
  }
  if (!rows.items?.length) return <p className="ov-sub">Nothing in this view for the selected window.</p>;
  return (
    <table className="ov-table">
      <thead>
        <tr>
          <th>Name</th>
          <th className="num">Current</th>
          <th className="num">Previous</th>
          <th className="num">Change</th>
          <th>Notes</th>
        </tr>
      </thead>
      <tbody>
        {rows.items.map((row) => (
          <tr key={row.name}>
            <td>{row.href ? <Link to={row.href}>{row.name}</Link> : row.name}</td>
            <td className="num" title={String(row.current)}>{formatCount(row.current ?? row.reports ?? row.iocs)}</td>
            <td className="num">{row.previous == null ? '—' : formatCount(row.previous)}</td>
            <td className="num">{formatDelta(row.delta)}</td>
            <td>
              {row.publishers != null ? <span className="ov-chip">{row.publishers} publishers</span> : null}
              {row.sources != null ? <span className="ov-chip">{row.sources} sources</span> : null}
              {row.single_source ? <span className="ov-chip">Single source</span> : null}
              {row.source_dominated ? <span className="ov-chip">Source-dominated</span> : null}
              {row.new_catalog_entry ? <span className="ov-chip">New catalog entry</span> : null}
              {row.provenances ? <span className="ov-chip">{row.provenances.join(', ')}</span> : null}
              {row.ai_extracted ? <span className="ov-chip">AI-extracted mention</span> : null}
              {row.catalog_resolved ? <span className="ov-chip">Catalog match</span> : null}
              <span className="ov-chip">{unit || row.unit || ''}</span>
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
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
      setErrors({ overview: 'Mark caught up in this browser before using that window. The mark is not created when the page loads.' });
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
  const actionable = attention && attention.all_clear === false;

  return (
    <div className="ov">
      <header className="ov-head">
        <div>
          <h1 className="ov-title">Overview</h1>
          <p className="ov-sub">
            What arrived, what is new or rising, and what needs a decision. Counts use the selected window.
            Feed health and the review backlog are current operational state.
          </p>
        </div>
        <div className="ov-controls">
          <div className="ov-seg" role="group" aria-label="Time window">
            {OVERVIEW_PRESETS.map((preset) => (
              <button key={preset.id} type="button" aria-pressed={state.preset === preset.id} onClick={() => setState({ preset: preset.id })}>
                {preset.label}
              </button>
            ))}
          </div>
          {state.preset === 'custom' ? (
            <>
              <input aria-label="From date" type="date" value={state.from} onChange={(e) => setState({ from: e.target.value })} />
              <input aria-label="To date" type="date" value={state.to} onChange={(e) => setState({ to: e.target.value })} />
            </>
          ) : null}
          <label>Timezone <input aria-label="Timezone" value={state.timezone} onChange={(e) => setState({ timezone: e.target.value })} /></label>
          <div className="ov-seg" role="group" aria-label="Report clock">
            <button type="button" aria-pressed={state.clock === 'imported'} onClick={() => setState({ clock: 'imported' })}>Imported</button>
            <button type="button" aria-pressed={state.clock === 'published'} onClick={() => setState({ clock: 'published' })}>Published</button>
          </div>
          <button type="button" onClick={() => setTick((n) => n + 1)}>Refresh</button>
          <button type="button" onClick={markCaughtUp} disabled={!overview?.window?.end}>Mark caught up</button>
        </div>
      </header>

      <p className="ov-sub">
        {overview?.window ? `Window ${overview.window.start} → ${overview.window.end} (${overview.window.timezone}). ` : ''}
        {freshness ? `Facts: ${freshness.status}. ${freshness.note || ''}` : ''}
        {' '}The catch-up mark is stored in this browser for this account only. It is not updated when the page loads.
        {checkpoint.status === 'ok' ? ` Last mark: ${checkpoint.at}.` : ''}
        {checkpoint.status === 'unavailable' ? ' Browser storage is unavailable, so a catch-up mark cannot be saved.' : ''}
        {checkpoint.status === 'invalid' || checkpoint.status === 'future' ? ' The stored catch-up mark was ignored because it is invalid or in the future.' : ''}
      </p>
      {loading ? <div className="ov-skel" aria-busy="true" /> : null}
      {Object.entries(errors).map(([name, message]) => (
        <p key={name} className="ov-error">{name}: {message} <button type="button" onClick={() => setTick((n) => n + 1)}>Retry</button></p>
      ))}

      <section className="ov-band" aria-label="Needs attention">
        <h2>Needs attention</h2>
        {!attention ? <div className="ov-skel" /> : attention.all_clear ? (
          <p className="ov-ok">All clear. No review backlog, failed imports, pending linked sources, or failing feeds.</p>
        ) : (
          <div className="ov-grid">
            {attention.attention?.reports_awaiting_review > 0 ? (
              <Link className="ov-card" to={attention.attention.review_href}>
                <div className="k">Reports awaiting review</div>
                <div className="v">{formatCount(attention.attention.reports_awaiting_review)}</div>
                <div className="d">Oldest {attention.attention.oldest_review_age_hours} hours</div>
              </Link>
            ) : null}
            {attention.attention?.failed_imports > 0 ? (
              <Link className="ov-card" to={attention.attention.failed_href}>
                <div className="k">Failed imports</div>
                <div className="v">{formatCount(attention.attention.failed_imports)}</div>
                <div className="d">{attention.attention.failure_reasons?.[0]?.reason || 'Open the failed list'}</div>
              </Link>
            ) : null}
            {attention.attention?.pending_actionable_candidates > 0 ? (
              <div className="ov-card"><div className="k">Pending candidates</div><div className="v">{formatCount(attention.attention.pending_actionable_candidates)}</div></div>
            ) : null}
            {attention.attention?.linked_sources_awaiting_decision > 0 ? (
              <div className="ov-card"><div className="k">Linked sources awaiting a decision</div><div className="v">{formatCount(attention.attention.linked_sources_awaiting_decision)}</div></div>
            ) : null}
              {attention.attention?.failing_feeds > 0 ? (
              <Link className="ov-card" to="/threat-intelligence/feeds"><div className="k">Failing feeds</div><div className="v">{formatCount(attention.attention.failing_feeds)}</div></Link>
            ) : null}
            {(attention.attention?.feeds?.items || []).filter((row) => row.silence).map((row) => (
              <Link key={row.key} className="ov-card" to={row.href}><div className="k">Unexpected silence</div><div className="v ov-warn">{row.name}</div><div className="d">Frequent schedule with no terminal run for more than three days. This is not a failure.</div></Link>
            ))}
            {(attention.attention?.published_feeds_failing || []).map((row) => (
              <Link key={row.name} className="ov-card" to={row.href}><div className="k">Published feed failing</div><div className="v">{row.name}</div><div className="d">{row.error || `${row.consecutive_failures} consecutive failures`}</div></Link>
            ))}
            {!actionable && !attention.all_clear ? <p className="ov-sub">Attention data is incomplete.</p> : null}
          </div>
        )}
      </section>

      {overview?.highlights?.length ? (
        <section className="ov-band" aria-label="Intelligence highlights">
          <h2>Intelligence highlights</h2>
          <div className="ov-list">
            {overview.highlights.map((row) => (
              <div key={row.id} className="ov-note">
                <strong>{row.title}</strong>
                <p className="ov-sub">{row.detail}</p>
                {row.href ? <Link to={row.href}>Open the evidence</Link> : null}
              </div>
            ))}
          </div>
        </section>
      ) : null}

      <section className="ov-band" aria-label="Intelligence intake">
        <h2>Intelligence intake</h2>
        {!reports && !iocs ? <div className="ov-skel" /> : (
          <>
            <div className="ov-grid">
              <Metric label="Reports imported" metric={reports?.reports_imported} />
              <Metric label="Reports finalized" metric={reports?.reports_finalized} detail="Latest finalization time" />
              <Metric label="New canonical IOCs" metric={iocs?.new_canonical_iocs} />
              <Metric label="Existing IOCs with an additional source" metric={iocs?.corroborated_canonical_iocs} />
            </div>
            <div className="ov-grid" style={{ marginTop: 10 }}>
              <Metric label="Published inside the import window" metric={reports?.published_in_import_window} />
              <Metric label="Missing publication dates" metric={reports?.missing_publication_dates} />
              <Metric label="Median publication lag (days)" metric={reports?.publication_lag} />
              <Metric label="Additional-source observations" metric={iocs?.additional_source_observations} />
            </div>
            {iocs?.available === false ? <p className="ov-warn">{iocs.reason || 'IOC metrics are still being built and are not shown as complete.'}</p> : null}
            <div className="ov-grid-2" style={{ marginTop: 12 }}>
              <div>
                <h3 className="ov-sub">Reports imported and finalized</h3>
                <Bars points={(overview?.intake?.report_series || []).map((row) => ({ label: `${row.bucket} imported`, value: row.imported }))} />
                <Bars className="alt" points={(overview?.intake?.report_series || []).map((row) => ({ label: `${row.bucket} finalized`, value: row.finalized }))} />
              </div>
              <div>
                <h3 className="ov-sub">New canonical IOCs</h3>
                <Bars points={(iocs?.series || []).map((row) => ({ label: row.bucket, value: row.new_canonical_iocs }))} />
                <h3 className="ov-sub">Additional-source observations</h3>
                <Bars className="alt" points={(iocs?.series || []).map((row) => ({ label: row.bucket, value: row.additional_source_observations }))} />
              </div>
            </div>
            {iocs?.type_breakdown?.length ? (
              <p className="ov-sub">New canonical IOCs by type: {iocs.type_breakdown.map((row) => `${row.identity_type} ${formatCount(row.count)}`).join(', ')}.</p>
            ) : null}
          </>
        )}
      </section>

      <section className="ov-band" aria-label="Threat intelligence topics">
        <h2>Threat intelligence topics</h2>
        <p className="ov-sub">The Imported/Published control applies to report tags and named threats. IOC tag time is the first direct assignment, not an inherited report tag.</p>
        <h3>Report tags</h3>
        <div className="ov-seg" role="group" aria-label="Report tag view">
          {['top', 'new', 'rising', 'declining'].map((view) => (
            <button key={view} type="button" aria-pressed={state.reportView === view} onClick={() => setState({ reportView: view })}>{view}</button>
          ))}
        </div>
        <RankTable rows={topics.reportTags} unit="reports" />
        <h3>IOC tags</h3>
        <div className="ov-seg" role="group" aria-label="IOC tag view">
          {['top', 'new', 'rising', 'declining'].map((view) => (
            <button key={view} type="button" aria-pressed={state.iocView === view} onClick={() => setState({ iocView: view })}>{view}</button>
          ))}
        </div>
        <RankTable rows={topics.iocTags} unit="canonical IOCs" />
        <h3>Named threats</h3>
        <div className="ov-seg" role="group" aria-label="Named threat kind">
          {[['malware', 'Malware'], ['threat_actor', 'Threat actors'], ['campaign', 'Campaigns']].map(([id, label]) => (
            <button key={id} type="button" aria-pressed={state.threat === id} onClick={() => setState({ threat: id })}>{label}</button>
          ))}
        </div>
        <p className="ov-sub">AI-extracted mentions from report text. A mention is not confirmed attribution, and names are not merged.</p>
        <RankTable rows={topics.threats} unit="reports" />
      </section>

      <section className="ov-band" aria-label="Source contribution">
        <h2>Source contribution</h2>
        {!sources ? <div className="ov-skel" /> : (
          <div className="ov-grid-2">
            <div>
              <h3 className="ov-sub">Feeds</h3>
              {sources.feeds?.available === false ? <p className="ov-warn">{sources.feeds.reason}</p> : (
                <table className="ov-table">
                  <thead><tr><th>Source</th><th className="num">Observations</th><th className="num">New IOCs</th><th className="num">Additional source</th><th>Health</th></tr></thead>
                  <tbody>
                    {(sources.feeds?.items || []).map((row) => (
                      <tr key={row.source_key}>
                        <td><Link to={row.href || '/threat-intelligence/feeds'}>{row.source_name}</Link></td>
                        <td className="num" title="Source associations">{formatCount(row.new_source_observations)}</td>
                        <td className="num" title="Canonical identities created in the window">{formatCount(row.new_canonical_contribution)}</td>
                        <td className="num">{formatCount(row.additional_source_observations)}</td>
                        <td>{row.health || '—'}{row.last_success_at ? ` · last success ${row.last_success_at}` : ''}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>
            <div>
              <h3 className="ov-sub">Publishers</h3>
              <table className="ov-table">
                <thead><tr><th>Publisher</th><th className="num">Imported</th><th className="num">Finalized</th><th className="num">New IOCs</th><th className="num">Known IOCs</th></tr></thead>
                <tbody>
                  {(sources.publishers?.items || []).map((row) => (
                    <tr key={row.publisher}>
                      <td>{row.href ? <Link to={row.href}>{row.publisher}</Link> : row.publisher}</td>
                      <td className="num">{formatCount(row.reports_imported)}</td>
                      <td className="num">{formatCount(row.reports_finalized)}</td>
                      <td className="num">{row.new_identities == null ? '—' : formatCount(row.new_identities)}</td>
                      <td className="num">{row.known_identities == null ? '—' : formatCount(row.known_identities)}{row.novelty_ratio != null ? ` · novelty ${row.novelty_ratio}` : ''}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </section>

      {overview?.coverage?.limitations?.length ? (
        <section className="ov-band" aria-label="Historical coverage">
          <h2>Historical coverage</h2>
          <ul>
            {overview.coverage.limitations.map((row) => (
              <li key={row.code}><strong>{row.status}.</strong> {row.detail}</li>
            ))}
          </ul>
          <p className="ov-sub">
            Threat Library history starts {overview.coverage.threat_library_from || 'at an unknown time'}.
            Source-attribution history starts {overview.coverage.source_attribution_from || 'at an unknown time'}.
          </p>
        </section>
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
  return (
    <div className="ov">
      <h1 className="ov-title">Observation evidence</h1>
      <p className="ov-sub">These rows are source associations, not unique IOCs. {body?.window ? `${body.window.start} → ${body.window.end}` : ''}</p>
      {error ? <p className="ov-error">{error}</p> : null}
      {!body ? <div className="ov-skel" /> : (
        <table className="ov-table">
          <thead><tr><th>IOC</th><th>Source</th><th>Class</th><th>First observed</th></tr></thead>
          <tbody>
            {(body.evidence?.items || []).map((row, index) => (
              <tr key={`${row.observable || index}:${row.source_name}:${row.recorded_at}`}>
                <td>{row.href ? <Link to={row.href}>{row.observable}</Link> : row.observable}</td>
                <td>{row.source_name}</td>
                <td>{row.classification}</td>
                <td>{row.recorded_at}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {body?.evidence?.count != null ? <p className="ov-sub">{formatCount(body.evidence.count)} associations. The table shows the first page.</p> : null}
    </div>
  );
}

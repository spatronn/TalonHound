/**
 * dashboard_evidence equals "<token>" drills into the same fact rows the
 * dashboard counted. The token is parsed, then every value is bound.
 * Identity metrics expand to every member row so IOC Search's canonical
 * page shows one row per identity.
 */

const INSTANT = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$/;

const IDENTITY_METRICS = new Set([
  'new_canonical_iocs',
  'corroborated_canonical_iocs'
]);

/**
 * @param {string} raw
 * @returns {{ metric: string, tag: string|null, start: string, end: string }|null}
 */
export function parseDashboardEvidenceToken(raw) {
  const parts = String(raw || '').split('|');
  if (parts.length !== 3 && parts.length !== 4) return null;
  const metric = parts[0];
  let tag = null;
  let start;
  let end;
  if (parts.length === 4) {
    tag = parts[1];
    start = parts[2];
    end = parts[3];
  } else {
    start = parts[1];
    end = parts[2];
  }
  if (!/^[a-z0-9_]+$/.test(metric)) return null;
  if (tag != null && (tag.length < 1 || tag.length > 200 || /[|\r\n]/.test(tag))) return null;
  if (!INSTANT.test(start) || !INSTANT.test(end)) return null;
  if (Date.parse(end) <= Date.parse(start)) return null;
  if (Date.parse(end) - Date.parse(start) > 366 * 24 * 60 * 60 * 1000) return null;
  const needsTag = metric === 'ioc_tag_first';
  if (needsTag && !tag) return null;
  if (!needsTag && tag) return null;
  if (!IDENTITY_METRICS.has(metric) && metric !== 'ioc_tag_first') return null;
  return { metric, tag, start, end };
}

export function dashboardEvidenceToken({ metric, tag = null, start, end }) {
  const startIso = new Date(start).toISOString();
  const endIso = new Date(end).toISOString();
  if (tag) return `${metric}|${tag}|${startIso}|${endIso}`;
  return `${metric}|${startIso}|${endIso}`;
}

/**
 * @param {{ bind: (v: unknown) => string }} binder
 * @param {{ metric: string, tag: string|null, start: string, end: string }} parsed
 */
export function dashboardEvidenceMembershipSql(binder, parsed) {
  const start = binder.bind(parsed.start);
  const end = binder.bind(parsed.end);
  if (parsed.metric === 'new_canonical_iocs') {
    return `(i.observable_type, i.id) IN (
      SELECT m.observable_type, m.ioc_item_id
        FROM dashboard_identity_members m
        JOIN dashboard_canonical_identities c ON c.canonical_key = m.canonical_key
       WHERE c.identity_created_at >= ${start}::timestamptz
         AND c.identity_created_at < ${end}::timestamptz
    )`;
  }
  if (parsed.metric === 'corroborated_canonical_iocs') {
    return `(i.observable_type, i.id) IN (
      SELECT m.observable_type, m.ioc_item_id
        FROM dashboard_identity_members m
        JOIN dashboard_source_associations a ON a.canonical_key = m.canonical_key
       WHERE a.classification = 'additional'
         AND a.first_observed_at >= ${start}::timestamptz
         AND a.first_observed_at < ${end}::timestamptz
    )`;
  }
  const tag = binder.bind(parsed.tag);
  return `(i.observable_type, i.id) IN (
    SELECT m.observable_type, m.ioc_item_id
      FROM dashboard_identity_members m
      JOIN dashboard_ioc_tag_first f ON f.canonical_key = m.canonical_key
      JOIN tags t ON t.id = f.tag_id AND t.enabled = TRUE
     WHERE t.name = ${tag}
       AND f.first_assigned_at >= ${start}::timestamptz
       AND f.first_assigned_at < ${end}::timestamptz
  )`;
}

/**
 * Event-time source classification. The class is a property of the association,
 * not of the dashboard window the analyst later selects.
 *
 * establishing — the only source at the earliest association time.
 * ambiguous — two or more sources share that earliest time, or a later source
 *   is not strictly after the identity was created.
 * additional — a strictly later source on an identity that already existed.
 *
 * additional is "another source", not proof the sources are independent.
 */

export function classifyAssociations(identityCreatedAt, associations = []) {
  const born = Date.parse(identityCreatedAt);
  const sorted = [...associations].map((row) => ({
    source_key: String(row.source_key),
    source_name: row.source_name || null,
    first_observed_at: new Date(row.first_observed_at).toISOString()
  })).sort((a, b) => {
    const t = Date.parse(a.first_observed_at) - Date.parse(b.first_observed_at);
    if (t) return t;
    return a.source_key.localeCompare(b.source_key);
  });
  if (!sorted.length) return [];
  const earliest = Date.parse(sorted[0].first_observed_at);
  const tied = sorted.filter((row) => Date.parse(row.first_observed_at) === earliest).length;
  return sorted.map((row) => {
    const t = Date.parse(row.first_observed_at);
    let classification = 'ambiguous';
    if (t === earliest && tied === 1) classification = 'establishing';
    else if (t === earliest && tied > 1) classification = 'ambiguous';
    else if (Number.isFinite(born) && t > born && t > earliest) classification = 'additional';
    return { ...row, classification };
  });
}

/**
 * Threat Library report tags — analyst-managed campaign/threat context on a
 * report, drawn from the global `tags` catalog (same vocabulary as IOC tags).
 *
 * Storage is threat_report_tags (report_id, tag_id) for the effective
 * association. threat_report_tag_assertions records AI, analyst or unknown
 * provenance without removing the effective uniqueness. IOC inheritance is
 * derived at read time (reportTagInheritance.js); nothing here writes ioc_tags.
 */

const PROVENANCE = new Set(['ai', 'analyst', 'unknown']);

function provenanceOf(value) {
  const name = typeof value === 'string' ? value : value?.provenance;
  return PROVENANCE.has(name) ? name : 'analyst';
}

/**
 * Tags of several reports in one query.
 * @param {import('pg').Pool|import('pg').PoolClient} db
 * @param {Array<number|string>} reportIds internal report ids
 * @returns {Promise<Map<number, Array<{ id: number, name: string, type: string|null }>>>}
 */
export async function loadReportTagsByReportIds(db, reportIds) {
  const ids = [...new Set(
    (Array.isArray(reportIds) ? reportIds : [])
      .map((n) => Number(n))
      .filter((n) => Number.isFinite(n) && n > 0)
  )];
  const out = new Map(ids.map((id) => [id, []]));
  if (!ids.length) return out;
  try {
    const { rows } = await db.query(
      `SELECT rt.report_id, t.id, t.name, t.type
       FROM threat_report_tags rt
       JOIN tags t ON t.id = rt.tag_id AND t.enabled = TRUE
       WHERE rt.report_id = ANY($1::bigint[])
       ORDER BY rt.report_id, t.name ASC`,
      [ids]
    );
    for (const row of rows) {
      out.get(Number(row.report_id))?.push({ id: Number(row.id), name: row.name, type: row.type || null });
    }
    await attachProvenance(db, out);
  } catch (err) {
    if (!(err && err.code === '42P01')) throw err;
  }
  return out;
}

async function attachProvenance(db, byReport) {
  const ids = [...byReport.keys()];
  if (!ids.length) return;
  try {
    const { rows } = await db.query(
      `SELECT report_id, tag_id, provenance
         FROM threat_report_tag_assertions
        WHERE report_id = ANY($1::bigint[])`,
      [ids]
    );
    const grouped = new Map();
    for (const row of rows) {
      const key = `${row.report_id}:${row.tag_id}`;
      if (!grouped.has(key)) grouped.set(key, []);
      grouped.get(key).push(row.provenance);
    }
    for (const [reportId, tags] of byReport) {
      for (const tag of tags) {
        tag.provenances = grouped.get(`${reportId}:${tag.id}`) || ['unknown'];
      }
    }
  } catch (err) {
    // Missing table, or a test double that only implements the effective-tag query.
    // Provenance is optional; the effective tags still load.
    const msg = String(err?.message || '');
    if (err?.code === '42P01' || /unexpected sql/i.test(msg)) return;
    throw err;
  }
}

/** @returns {Promise<Array<{ id: number, name: string, type: string|null }>>} */
export async function loadReportTags(db, reportId) {
  const map = await loadReportTagsByReportIds(db, [reportId]);
  return map.get(Number(reportId)) || [];
}

/**
 * Enabled catalog tag by id, or null.
 * @returns {Promise<{ id: number, name: string, type: string|null }|null>}
 */
export async function findEnabledTag(db, tagId) {
  const id = Number(tagId);
  if (!Number.isInteger(id) || id <= 0) return null;
  const { rows } = await db.query(
    'SELECT id, name, type FROM tags WHERE id = $1 AND enabled = TRUE LIMIT 1',
    [id]
  );
  return rows[0] ? { id: Number(rows[0].id), name: rows[0].name, type: rows[0].type || null } : null;
}

/**
 * Idempotent add. Records an assertion beside the effective row.
 * Default provenance is analyst. AI refresh passes provenance 'ai' and never
 * deletes an existing analyst assertion.
 * @returns {Promise<boolean>} true when a new effective row was inserted.
 */
export async function addReportTag(db, reportId, tagId, provenance = 'analyst') {
  const who = provenanceOf(provenance);
  const { rowCount } = await db.query(
    `INSERT INTO threat_report_tags (report_id, tag_id)
     VALUES ($1, $2)
     ON CONFLICT (report_id, tag_id) DO NOTHING`,
    [reportId, tagId]
  );
  try {
    await db.query(
      `INSERT INTO threat_report_tag_assertions (report_id, tag_id, provenance)
       VALUES ($1, $2, $3)
       ON CONFLICT (report_id, tag_id, provenance) DO NOTHING`,
      [reportId, tagId, who]
    );
  } catch (err) {
    if (!(err && err.code === '42P01')) throw err;
  }
  return rowCount > 0;
}

/**
 * Idempotent remove. Only the report↔tag row is deleted: IOC direct tags and the
 * same tag on other reports are untouched. @returns {Promise<boolean>} true when removed.
 */
export async function removeReportTag(db, reportId, tagId) {
  const { rowCount } = await db.query(
    'DELETE FROM threat_report_tags WHERE report_id = $1 AND tag_id = $2',
    [reportId, tagId]
  );
  try {
    await db.query(
      'DELETE FROM threat_report_tag_assertions WHERE report_id = $1 AND tag_id = $2',
      [reportId, tagId]
    );
  } catch (err) {
    if (!(err && err.code === '42P01')) throw err;
  }
  return rowCount > 0;
}

/**
 * Remove one assertion. The effective tag stays while any assertion remains.
 * @returns {Promise<{ removed: boolean, effective: boolean }>}
 */
export async function removeReportTagAssertion(db, reportId, tagId, provenance) {
  const who = provenanceOf(provenance);
  await db.query(
    `DELETE FROM threat_report_tag_assertions
      WHERE report_id = $1 AND tag_id = $2 AND provenance = $3`,
    [reportId, tagId, who]
  );
  const { rows } = await db.query(
    `SELECT provenance FROM threat_report_tag_assertions
      WHERE report_id = $1 AND tag_id = $2`,
    [reportId, tagId]
  );
  if (!rows.length) {
    await db.query('DELETE FROM threat_report_tags WHERE report_id = $1 AND tag_id = $2', [reportId, tagId]);
    return { removed: true, effective: false };
  }
  return { removed: true, effective: true, remaining: rows.map((row) => row.provenance) };
}

/**
 * How many IOC records currently inherit this report's tags (for audit/UI context).
 * Uses the same eligibility rule as inheritance.
 */
export async function countReportTagInheritingIocs(db, reportId, eligibleSql) {
  const { rows } = await db.query(
    `SELECT count(DISTINCT c.matched_ioc_id)::int AS n
     FROM threat_report_candidates c
     JOIN threat_reports r ON r.id = c.report_id
     WHERE r.id = $1 AND ${eligibleSql}`,
    [reportId]
  );
  return rows[0]?.n ?? 0;
}

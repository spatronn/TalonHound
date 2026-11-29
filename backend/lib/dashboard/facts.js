/**
 * Bounded, idempotent refresh of dashboard facts.
 * One tick takes the aggregation lock, advances the backfill by one id chunk,
 * then rebuilds identities named by the invalidation queue. Facts are
 * reconstructed by dashboard_rebuild_keys(); a contract change truncates them
 * and starts the backfill again.
 */

import { DASHBOARD_CONTRACT_VERSION } from './contract.js';

const CHUNK = 1000;
const INVALIDATION_BATCH = 2000;
const LOCK_KEY = 'talonhound:dashboard-aggregation';

const KEY_FROM_IOC = `
  SELECT DISTINCT CASE
    WHEN fa.id IS NULL THEN 'o:' || i.observable_type || ':' || LOWER(i.observable)
    WHEN fa.status = 'merged' AND fa.merged_into_artifact_id IS NOT NULL THEN 'a:' || fa.merged_into_artifact_id::text
    ELSE 'a:' || fa.id::text
  END AS canonical_key
  FROM ioc_items i
  LEFT JOIN LATERAL (
    SELECT fal.artifact_id
      FROM file_artifact_ioc_links fal
     WHERE fal.ioc_item_id = i.id AND fal.ioc_observable_type = i.observable_type
     ORDER BY fal.artifact_id
     LIMIT 1
  ) link ON TRUE
  LEFT JOIN file_artifacts fa ON fa.id = link.artifact_id
  WHERE i.id = ANY($1::bigint[])
`;

async function keysForIocs(client, ids) {
  const clean = [...new Set(ids.map((id) => Number(id)).filter((id) => Number.isInteger(id) && id > 0))];
  if (!clean.length) return [];
  const live = await client.query(KEY_FROM_IOC, [clean]);
  const stored = await client.query(
    `SELECT DISTINCT canonical_key
       FROM dashboard_identity_members
      WHERE ioc_item_id = ANY($1::bigint[])`,
    [clean]
  );
  return [...new Set([
    ...live.rows.map((row) => row.canonical_key),
    ...stored.rows.map((row) => row.canonical_key)
  ].filter(Boolean))];
}

async function rebuild(client, keys) {
  const unique = [...new Set(keys.filter(Boolean))];
  // Small key batches keep each rebuild on index probes. A few hundred
  // observable keys in one call makes the partitioned IOC lookup scan every partition.
  for (let i = 0; i < unique.length; i += 80) {
    await client.query('SELECT dashboard_rebuild_keys($1::text[])', [unique.slice(i, i + 80)]);
  }
  return unique.length;
}

/**
 * @param {import('pg').Pool|import('pg').PoolClient} pool
 */
export async function tickDashboardAggregation(pool) {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await client.query("SET LOCAL statement_timeout = '90s'");
    const lock = await client.query(
      'SELECT pg_try_advisory_xact_lock(hashtext($1)) AS ok',
      [LOCK_KEY]
    );
    if (!lock.rows[0]?.ok) {
      await client.query('COMMIT');
      return { skipped: 'locked' };
    }
    const result = await runLockedTick(client);
    await client.query('COMMIT');
    return result;
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    if (err?.code === '42P01' || err?.code === '42883') {
      return { skipped: 'schema_missing', error: err.message };
    }
    try {
      await pool.query(
        `UPDATE dashboard_analytics_state
            SET last_error = $1
          WHERE id = 1`,
        [String(err?.message || err).slice(0, 500)]
      );
    } catch {
      /* state table may be missing */
    }
    return { skipped: 'error', error: err.message };
  } finally {
    client.release();
  }
}

async function runLockedTick(client) {
  const { rows } = await client.query(
    'SELECT contract_version, backfill_complete, backfill_cursor FROM dashboard_analytics_state WHERE id = 1 FOR UPDATE'
  );
  const state = rows[0];
  if (!state) return { skipped: 'state_missing' };

  if (state.contract_version !== DASHBOARD_CONTRACT_VERSION) {
    await client.query(`
      TRUNCATE dashboard_ioc_tag_source_first, dashboard_ioc_tag_first,
               dashboard_source_associations, dashboard_identity_members,
               dashboard_canonical_identities, dashboard_invalidations
    `);
    await client.query(
      `UPDATE dashboard_analytics_state
          SET contract_version = $1,
              backfill_complete = FALSE,
              backfill_cursor = 0,
              last_error = NULL,
              pending_note = 'contract_reset'
        WHERE id = 1`,
      [DASHBOARD_CONTRACT_VERSION]
    );
    state.backfill_complete = false;
    state.backfill_cursor = 0;
  }

  let backfill = { advanced: 0, complete: state.backfill_complete === true };
  if (!state.backfill_complete) {
    const chunk = await client.query(
      `SELECT id FROM ioc_items WHERE id > $1 ORDER BY id LIMIT $2`,
      [Number(state.backfill_cursor) || 0, CHUNK]
    );
    const ids = chunk.rows.map((row) => Number(row.id));
    const keys = await keysForIocs(client, ids);
    await rebuild(client, keys);
    const nextCursor = ids.length ? ids[ids.length - 1] : Number(state.backfill_cursor) || 0;
    const complete = ids.length < CHUNK;
    await client.query(
      `UPDATE dashboard_analytics_state
          SET backfill_cursor = $1,
              backfill_complete = $2,
              last_success_at = NOW(),
              last_error = NULL,
              pending_note = CASE WHEN $2 THEN NULL ELSE 'backfill' END
        WHERE id = 1`,
      [nextCursor, complete]
    );
    backfill = { advanced: ids.length, complete, cursor: nextCursor };
  }

  const pending = await client.query(
    `SELECT id, ioc_item_id
       FROM dashboard_invalidations
      ORDER BY id
      LIMIT $1`,
    [INVALIDATION_BATCH]
  );
  const invIds = pending.rows.map((row) => Number(row.id));
  const iocIds = pending.rows.map((row) => Number(row.ioc_item_id)).filter((id) => id > 0);
  const invKeys = await keysForIocs(client, iocIds);
  await rebuild(client, invKeys);
  if (invIds.length) {
    await client.query('DELETE FROM dashboard_invalidations WHERE id = ANY($1::bigint[])', [invIds]);
  }
  await client.query(
    `UPDATE dashboard_analytics_state
        SET last_reconciled_at = NOW(),
            last_success_at = NOW(),
            last_error = NULL
      WHERE id = 1`
  );
  return { ok: true, backfill, invalidations: invIds.length, keys: invKeys.length };
}

/**
 * @param {import('pg').Pool} pool
 */
export async function readAnalyticsFreshness(pool) {
  try {
    const { rows } = await pool.query(`
      SELECT contract_version, backfill_complete, backfill_cursor, last_reconciled_at,
             last_success_at, last_error, pending_note,
             (SELECT COUNT(*)::int FROM dashboard_invalidations) AS pending_invalidations,
             (SELECT MAX(id) FROM ioc_items) AS max_ioc_id
        FROM dashboard_analytics_state
       WHERE id = 1
    `);
    const row = rows[0];
    if (!row) {
      return { status: 'unavailable', reason: 'state_missing', ioc_metrics: 'unavailable' };
    }
    const complete = row.backfill_complete === true && row.contract_version === DASHBOARD_CONTRACT_VERSION;
    const pending = Number(row.pending_invalidations) || 0;
    return {
      status: complete ? (pending > 0 ? 'catching_up' : 'ready') : 'partial',
      contract_version: row.contract_version,
      ioc_metrics: complete ? 'ready' : 'unavailable',
      backfill_complete: complete,
      backfill_cursor: Number(row.backfill_cursor) || 0,
      max_ioc_id: row.max_ioc_id != null ? Number(row.max_ioc_id) : null,
      pending_invalidations: pending,
      last_reconciled_at: row.last_reconciled_at,
      last_success_at: row.last_success_at,
      last_error: row.last_error || null,
      note: complete
        ? (pending > 0 ? 'Recent IOC changes are still being applied to dashboard facts.' : null)
        : 'IOC analytics are still being built from authoritative records and are not shown as complete.'
    };
  } catch (err) {
    if (err?.code === '42P01') {
      return { status: 'unavailable', reason: 'schema_missing', ioc_metrics: 'unavailable' };
    }
    throw err;
  }
}

/**
 * CREATE INDEX CONCURRENTLY cannot run inside a transaction block, and an
 * interrupted build leaves an invalid index that IF NOT EXISTS would skip.
 */

const SAFE_INDEX_NAME = /^[a-z_][a-z0-9_]*$/i;

/**
 * @param {string} sql
 * @returns {string[]}
 */
export function concurrentIndexStatements(sql) {
  return String(sql || '')
    .split(/;\s*(?:\r?\n|$)/)
    .map((part) => part
      .split(/\r?\n/)
      .filter((line) => !line.trim().startsWith('--'))
      .join('\n')
      .trim())
    .filter(Boolean);
}

/**
 * @param {import('pg').PoolClient} client
 * @param {string} sql
 * @param {{ statementTimeout?: string }} [opts]
 */
export async function applyConcurrentIndexMigration(client, sql, opts = {}) {
  const statements = concurrentIndexStatements(sql);
  const restore = opts.statementTimeout || '120s';
  if (!/^\d+(ms|s|min|h)?$/i.test(restore)) {
    throw new Error(`Invalid statement timeout: ${restore}`);
  }
  await client.query('SET statement_timeout = 0');
  try {
    for (const statement of statements) {
      const match = statement.match(/CREATE INDEX CONCURRENTLY IF NOT EXISTS\s+([a-z_][a-z0-9_]*)/i);
      if (!match || !SAFE_INDEX_NAME.test(match[1])) {
        throw new Error('Concurrent index migration contains a statement that is not a named CREATE INDEX CONCURRENTLY');
      }
      const name = match[1];
      const { rows } = await client.query(
        `SELECT i.indisvalid AS valid
         FROM pg_class c
         JOIN pg_index i ON i.indexrelid = c.oid
         WHERE c.relname = $1`,
        [name]
      );
      if (rows[0]?.valid === false) {
        await client.query(`DROP INDEX CONCURRENTLY IF EXISTS ${name}`);
      } else if (rows[0]?.valid === true) {
        continue;
      }
      await client.query(statement);
    }
  } finally {
    await client.query(`SET statement_timeout = '${restore}'`);
  }
}

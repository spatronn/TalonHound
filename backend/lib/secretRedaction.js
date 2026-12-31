/**
 * Secret redaction at the application boundaries (logs, audit rows, API and
 * MCP responses).
 *
 * Three independent layers, because none is enough alone:
 *   1. key names    `auth_key`, `clientSecret`, `X-OTX-API-KEY`, … in objects
 *   2. known values every secret this process can read (environment, stored
 *                   provider credentials) is registered; its literal value is
 *                   removed from any text, whatever the surrounding key. A
 *                   provider key may look exactly like a SHA-256, so its shape
 *                   can never identify it.
 *   3. text shapes  Authorization headers, `key=value` assignments, URL
 *                   userinfo, credential query parameters, PEM keys, tokens
 *                   with a vendor prefix
 *
 * Publisher and indicator data is untrusted text that may legitimately hold
 * "?token=…" URLs, so responses and audit rows use layer 2 (plus layer 1 for
 * audit objects) and only logs use every text shape.
 *
 * Limits: this protects what the application emits. Anyone allowed to query
 * the database directly can still read stored credentials.
 *
 * No imports: the integration image ships a copy of this file.
 */

export const REDACTED = '[REDACTED]';

// ---------------------------------------------------------------------------
// 1. Key names
// ---------------------------------------------------------------------------

const SENSITIVE_KEY_RE =
  /(?:^|_)(?:password|passwd|pwd|passphrase|secret|token|api_?key|auth_?key|access_?key|secret_?key|private_?key|signing_?key|encryption_?key|authorization|cookie|credentials?|password_hash|token_hash|key_hash|connection_string|database_url|redis_url|header_value)$/;
/** Pagination cursors and counters that end in a sensitive word. */
const BENIGN_KEY_RE = /(?:^|_)(?:page|next|previous|prev|continuation|first|last)_token$/;

/**
 * Does this object key / header / variable name hold a secret?
 * camelCase, kebab-case and header spellings are normalised first.
 * @param {string} key
 */
export function isSensitiveKey(key) {
  const k = String(key ?? '')
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/[^A-Za-z0-9]+/g, '_')
    .toLowerCase();
  return SENSITIVE_KEY_RE.test(k) && !BENIGN_KEY_RE.test(k);
}

// ---------------------------------------------------------------------------
// 2. Known values
// ---------------------------------------------------------------------------

const MIN_SECRET_CHARS = 8;
/** @type {Set<string>} every spelling to remove */
const knownSecrets = new Set();
/** @type {string[]} longest first, so a value containing another goes whole */
let orderedSecrets = [];

/**
 * Register a secret value. Short, all-letter and all-digit values are refused:
 * replacing a dictionary word everywhere would corrupt ordinary text (the key
 * and shape layers still cover them).
 * @param {unknown} value
 * @returns {boolean} registered (now or before)
 */
export function registerSecret(value) {
  if (typeof value !== 'string') return false;
  const v = value.trim();
  if (v.length < MIN_SECRET_CHARS || /^[A-Za-z]+$/.test(v) || /^\d+$/.test(v)) return false;
  const before = knownSecrets.size;
  knownSecrets.add(v);
  for (const spelling of [encodeURIComponent(v), JSON.stringify(v).slice(1, -1)]) knownSecrets.add(spelling);
  if (knownSecrets.size !== before) orderedSecrets = [...knownSecrets].sort((a, b) => b.length - a.length);
  return true;
}

/**
 * Register every secret held in a (nested) configuration object.
 * @param {unknown} value
 */
export function registerSecretsFrom(value, depth = 0) {
  if (!value || typeof value !== 'object' || depth > 6) return;
  for (const [key, v] of Object.entries(value)) {
    if (typeof v === 'string') {
      if (isSensitiveKey(key)) registerSecret(v);
    } else registerSecretsFrom(v, depth + 1);
  }
  if (typeof value.username === 'string' && typeof value.password === 'string') {
    registerSecret(Buffer.from(`${value.username}:${value.password}`).toString('base64'));
  }
}

/** Register the secrets of the process environment. */
export function registerEnvironmentSecrets(env = process.env) {
  for (const [name, value] of Object.entries(env)) {
    if (!value) continue;
    if (/_URL$/i.test(name)) {
      try {
        const u = new URL(value);
        if (u.password) registerSecret(decodeURIComponent(u.password));
      } catch {
        /* not a URL */
      }
    } else if (isSensitiveKey(name)) registerSecret(value);
  }
}

const STORED_SECRET_QUERIES = Object.freeze([
  'SELECT credentials FROM integration_feeds WHERE credentials IS NOT NULL',
  'SELECT api_key, config FROM threat_intel_provider_configs',
  'SELECT api_key FROM threat_library_ai_settings'
]);

/**
 * Register the provider credentials stored in the database. A table or column
 * that does not exist yet is skipped; previous values stay registered, so a
 * rotated key remains redacted until the process restarts.
 * @param {{ query: (sql: string) => Promise<{ rows: object[] }> }} db
 */
export async function registerStoredSecrets(db) {
  for (const sql of STORED_SECRET_QUERIES) {
    try {
      const { rows } = await db.query(sql);
      for (const row of rows) registerSecretsFrom(row);
    } catch {
      /* schema not migrated yet, or the database is unavailable: retried */
    }
  }
}

/** Remove every registered secret value from a text. */
export function redactKnownSecrets(text) {
  if (typeof text !== 'string' || !text) return text;
  let out = text;
  for (const secret of orderedSecrets) if (out.includes(secret)) out = out.split(secret).join(REDACTED);
  return out;
}

/** Tests only. */
export function clearRegisteredSecrets() {
  knownSecrets.clear();
  orderedSecrets = [];
}

// ---------------------------------------------------------------------------
// 3. Text shapes
// ---------------------------------------------------------------------------

const SECRET_WORD = '(?:api[_-]?key|auth[_-]?key|access[_-]?key|secret[_-]?key|private[_-]?key|client[_-]?secret|secret|password|passwd|pwd|passphrase|token|credentials?)';

/** Shapes that are a credential in any text. */
const CREDENTIAL_SHAPES = Object.freeze([
  [/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)/g, REDACTED],
  [/((?:proxy-)?authorization\\?["']?\s*[:=]\s*\\?["']?)(?:(?:bearer|basic|token|digest|apikey)\s+)?[^\s"'\\,;}]+/gi, `$1${REDACTED}`],
  [/\b(bearer|basic)\s+(?=[A-Za-z0-9._~+/=-]*[0-9._~+/=-])[A-Za-z0-9._~+/=-]{16,}/gi, `$1 ${REDACTED}`],
  [/\b((?:postgres(?:ql)?|redis|rediss|amqps?|mysql|mongodb(?:\+srv)?):\/\/)[^\s/@]*@/gi, `$1${REDACTED}@`],
  [/\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g, REDACTED],
  [/\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[abeoprs]-[A-Za-z0-9-]{10,}|sk-[A-Za-z0-9_-]{20,}|AIza[A-Za-z0-9_-]{30,})/g, REDACTED],
  [/\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+/g, REDACTED]
]);

/** Shapes that indicator data may also contain: applied to logs only. */
const LOG_SHAPES = Object.freeze([
  [/\b([a-z][a-z0-9+.-]*:\/\/)[^\s/@"'<>]+:[^\s/@"'<>]*@/gi, `$1${REDACTED}@`],
  [/([?&](?:key|auth|sig|signature|sas|x-amz-(?:signature|credential|security-token)|[\w-]*(?:api[_-]?key|token|secret|password|passwd|pwd))=)[^&\s"'<>#\\]+/gi, `$1${REDACTED}`],
  // "auth_key":"v" / auth_key='v' (also inside an escaped JSON string)
  [new RegExp(`([\\w-]*${SECRET_WORD}\\\\?["']?\\s*[:=]\\s*\\\\?["'])[^"'\\\\]+`, 'gi'), `$1${REDACTED}`],
  // X-OTX-API-KEY: v / password=v — an unquoted value must not be a plain word after a colon ("token: missing")
  [new RegExp(`([\\w-]*${SECRET_WORD}=)[^\\s"'&,;}\\\\[]+`, 'gi'), `$1${REDACTED}`],
  [new RegExp(`([\\w-]*${SECRET_WORD}:\\s*)(?=[^\\s"']*\\d)[^\\s"'&,;}\\\\[]{8,}`, 'gi'), `$1${REDACTED}`]
]);

function applyShapes(text, shapes) {
  let out = text;
  for (const [re, replacement] of shapes) out = out.replace(re, replacement);
  return out;
}

/**
 * Redact a text that is not a log line (audit values, stored error messages):
 * known values and unambiguous credential shapes. Indicator URLs keep their
 * query strings.
 * @param {string} text
 */
export function redactSecretText(text) {
  if (typeof text !== 'string' || !text) return text;
  return applyShapes(redactKnownSecrets(text), CREDENTIAL_SHAPES);
}

/** Redact one log text with every layer. */
export function redactLogText(text) {
  if (typeof text !== 'string' || !text) return text;
  return applyShapes(redactSecretText(text), LOG_SHAPES);
}

const MAX_DEPTH = 12;

/**
 * Redact a value before it is logged. Errors keep their name, message, code
 * and (redacted) stack; request / response / config objects some clients hang
 * on an error are walked like any other object, so a header in them is masked.
 * @param {unknown} value
 */
export function redactForLog(value, depth = 0, seen = new WeakSet()) {
  if (typeof value === 'string') return redactLogText(value);
  if (value == null || typeof value !== 'object') return value;
  if (value instanceof Date) return value;
  if (Buffer.isBuffer(value)) return `[Buffer ${value.length} bytes]`;
  if (seen.has(value)) return '[Circular]';
  if (depth >= MAX_DEPTH) return '[truncated]';
  seen.add(value);
  try {
    if (Array.isArray(value)) return value.map((v) => redactForLog(v, depth + 1, seen));
    if (typeof value.toJSON === 'function') return redactForLog(value.toJSON(), depth + 1, seen);
    const out = {};
    if (value instanceof Error) {
      out.name = value.name;
      out.message = redactLogText(String(value.message));
      if (value.stack) out.stack = redactLogText(String(value.stack));
      if (value.cause !== undefined) out.cause = redactForLog(value.cause, depth + 1, seen);
    }
    const entries = value instanceof Map ? [...value.entries()] : Object.entries(value);
    for (const [key, v] of entries) {
      const secret = isSensitiveKey(key) && v != null && v !== '' && typeof v !== 'boolean' && typeof v !== 'number';
      out[key] = secret ? REDACTED : redactForLog(v, depth + 1, seen);
    }
    return out;
  } finally {
    seen.delete(value);
  }
}

/**
 * Last line of defence for direct `console.*` calls: every argument passes
 * through the log redaction. Call once at process start.
 */
export function installConsoleRedaction(target = console) {
  if (target.__secretRedaction) return;
  Object.defineProperty(target, '__secretRedaction', { value: true });
  for (const method of ['debug', 'log', 'info', 'warn', 'error', 'trace']) {
    const original = target[method].bind(target);
    target[method] = (...args) => original(...args.map((a) => {
      if (a instanceof Error) {
        const { name, message, stack, ...rest } = redactForLog(a);
        const head = stack || `${name}: ${message}`;
        return Object.keys(rest).length ? `${head} ${JSON.stringify(rest)}` : head;
      }
      return redactForLog(a);
    }));
  }
}

/**
 * Express middleware: a registered secret never leaves in a response body.
 * Only literal known values are replaced, so indicator data is untouched.
 */
export function secretResponseGuard(req, res, next) {
  const send = res.send.bind(res);
  res.send = (body) => send(typeof body === 'string' ? redactKnownSecrets(body) : body);
  next();
}

/**
 * Process start: environment secrets, console redaction, and a periodic read
 * of the stored provider credentials.
 * @param {object|null} db pg pool
 * @param {{ intervalMs?: number }} [opts]
 * @returns {Promise<void>} first registration of the stored credentials
 */
export function startSecretRedaction(db = null, { intervalMs = 60_000 } = {}) {
  registerEnvironmentSecrets();
  installConsoleRedaction();
  if (!db) return Promise.resolve();
  setInterval(() => { void registerStoredSecrets(db); }, intervalMs).unref();
  return registerStoredSecrets(db);
}

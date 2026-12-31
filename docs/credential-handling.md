# Credential handling

## What the application does

Provider and feed credentials are stored in PostgreSQL and read by the services that call the providers. `backend/lib/secretRedaction.js` keeps them out of what the application emits:

| Boundary | Protection |
| --- | --- |
| Structured logs and `console.*` in the backend, its workers, the integration worker and scheduler | secret-looking keys, every known secret value, Authorization headers, `key=value` pairs, URL credentials and query parameters, private keys, vendor-prefixed tokens |
| Audit rows | secret-looking keys, known secret values, unambiguous credential shapes. Indicator URLs keep their query strings |
| HTTP API and MCP responses | known secret values |

"Known" values are the secrets in the process environment and the stored provider credentials, re-read every minute. A provider key can look exactly like a SHA-256, so its shape alone cannot identify it. Values shorter than 8 characters, or made only of letters or only of digits, are not registered: use generated secrets.

## What it cannot do

An account that may query the database can read stored credentials. Redaction does not apply to `psql`, database dumps or a restored backup. The columns that hold them:

- `integration_feeds.credentials`
- `threat_intel_provider_configs.api_key` and `.config`
- `threat_library_ai_settings.api_key`

Treat database access and backups as access to these credentials.

## Administrative queries

- Name the columns you need. Never use `SELECT *`, `to_jsonb(t)`, `row_to_json(t)` or `t::text` on the tables above.
- To see whether a credential is set, ask only that:

  ```sql
  SELECT key, credentials ? 'auth_key' AS configured FROM integration_feeds;
  ```

- Do not paste query output from these tables into tickets, chats or AI sessions.

## Rotating an exposed provider key

1. In the provider's account, generate a new key. If the provider allows two active keys, keep the old one until step 3 passes.
2. In TalonHound, open the integration's credentials as an administrator, enter the new key with a reason, and save. The change is audited without the value.
3. Run the connection test, then one import, and check that it succeeds.
4. Revoke the old key at the provider.
5. If the key is also set in the environment (`ALIENVAULT_OTX_API_KEY`, `URLHAUS_AUTH_KEY`, …), replace it there and recreate the services. The stored value takes precedence.
6. Backups made before the rotation still contain the old key. Revoking it at the provider is what makes them harmless.

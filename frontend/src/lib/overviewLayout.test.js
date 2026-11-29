/**
 * Overview layout and contract guards.
 * - The page fills the main column like other pages; a page-level max-width
 *   left 330 px empty at 1920 px and ~970 px at 2560 px.
 * - Publisher IOC columns read the field names readPublisherContribution
 *   returns (they previously read new_identities/known_identities and always
 *   rendered "—").
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const css = fs.readFileSync(path.join(here, '../overview/overview.css'), 'utf8');
const page = fs.readFileSync(path.join(here, '../overview/OverviewPage.jsx'), 'utf8');

function ruleBody(selector) {
  const re = new RegExp(`(^|\\n)${selector.replace('.', '\\.')}\\s*\\{([^}]*)\\}`);
  const m = re.exec(css);
  return m ? m[2] : null;
}

test('the Overview root fills the main column and caps nothing at page level', () => {
  const body = ruleBody('.ov');
  assert.ok(body, '.ov rule exists');
  assert.doesNotMatch(body, /max-width/);
  assert.match(body, /width:\s*100%/);
  assert.match(body, /min-width:\s*0/);
});

test('KPI and panel grids adapt to width instead of fixed column counts', () => {
  assert.match(css, /\.ov-kpis\s*\{[^}]*repeat\(auto-fit/);
  assert.match(css, /\.ov-panels\s*\{[^}]*repeat\(auto-fit/);
  assert.match(css, /\.ov-charts\s*\{[^}]*repeat\(auto-fit/);
});

test('KPI links are cards, not underlined text links', () => {
  assert.match(css, /\.ov-kpi\s*\{[^}]*text-decoration:\s*none/);
});

test('publisher IOC columns use the fields the API returns', () => {
  assert.match(page, /row\.new_canonical_ioc_contribution/);
  assert.match(page, /row\.previously_known_ioc_contribution/);
  assert.doesNotMatch(page, /row\.new_identities|row\.known_identities/);
});

test('operational alerts are filtered from intelligence highlights in the page', () => {
  assert.match(page, /intelligenceHighlights\(overview\?\.highlights\)/);
});

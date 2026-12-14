/**
 * Evaluation evidence for the section-tree text memo.
 *
 * annotateSectionTree memoizes its pure text predicates (refang, row-line
 * tests, letter-spacing collapse) for the length of one call. The memo must be
 * invisible: every committed benchmark document and the layout variants
 * annotate identically with and without it, including documents that repeat
 * the same text many times. Values in the synthetic documents are synthetic.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import { annotateSectionTree } from '../sectionTree/annotate.js';
import { caseSourceAvailable, loadBenchmarkCases, materializeCase } from './benchmarkRunner.js';

function assertSameAnnotation(document, label) {
  const cached = annotateSectionTree(document);
  const uncached = annotateSectionTree(document, { memoizeText: false });
  assert.deepStrictEqual(cached, uncached, `${label}: memoized annotation differs`);
}

test('every committed benchmark document annotates identically with and without the text memo', () => {
  const cases = loadBenchmarkCases({ privateDir: null, sourceDir: null }).filter(caseSourceAvailable);
  assert.ok(cases.length >= 100, `expected the committed benchmark cases, got ${cases.length}`);
  for (const c of cases) {
    const { document } = materializeCase(c);
    assertSameAnnotation(document, c.id);
  }
});

test('repeated rows, labels and prose annotate identically with and without the text memo', () => {
  const blocks = [{ id: 'h0', type: 'heading', level: 2, text: 'Overview' }];
  const texts = [
    'Field 3',
    '45.77.12[.]190',
    'hxxps://evil-relay-node[.]net/gate.php',
    'C2',
    'The operators then moved laterally across the network over several weeks.',
    '9f2c7a1be34d5c60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8 loader.dll',
    'Indicators of Compromise'
  ];
  for (let i = 0; i < 3000; i += 1) {
    const t = texts[i % texts.length];
    const type = i % 97 === 0 ? 'heading' : i % 5 === 1 ? 'list_item' : 'paragraph';
    blocks.push({ id: `b${i}`, type, ...(type === 'heading' ? { level: 2 + (i % 3) } : {}), text: t });
  }
  assertSameAnnotation({ blocks, meta: {} }, 'synthetic repeated document');
  assertSameAnnotation({ blocks, meta: { adapter: 'pdf' } }, 'synthetic repeated pdf document');
});

test('the memo is scoped to one call: a later call sees no state from an earlier one', () => {
  const doc = { blocks: [{ id: 'h', type: 'heading', level: 2, text: 'IOCs' }, { id: 'r', type: 'list_item', text: '203.0.113.50' }], meta: {} };
  const first = annotateSectionTree(doc);
  annotateSectionTree({ blocks: [{ id: 'x', type: 'paragraph', text: '203.0.113.50' }], meta: {} });
  assert.deepStrictEqual(annotateSectionTree(doc), first);
});

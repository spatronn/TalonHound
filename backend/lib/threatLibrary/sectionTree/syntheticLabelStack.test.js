import test from 'node:test';
import assert from 'node:assert/strict';
import { annotateSectionTree } from './annotate.js';
import { extractCandidatesFromDocument } from '../candidateExtraction.js';

/**
 * GreyNoise live-event pages are tens of thousands of short field labels.
 * Those labels look like headings. Nesting each one under the previous label
 * copied a growing section_path onto every later block and retained about
 * 0.5 GiB at 24k blocks and 1.4 GiB at 84k blocks, from under 4 MB of text.
 * Paths stay bounded, and a real indicator row is still extracted.
 */

function labelDocument(labelCount) {
  const blocks = [
    { id: 'h', type: 'heading', level: 2, text: 'Indicators of Compromise' },
    { id: 'row', type: 'list_item', text: '203.0.113.50' }
  ];
  for (let i = 0; i < labelCount; i += 1) {
    blocks.push({ id: `p${i}`, type: 'paragraph', text: `Field ${i % 7}` });
  }
  return { blocks, meta: {} };
}

function maxPath(doc) {
  return Math.max(0, ...doc.blocks.map((b) => (Array.isArray(b.section_path) ? b.section_path.length : 0)));
}

test('synthetic field labels stay siblings, including at 25k and 85k blocks', () => {
  for (const count of [25000, 85000]) {
    const started = Date.now();
    const tree = annotateSectionTree(labelDocument(count));
    const depth = maxPath(tree);
    const ms = Date.now() - started;
    assert.equal(tree.blocks.length, count + 2);
    assert.ok(depth <= 2, `${count} labels produced section_path depth ${depth}`);
    assert.ok(ms < 180000, `${count} labels took ${ms}ms`);
  }
});

test('a publisher indicator row is still extracted ahead of a long label run', () => {
  const candidates = extractCandidatesFromDocument(labelDocument(2000));
  const ip = candidates.find((c) => c.candidate_type === 'ip' && c.normalized_value === '203.0.113.50');
  assert.ok(ip, 'expected the listed address');
  assert.equal(ip.is_ioc, true);
});

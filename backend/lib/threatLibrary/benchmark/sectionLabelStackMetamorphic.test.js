/**
 * Evaluation evidence for tl-section-tree-v23.
 *
 * A page of short field labels used to nest each label under the previous
 * one. section_path was copied onto every later block and grew with the
 * document, which exhausted the worker heap on live-event pages. Labels stay
 * siblings, and a listed indicator in front of them is still extracted.
 * Values are synthetic.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import { annotateSectionTree } from '../sectionTree/annotate.js';
import { extractCandidatesFromDocument } from '../candidateExtraction.js';

test('field labels stay siblings and a listed indicator in front of them survives', () => {
  const blocks = [
    { id: 'h', type: 'heading', level: 2, text: 'Indicators of Compromise' },
    { id: 'row', type: 'list_item', text: '203.0.113.50' }
  ];
  for (let i = 0; i < 400; i += 1) {
    blocks.push({ id: `p${i}`, type: 'paragraph', text: `Field ${i % 7}` });
  }
  const tree = annotateSectionTree({ blocks, meta: {} });
  const depth = Math.max(...tree.blocks.map((b) => (Array.isArray(b.section_path) ? b.section_path.length : 0)));
  assert.ok(depth <= 2, `section_path depth ${depth}`);
  const ip = extractCandidatesFromDocument({ blocks, meta: {} })
    .find((c) => c.candidate_type === 'ip' && c.normalized_value === '203.0.113.50');
  assert.ok(ip);
  assert.equal(ip.is_ioc, true);
});

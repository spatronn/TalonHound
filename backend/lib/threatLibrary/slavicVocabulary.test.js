import test from 'node:test';
import assert from 'node:assert/strict';
import { isSlavicGroupLabel, isSlavicIocHeading, slavicBenignStance } from './slavicVocabulary.js';
import { refangTextForExtraction } from './defang.js';

test('whole-line IOC headings are recognised; prose and near misses are not', () => {
  for (const t of ['Індикатори кіберзагроз', 'Індикатори компрометації:', 'Мережеві індикатори компрометації', 'Индикаторы компрометации (IOC)', 'ІНДИКАТОРИ КІБЕРЗАГРОЗ']) {
    assert.equal(isSlavicIocHeading(t), true, t);
  }
  for (const t of ['', 'Загальна інформація', 'Індикатори свідчать про підготовку нової атаки', 'Опис індикаторів компрометації та методів', 'Indicators of Compromise']) {
    assert.equal(isSlavicIocHeading(t), false, t);
  }
});

test('group labels are recognised only as a whole line', () => {
  for (const t of ['Файли:', 'Мережеві:', 'Хостові:', 'Домены', 'IP-адреси:']) assert.equal(isSlavicGroupLabel(t), true, t);
  for (const t of ['Файли було завантажено з сервера', 'Мережеві пристрої', '']) assert.equal(isSlavicGroupLabel(t), false, t);
});

test('a legitimate-resource note is benign unless the same window describes abuse', () => {
  for (const t of ['(легітимний ресурс)', 'легітимний веб-сервіс', 'легитимный сервис']) assert.equal(slavicBenignStance(t), true, t);
  for (const t of ['маскується під легітимний ресурс', 'скомпрометований легітимний сайт', 'під виглядом легітимної програми', 'шкідливий ресурс', '']) {
    assert.equal(slavicBenignStance(t), false, t);
  }
});

test('a parenthesised scheme is refanged; ordinary parentheses are not', () => {
  assert.equal(refangTextForExtraction('(ws)://203[.]0.113.61:8080/a'), 'ws://203.0.113.61:8080/a');
  assert.equal(refangTextForExtraction('(wss)://evil[.]top'), 'wss://evil.top');
  assert.equal(refangTextForExtraction('see (http) and (ws) options'), 'see (http) and (ws) options');
});

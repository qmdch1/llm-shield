'use strict';
// The dictionary: both languages complete, every key the scripts use
// exists, no stale keys, the same placeholders in both languages.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const I18N = require('../../assets/console/i18n.js');

const ASSETS = path.join(__dirname, '..', '..', 'assets', 'console');

function placeholders(s) {
  return [...s.matchAll(/\{([a-z_]+)\}/g)].map((m) => m[1]).sort();
}

/** Keys the scripts use: single-quoted literals with a dictionary prefix. */
function usedKeys() {
  const prefixes = new Set(Object.keys(I18N.en).map((k) => k.split('.')[0]));
  const used = new Set();
  for (const file of ['app.js', 'core.js']) {
    const src = fs.readFileSync(path.join(ASSETS, file), 'utf8');
    for (const m of src.matchAll(/'([a-z]+\.[a-z0-9_.]+)'/g)) {
      if (prefixes.has(m[1].split('.')[0])) used.add(m[1]);
    }
  }
  return used;
}

test('both languages have the same keys, none empty', () => {
  const ko = Object.keys(I18N.ko).sort();
  const en = Object.keys(I18N.en).sort();
  assert.deepEqual(ko.filter((k) => !I18N.en[k]), [], 'missing in English');
  assert.deepEqual(en.filter((k) => !I18N.ko[k]), [], 'missing in Korean');
  for (const lang of ['ko', 'en']) {
    for (const [k, v] of Object.entries(I18N[lang])) {
      assert.equal(typeof v, 'string', lang + ' ' + k);
      assert.notEqual(v.trim(), '', lang + ' ' + k);
    }
  }
});

test('placeholders match between the languages', () => {
  for (const k of Object.keys(I18N.en)) {
    assert.deepEqual(placeholders(I18N.ko[k]), placeholders(I18N.en[k]), k);
  }
});

test('every key the scripts use exists, and every key is used', () => {
  const used = usedKeys();
  assert.ok(used.size > 100, 'found the keys');
  const missing = [...used].filter((k) => !Object.prototype.hasOwnProperty.call(I18N.en, k));
  assert.deepEqual(missing, [], 'keys used but not in the dictionary');
  const unused = Object.keys(I18N.en).filter((k) => !used.has(k));
  assert.deepEqual(unused, [], 'keys in the dictionary but not used');
});

test('Korean texts use the terms of docs/ko/README.md section 5', () => {
  const ko = I18N.ko;
  assert.equal(ko['nav.events'], '보안 이벤트');
  assert.equal(ko['nav.requests'], '접속기록');
  assert.equal(ko['nav.blocks'], '차단');
  assert.equal(ko['nav.audit'], '감사 추적');
  assert.equal(ko['bl.release'], '해제');
  assert.match(ko['ov.history'], /이력 DB/);
  assert.match(ko['verdict.alert'], /경보/);
  assert.match(ko['verdict.redact'], /마스킹/);
  // Not the terms the documents avoid.
  for (const v of Object.values(ko)) {
    assert.doesNotMatch(v, /접근 ?기록|액세스 ?로그|블록 ?해제|언블록/, v);
  }
});

test('texts hold no markup', () => {
  for (const lang of ['ko', 'en']) {
    for (const [k, v] of Object.entries(I18N[lang])) {
      assert.doesNotMatch(v, /<\/?[a-z][^>]*>/i, lang + ' ' + k);
    }
  }
});

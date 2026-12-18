'use strict';
// Every script of the console parses (node --check) and contains none of
// the sinks that turn a string into markup, code or a URL, no storage and
// no reference to anything outside the admin listener.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const ASSETS = path.join(__dirname, '..', '..', 'assets', 'console');
const SCRIPTS = fs.readdirSync(ASSETS).filter((f) => f.endsWith('.js')).sort();

/** [pattern, what it is]. Kept in step with tests/console.rs. */
const FORBIDDEN = [
  [/innerHTML/, 'innerHTML'],
  [/outerHTML/, 'outerHTML'],
  [/insertAdjacentHTML/, 'insertAdjacentHTML'],
  [/createContextualFragment/, 'createContextualFragment'],
  [/DOMParser/, 'DOMParser'],
  [/document\s*\.\s*write/, 'document.write'],
  [/\beval\s*\(/, 'eval'],
  [/\bnew\s+Function\b/, 'new Function'],
  [/\bFunction\s*\(/, 'Function()'],
  [/\bset(Timeout|Interval)\s*\(\s*['"`]/, 'setTimeout / setInterval with a string'],
  [/\.\s*(href|src|srcdoc|action|formAction|cssText)\s*=/, 'URL or style property'],
  [/setAttribute\s*\(\s*['"`](href|src|srcdoc|action|formaction|style|on\w+)['"`]/i, 'URL, style or handler attribute'],
  [/\.\s*on[a-z]+\s*=/, 'event handler property'],
  [/javascript:/i, 'javascript: URL'],
  [/\bimport\s*\(/, 'dynamic import'],
  [/localStorage|sessionStorage|indexedDB/, 'browser storage'],
  [/document\s*\.\s*cookie/, 'cookies'],
  [/\bconsole\s*\.\s*(log|info|warn|error|debug|trace|dir)\b/, 'browser console output'],
  [/\blocation\s*(\.\s*(href|assign|replace|search|hash)\b|=)/, 'location changes'],
  [/\bwindow\s*\.\s*open\b/, 'window.open'],
  [/https?:\/\//i, 'absolute URL'],
  [/\/\/[a-z0-9.-]+\.[a-z]{2,}\//i, 'protocol-relative URL'],
  [/\bXMLHttpRequest\b|\bWebSocket\b|\bEventSource\b|sendBeacon/, 'other network APIs']
];

/** The source with comments removed (patterns apply to code and strings). */
function code(src) {
  return src.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:\\])\/\/.*$/gm, '$1');
}

test('every script parses', () => {
  assert.deepEqual(SCRIPTS, ['app.js', 'core.js', 'i18n.js']);
  for (const f of SCRIPTS) {
    const r = spawnSync(process.execPath, ['--check', path.join(ASSETS, f)], { encoding: 'utf8' });
    assert.equal(r.status, 0, f + ': ' + r.stderr);
  }
});

/**
 * The one URL the page sets: in saveFile() of app.js, a blob: URL it has
 * just made from its own Blob (report export). Exactly these two lines,
 * once, in app.js only; the scan runs on the rest.
 */
const BLOB_DOWNLOAD = 'const blobUrl = env.createObjectURL(blob);\n      link.href = blobUrl;\n';

function withoutBlobDownload(f, src) {
  const n = src.split(BLOB_DOWNLOAD).length - 1;
  assert.equal(n, f === 'app.js' ? 1 : 0, f + ': the blob: download link');
  return src.replace(BLOB_DOWNLOAD, '');
}

test('no markup, code or URL sinks, no storage, no external reference', () => {
  for (const f of SCRIPTS) {
    const src = withoutBlobDownload(f, fs.readFileSync(path.join(ASSETS, f), 'utf8'));
    for (const [re, what] of FORBIDDEN) {
      // Comments too: nothing that reads like a recipe for these.
      assert.doesNotMatch(src, re, f + ': ' + what);
      assert.doesNotMatch(code(src), re, f + ': ' + what);
    }
  }
});

test('the scan catches what it is meant to catch', () => {
  const samples = [
    'el.innerHTML = x', 'el.outerHTML = x', "el.insertAdjacentHTML('beforeend', x)", 'document.write(x)',
    'eval(x)', 'new Function(x)', "setTimeout('alert(1)', 1)", 'a.href = x', 'img.src = x',
    "el.setAttribute('href', x)", "el.setAttribute('onclick', x)", 'el.onclick = f', 'localStorage.setItem(1)',
    'document.cookie', 'console.log(token)', 'location.href = x', 'fetch("https://cdn.example/x")'
  ];
  for (const s of samples) {
    assert.ok(FORBIDDEN.some(([re]) => re.test(s)), s);
  }
});

test('the scripts are plain source, small and free of non-ASCII escapes tricks', () => {
  let total = 0;
  for (const f of SCRIPTS) {
    const src = fs.readFileSync(path.join(ASSETS, f), 'utf8');
    total += Buffer.byteLength(src);
    // Not minified: no very long lines.
    for (const line of src.split('\n')) assert.ok(line.length <= 200, f + ': line of ' + line.length);
    // Hidden or reordering characters in the source itself.
    assert.doesNotMatch(src, /[​-‏‪-‮⁦-⁩﻿]/, f);
  }
  // Report export, token management and configuration editing made the
  // page larger; still one small download without dependencies.
  assert.ok(total < 230 * 1024, 'scripts total ' + total + ' bytes');
});

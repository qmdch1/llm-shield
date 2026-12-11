'use strict';
// Smoke test of the page: app.js with i18n.js and core.js against the
// stub DOM of dom.js (every markup, code and URL sink throws there) and a
// stub fetch that plays the admin API. Walks sign-in with a one-time code,
// the overview, security events with attacker text in every field, the
// raw request step, blocks, audit trail, reload, the end of the
// second-factor session and sign-out; then the views of an auditor and
// the sign-in errors.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const I18N = require('../../assets/console/i18n.js');
const { start } = require('../../assets/console/app.js');
const D = require('./dom.js');

const EN = I18N.en;
const KO = I18N.ko;
const NOW = Date.parse('2026-12-10T03:00:00Z');
const XSS = '<img src=x onerror=alert(1)>';
const XSS2 = '<script>alert(2)</script>';
const TOKEN = 'console-token-0123456789';

// ------------------------------------------------------------ fixtures

/** `PERMISSIONS` of rbac.rs as "METHOD /route" per role (as whoami). */
function permissions(role) {
  const src = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'rbac.rs'), 'utf8');
  const from = src.indexOf('pub const PERMISSIONS');
  const body = src.slice(from, src.indexOf('];', from));
  const rank = { auditor: 0, operator: 1, admin: 2 };
  const out = [];
  const re = /\(\s*"([A-Z]+)",\s*"([^"]+)",\s*AdminRole::(\w+),?\s*\)/g;
  let m;
  while ((m = re.exec(body)) !== null) {
    if (rank[role] >= rank[m[3].toLowerCase()]) out.push(m[1] + ' ' + m[2]);
  }
  assert.ok(out.length > 10, 'parsed the permission table');
  return out;
}

function whoami(role, extra) {
  return Object.assign({ id: role + '-1', role, expires_at: null, mfa: false, permissions: permissions(role) },
    extra || {});
}

const EVENT = {
  event_id: 'ev-1',
  ts: '2026-12-10T02:41:35Z',
  type: 'inbound.blocked',
  severity: 'high',
  action: 'block',
  stage: 'request_prompt',
  rule_id: 'en.ignore_previous',
  category: 'prompt_injection',
  client_ip: '10.0.0.7',
  key_id: 'team-a',
  user_id: XSS2,
  request_id: 'req-1',
  user_agent: XSS,
  reason_text: XSS,
  summary: XSS,
  shadow: false
};

const DETAIL = Object.assign({}, EVENT, {
  findings: [{ idx: 0, detector: 'rules', rule_id: 'en.ignore_previous', category: 'prompt_injection',
    method: 'deterministic', score: 1, stage: 'request_prompt', evidence: XSS }],
  deliveries: [{ target_id: 't1', target_url: 'https://siem.example/hook', status: 'delivered', attempts: 1,
    last_http_status: 200, last_error: null, delivered_at: '2026-12-10T02:41:36Z', created_at: '2026-12-10T02:41:35Z' }]
});

const STATUS = {
  ok: true,
  history: { ok: true, mode: 'durable', integrity: 'ok', disk_low: false, stats: { events: 12 }, degraded: [],
    tasks: [] },
  notify: null,
  inspect_cache: { entries: 4, hits: 10 },
  access_records: { suppressed_refused_total: 3 },
  cluster: { node: 'shield-a', peers: 2 },
  // A section this version does not know: shown generically, as text.
  future_section: { widgets: 2, label: XSS },
  future_list: [{ name: XSS, state: 'up' }]
};

const BLOCK = { target: 'ip:10.0.0.7', scope: 'all', ip: null, level: 2, until: '2026-12-10T04:00:00Z',
  strike_count: 3, suppressed_hits: 0 };

/**
 * The admin API: `role`, `mfa` (the token needs a code), and `hooks` to
 * change answers. Every call is kept (URL and init).
 */
function api(opts) {
  const o = Object.assign({ role: 'admin', mfa: false }, opts);
  const state = { sessionOpen: !o.mfa, ended: false };
  return function (url, init) {
    const h = init.headers || {};
    if (url === '/console/config.json') {
      return { status: 200, body: { language: o.language || 'en', version: '0.2.0', node: 'shield-a' } };
    }
    if (o.answer) {
      const a = o.answer(url, init, state);
      if (a) return a;
    }
    if (h.Authorization !== 'Bearer ' + TOKEN) return { status: 401, body: { error: 'unauthorized' } };
    if (o.mfa && !state.sessionOpen) {
      if (!h['X-Shield-OTP']) return { status: 401, body: { error: 'otp_required' } };
      if (h['X-Shield-OTP'] !== '123456') return { status: 401, body: { error: 'otp_invalid' } };
      state.sessionOpen = true;
    }
    const me = whoami(o.role, o.mfa ? { mfa: true, mfa_session_expires_at: '2026-12-10T03:15:00Z' } : {});
    const allowed = (method, route) => me.permissions.indexOf(method + ' ' + route) >= 0;
    const deny = (route) => allowed(init.method, route) ? null
      : { status: 403, body: { error: 'forbidden', reason: 'insufficient_role', required_role: 'operator', role: o.role } };
    const p = url.split('?')[0];
    const routes = [
      ['GET', '/admin/whoami', '/admin/whoami', () => me],
      ['GET', '/admin/status', '/admin/status', () => STATUS],
      ['GET', '/admin/stats', '/admin/stats', () => ({ items: [{ key: 'prompt_injection', count: 4 }, { key: null, count: 1 }] })],
      ['GET', '/admin/events', '/admin/events', () => ({ items: [EVENT], next_cursor: null })],
      ['GET', '/admin/events/ev-1', '/admin/events/{id}', () => DETAIL],
      ['GET', '/admin/events/ev-1/raw', '/admin/events/{id}/raw', () => ({ event_id: 'ev-1', bytes: 28, body: XSS })],
      ['GET', '/admin/requests', '/admin/requests', () => ({ items: [], next_cursor: null })],
      ['GET', '/admin/blocks', '/admin/blocks', () => ({ items: [BLOCK] })],
      ['GET', '/admin/blocks/history', '/admin/blocks/history', () => ({ items: [], next_cursor: null })],
      ['POST', '/admin/blocks', '/admin/blocks', () => ({ target: 'ip:10.0.0.9' })],
      ['POST', '/admin/blocks/ip%3A10.0.0.7/release', '/admin/blocks/{target}/release', () => ({ released: true })],
      ['GET', '/admin/audit/access-log', '/admin/audit/access-log', () => ({ items: [
        { ts: '2026-12-10T02:59:00Z', admin_id: 'admin-1', client_ip: '127.0.0.1', endpoint: 'GET /admin/status',
          query: null, status: 200 },
        { ts: '2026-12-10T02:58:00Z', admin_id: 'audrey', client_ip: '127.0.0.1', endpoint: 'POST /admin/reload',
          query: 'denied insufficient_role: required=operator role=auditor', status: 403 }] })],
      ['GET', '/admin/audit/verify', '/admin/audit/verify', () => ({ ok: true, checked: 14, first_seq: 1, last_seq: 14,
        incremental: false, tables: [] })],
      ['POST', '/admin/reload', '/admin/reload', () => ({ outcome: 'applied', config: '/etc/shield/shield.yaml',
        trigger: 'admin:admin-1', duration_ms: 12, applied: ['detect.rules'], restart_required: [], warnings: [] })]
    ];
    for (const [method, route, template, answer] of routes) {
      if (init.method === method && p === route) return deny(template) || { status: 200, body: answer() };
    }
    return { status: 404, body: { error: 'not found' } };
  };
}

/** A page with a stub fetch answering through `handler`. */
function page(handler) {
  const doc = new D.Document();
  const calls = [];
  const timers = new Map();
  let nextTimer = 1;
  const env = {
    document: doc,
    fetch: async function (url, init) {
      calls.push({ url, init: Object.assign({}, init, { headers: Object.assign({}, init.headers) }) });
      const a = handler(url, init);
      return {
        ok: a.status >= 200 && a.status < 300,
        status: a.status,
        headers: { get: (n) => (a.headers || {})[n] || null },
        text: async () => JSON.stringify(a.body)
      };
    },
    setInterval: function (fn) { const id = nextTimer++; timers.set(id, fn); return id; },
    clearInterval: function (id) { timers.delete(id); },
    now: () => NOW
  };
  const app = start(env);
  return { doc, calls, timers, app };
}

/** Lets the stub fetch answers and the promise chains behind them run. */
async function settle() {
  for (let i = 0; i < 30; i++) await new Promise((r) => setImmediate(r));
}

// ------------------------------------------------------------ DOM helpers

function visibleElements(root, tag) {
  const out = [];
  D.walk(root, (n) => {
    if (n.nodeType === 1 && n.visible && (!tag || n.tagName === tag.toUpperCase())) out.push(n);
  });
  return out;
}

/** The one visible button labelled `label` inside `root`. */
function buttonIn(root, label) {
  const found = visibleElements(root, 'button').filter((b) => b.textContent === label);
  assert.equal(found.length, 1, 'button ' + JSON.stringify(label) + ': ' +
    JSON.stringify(visibleElements(root, 'button').map((b) => b.textContent)));
  return found[0];
}

function hasButtonIn(root, label) {
  return visibleElements(root, 'button').some((b) => b.textContent === label);
}

/** The control of the visible field captioned `caption` inside `root`. */
function fieldIn(root, caption) {
  const labels = visibleElements(root, 'label').filter((l) => l.childNodes[0] && l.childNodes[0].textContent === caption);
  assert.equal(labels.length, 1, 'field ' + JSON.stringify(caption));
  return labels[0].childNodes.find((c) => c.nodeType === 1 && ['INPUT', 'SELECT', 'TEXTAREA'].includes(c.tagName));
}

function formLabelled(doc, label) {
  const found = visibleElements(doc.documentElement, 'form').filter((f) => f.getAttribute('aria-label') === label);
  assert.equal(found.length, 1, 'form ' + label);
  return found[0];
}

function type(control, value) {
  control.value = value;
  control.dispatch('input');
}

function submit(form) {
  return form.dispatch('submit');
}

function main(doc) {
  return doc.getElementById('main');
}

function nav(doc) {
  return visibleElements(doc.documentElement, 'nav')[0];
}

function navLabels(doc) {
  const n = nav(doc);
  return n ? visibleElements(n, 'button').map((b) => b.textContent) : [];
}

function alerts(doc) {
  return visibleElements(doc.documentElement, 'p').filter((p) => p.getAttribute('role') === 'alert')
    .map((p) => p.textContent);
}

/** Every call to the admin API used the console's request options. */
function assertRequestPolicy(calls) {
  assert.ok(calls.length > 0);
  for (const c of calls) {
    const i = c.init;
    assert.equal(i.cache, 'no-store', c.url);
    assert.equal(i.credentials, 'omit', c.url);
    assert.equal(i.mode, 'same-origin', c.url);
    assert.equal(i.referrerPolicy, 'no-referrer', c.url);
    assert.equal(i.redirect, 'error', c.url);
    assert.equal(i.headers['X-Shield-Console'], '1', c.url);
    assert.ok(c.url.startsWith('/admin/') || c.url === '/console/config.json', c.url);
    // No token or code in a URL, ever.
    assert.ok(!c.url.includes(TOKEN) && !c.url.includes('123456'), c.url);
    if (c.url.startsWith('/admin/')) assert.equal(i.headers.Authorization, 'Bearer ' + TOKEN, c.url);
    else assert.equal(i.headers.Authorization, undefined, c.url);
  }
}

/** Nothing was ever built from attacker text: no such element, no handler attribute. */
function assertNoInjectedElements(doc) {
  const bad = ['IMG', 'SCRIPT', 'IFRAME', 'OBJECT', 'EMBED', 'A', 'LINK', 'STYLE', 'BASE', 'META', 'SVG', 'VIDEO',
    'AUDIO', 'SOURCE'];
  D.walk(doc.documentElement, (n) => {
    if (n.nodeType !== 1) return;
    assert.ok(!bad.includes(n.tagName), 'element ' + n.tagName);
    for (const name of n.attributes.keys()) {
      assert.ok(!name.startsWith('on'), 'attribute ' + name);
    }
  });
}

/** Neither the token nor a code is left anywhere in the page. */
function assertNoSecretInPage(doc) {
  D.walk(doc.documentElement, (n) => {
    if (n.nodeType === 3) {
      assert.ok(!n.data.includes(TOKEN) && !n.data.includes('123456'), 'text: ' + n.data);
      return;
    }
    assert.ok(!String(n.value).includes(TOKEN) && !String(n.value).includes('123456'), 'value of ' + n.tagName);
    for (const v of n.attributes.values()) assert.ok(!v.includes(TOKEN), 'attribute of ' + n.tagName);
  });
  assert.ok(!doc.title.includes(TOKEN));
}

async function signIn(doc, token, code) {
  const form = formLabelled(doc, EN['signin.title']);
  type(fieldIn(form, EN['signin.token']), token);
  if (code !== undefined) type(fieldIn(form, EN['signin.otp']), code);
  submit(form);
  await settle();
}

// ------------------------------------------------------------ tests

test('an administrator with a second factor walks every view', async () => {
  const p = page(api({ role: 'admin', mfa: true }));
  const { doc, calls } = p;
  await p.app.ready;
  await settle();

  // Sign-in view in the configured language; no code field yet.
  assert.equal(p.app.language(), 'en');
  assert.equal(doc.title, EN['app.page_title']);
  assert.equal(doc.documentElement.getAttribute('lang'), 'en');
  assert.equal(p.app.signedIn(), false);
  const signin = formLabelled(doc, EN['signin.title']);
  assert.equal(fieldIn(signin, EN['signin.token']).getAttribute('type'), 'password');
  assert.throws(() => fieldIn(signin, EN['signin.otp']), /field/);
  assert.ok(D.pageText(doc).includes('shield-a'), 'node name in the header');

  // A token that is not visible ASCII is refused before anything is sent.
  await signIn(doc, 'two words');
  assert.deepEqual(alerts(doc), [EN['err.token_format']]);
  assert.equal(calls.filter((c) => c.url === '/admin/whoami').length, 0);

  // Right token, no code: otp_required, the code field appears.
  await signIn(doc, TOKEN);
  let who = calls.filter((c) => c.url === '/admin/whoami');
  assert.equal(who.length, 1);
  assert.equal(who[0].init.headers['X-Shield-OTP'], undefined);
  assert.equal(p.app.signedIn(), false);
  assert.deepEqual(alerts(doc), [EN['err.otp_required']]);
  const otp = fieldIn(formLabelled(doc, EN['signin.title']), EN['signin.otp']);
  assert.equal(otp.getAttribute('autocomplete'), 'one-time-code');

  // A malformed code is refused in the page; a wrong one by the API.
  type(otp, '12a456');
  submit(formLabelled(doc, EN['signin.title']));
  await settle();
  assert.deepEqual(alerts(doc), [EN['err.otp_format']]);
  type(otp, '654321');
  submit(formLabelled(doc, EN['signin.title']));
  await settle();
  assert.deepEqual(alerts(doc), [EN['err.otp_invalid']]);
  assert.equal(otp.value, '', 'a used code is cleared');

  // The right code (spaces are ignored): signed in, overview first.
  type(otp, '123 456');
  submit(formLabelled(doc, EN['signin.title']));
  await settle();
  who = calls.filter((c) => c.url === '/admin/whoami');
  assert.equal(who.length, 3);
  assert.equal(who[2].init.headers['X-Shield-OTP'], '123456');
  assert.equal(p.app.signedIn(), true);
  assert.equal(p.app.view(), 'overview');
  assert.deepEqual(navLabels(doc), [EN['nav.overview'], EN['nav.events'], EN['nav.requests'], EN['nav.blocks'],
    EN['nav.audit'], EN['nav.reload']]);
  let text = D.pageText(doc);
  assert.ok(text.includes('admin-1'), 'who is signed in');
  assert.ok(text.includes(EN['hdr.mfa_left'].replace('{rel}', '15m')), 'second-factor session left');
  // Overview: status (known and unknown sections) and statistics.
  assert.ok(text.includes(EN['ov.ok_text']));
  assert.ok(text.includes(EN['ov.suppressed']) && text.includes(EN['ov.cluster']));
  assert.ok(text.includes('future_section') && text.includes('widgets') && text.includes('future_list'));
  assert.ok(text.includes('prompt_injection') && text.includes(EN['ov.total']));
  // The code is sent once, never again.
  const afterSignIn = calls.slice(calls.indexOf(who[2]) + 1);
  assert.ok(afterSignIn.length >= 2);
  assert.ok(afterSignIn.every((c) => c.init.headers['X-Shield-OTP'] === undefined));
  assert.ok(p.timers.size >= 1, 'auto refresh and clock');
  assertNoSecretInPage(doc);

  // Security events: attacker text in every field stays text.
  buttonIn(nav(doc), EN['nav.events']).click();
  await settle();
  assert.equal(p.app.view(), 'events');
  const list = calls.filter((c) => c.url.startsWith('/admin/events?'));
  assert.equal(list.length, 1);
  assert.match(list[0].url, /^\/admin\/events\?from=2026-12-09T03%3A00%3A00Z&limit=50$/);
  assert.ok(D.pageText(doc).includes(XSS), 'the reason is shown as text');
  buttonIn(main(doc), EN['ev.show']).click();
  await settle();
  assert.ok(calls.some((c) => c.url === '/admin/events/ev-1'));
  text = D.pageText(doc);
  assert.ok(text.includes(EN['ev.findings']) && text.includes(EN['ev.evidence_note']));
  assert.ok(text.includes(XSS2), 'user id as text');
  const asText = D.texts(doc).filter((s) => s.includes(XSS));
  assert.ok(asText.length >= 4, 'reason, summary, user agent and evidence: ' + asText.length);
  assertNoInjectedElements(doc);

  // The raw request: an explicit step, admin only.
  assert.ok(!calls.some((c) => c.url.endsWith('/raw')));
  buttonIn(main(doc), EN['ev.raw_button']).click();
  assert.ok(D.pageText(doc).includes(EN['ev.raw_warning']));
  assert.ok(!calls.some((c) => c.url.endsWith('/raw')), 'nothing fetched before the confirmation');
  buttonIn(main(doc), EN['ev.raw_show']).click();
  await settle();
  assert.ok(calls.some((c) => c.url === '/admin/events/ev-1/raw'));
  const pre = visibleElements(main(doc), 'pre');
  assert.equal(pre.length, 1);
  assert.equal(pre[0].textContent, XSS);
  assertNoInjectedElements(doc);
  buttonIn(main(doc), EN['ev.raw_hide']).click();
  assert.equal(visibleElements(main(doc), 'pre').length, 0);

  // Blocks: release needs a note and a confirmation.
  buttonIn(nav(doc), EN['nav.blocks']).click();
  await settle();
  assert.ok(calls.some((c) => c.url === '/admin/blocks'));
  assert.ok(calls.some((c) => c.url === '/admin/blocks/history?limit=50'));
  buttonIn(main(doc), EN['bl.release']).click();
  const release = formLabelled(doc, EN['bl.release_title']);
  submit(release);
  assert.ok(alerts(doc).includes(EN['form.note_required']));
  type(fieldIn(release, EN['bl.note']), '  ticket 4711  ');
  submit(release);
  const confirmRelease = visibleElements(main(doc), 'section').find((s) => s.getAttribute('class') === 'confirm');
  assert.ok(confirmRelease, 'confirmation step');
  assert.ok(!calls.some((c) => c.init.method === 'POST'), 'nothing sent before the confirmation');
  buttonIn(confirmRelease, EN['bl.release_run']).click();
  await settle();
  const rel = calls.find((c) => c.init.method === 'POST' && c.url === '/admin/blocks/ip%3A10.0.0.7/release');
  assert.ok(rel, 'release sent');
  assert.deepEqual(JSON.parse(rel.init.body), { note: 'ticket 4711' });
  assert.equal(rel.init.headers['Content-Type'], 'application/json');

  // Manual block: target and reason are mandatory, then a confirmation.
  const create = formLabelled(doc, EN['bl.create']);
  submit(create);
  assert.ok(alerts(doc).includes(EN['form.target_invalid']));
  type(fieldIn(create, EN['col.target']), '10.0.0.9');
  submit(create);
  assert.ok(alerts(doc).includes(EN['form.note_required']));
  type(fieldIn(create, EN['bl.reason']), 'scanner');
  submit(create);
  const confirmBlock = visibleElements(main(doc), 'section').find((s) => s.getAttribute('class') === 'confirm');
  assert.ok(confirmBlock);
  assert.ok(confirmBlock.textContent.includes('ip:10.0.0.9'));
  buttonIn(confirmBlock, EN['bl.create_run']).click();
  await settle();
  const blk = calls.find((c) => c.init.method === 'POST' && c.url === '/admin/blocks');
  assert.deepEqual(JSON.parse(blk.init.body), { target: 'ip:10.0.0.9', reason: 'scanner', duration_secs: 3600 });

  // Audit trail and chain verification.
  buttonIn(nav(doc), EN['nav.audit']).click();
  await settle();
  assert.ok(calls.some((c) => c.url === '/admin/audit/access-log?limit=100'));
  assert.ok(D.pageText(doc).includes('denied insufficient_role'));
  buttonIn(main(doc), EN['au.verify_run']).click();
  await settle();
  assert.ok(calls.some((c) => c.url === '/admin/audit/verify'));
  assert.ok(D.pageText(doc).includes(EN['au.chain_ok_text']));

  // Configuration reload with its report.
  buttonIn(nav(doc), EN['nav.reload']).click();
  buttonIn(main(doc), EN['rl.start']).click();
  assert.ok(!calls.some((c) => c.url === '/admin/reload'));
  buttonIn(main(doc), EN['rl.run']).click();
  await settle();
  assert.ok(calls.some((c) => c.init.method === 'POST' && c.url === '/admin/reload'));
  text = D.pageText(doc);
  assert.ok(text.includes(EN['rl.applied_text']) && text.includes('detect.rules'));

  // Korean: the whole page switches, the session stays.
  const lang = visibleElements(doc.documentElement, 'select').find((s) => s.getAttribute('aria-label') === EN['hdr.language']);
  lang.value = 'ko';
  lang.dispatch('change');
  assert.equal(p.app.language(), 'ko');
  assert.equal(doc.documentElement.getAttribute('lang'), 'ko');
  assert.ok(navLabels(doc).includes(KO['nav.events']));
  assert.equal(p.app.signedIn(), true);

  assertRequestPolicy(calls);
  assertNoInjectedElements(doc);
});

test('the end of the second-factor session asks for a new code, sign-out forgets the token', async () => {
  let expire = false;
  const handler = api({
    role: 'operator',
    mfa: true,
    answer: (url, init, state) => {
      if (expire && init.headers['X-Shield-OTP'] === undefined) {
        state.sessionOpen = false;
        expire = false;
        return { status: 401, body: { error: 'otp_required' } };
      }
      return null;
    }
  });
  const p = page(handler);
  const { doc, calls } = p;
  await p.app.ready;
  await signIn(doc, TOKEN);
  await signIn(doc, TOKEN, '123456');
  assert.equal(p.app.signedIn(), true);
  assert.ok(navLabels(doc).includes(EN['nav.reload']), 'an operator may reload');

  // The session ends on the server: the next call gets otp_required.
  expire = true;
  buttonIn(nav(doc), EN['nav.events']).click();
  await settle();
  assert.equal(p.app.signedIn(), false);
  const form = formLabelled(doc, EN['signin.title']);
  assert.ok(alerts(doc).includes(EN['err.otp_required']));
  type(fieldIn(form, EN['signin.otp']), '123456');
  submit(form);
  await settle();
  assert.equal(p.app.signedIn(), true, 'the token was kept for the code');

  // Sign-out: back to an empty sign-in form, nothing sent with the old token.
  buttonIn(doc.documentElement, EN['hdr.signout']).click();
  assert.equal(p.app.signedIn(), false);
  const after = formLabelled(doc, EN['signin.title']);
  assert.equal(fieldIn(after, EN['signin.token']).value, '');
  assert.throws(() => fieldIn(after, EN['signin.otp']), /field/);
  const n = calls.length;
  for (const fn of p.timers.values()) fn();
  await settle();
  assert.equal(calls.length, n, 'no request after sign-out');
  assertNoSecretInPage(doc);
  assertRequestPolicy(calls);
});

test('an auditor sees no block, release, raw request or reload controls', async () => {
  const p = page(api({ role: 'auditor', language: 'ko' }));
  const { doc, calls } = p;
  await p.app.ready;
  assert.equal(p.app.language(), 'ko');
  // Back to English for the labels below (the switch works signed out too).
  const lang = visibleElements(doc.documentElement, 'select')[0];
  lang.value = 'en';
  lang.dispatch('change');
  await signIn(doc, TOKEN);
  assert.equal(p.app.signedIn(), true);
  assert.deepEqual(navLabels(doc), [EN['nav.overview'], EN['nav.events'], EN['nav.requests'], EN['nav.blocks'],
    EN['nav.audit']]);
  assert.ok(D.pageText(doc).includes(EN['hdr.mfa_off']));

  buttonIn(nav(doc), EN['nav.blocks']).click();
  await settle();
  let text = D.pageText(doc);
  assert.ok(text.includes('ip:10.0.0.7'), 'active blocks are listed');
  assert.ok(text.includes(EN['bl.history']));
  assert.ok(!hasButtonIn(main(doc), EN['bl.release']), 'no release');
  assert.ok(!text.includes(EN['bl.create']), 'no manual block');
  assert.equal(visibleElements(main(doc), 'textarea').length, 0);

  buttonIn(nav(doc), EN['nav.events']).click();
  await settle();
  buttonIn(main(doc), EN['ev.show']).click();
  await settle();
  text = D.pageText(doc);
  assert.ok(text.includes(EN['ev.findings']));
  assert.ok(!text.includes(EN['ev.raw']) && !hasButtonIn(main(doc), EN['ev.raw_button']), 'no raw request step');

  buttonIn(nav(doc), EN['nav.audit']).click();
  await settle();
  assert.ok(hasButtonIn(main(doc), EN['au.verify_run']), 'verification is a read');

  assert.ok(!calls.some((c) => c.init.method === 'POST'));
  assert.ok(!calls.some((c) => c.url.endsWith('/raw') || c.url === '/admin/reload'));
  assertRequestPolicy(calls);
  assertNoInjectedElements(doc);
});

test('sign-in errors: unusable second factor, wrong token, lockout, no reachable API', async () => {
  // otp_unavailable: nothing to type in; the message names the server.
  let p = page(api({ answer: () => ({ status: 401, body: { error: 'otp_unavailable' } }) }));
  await p.app.ready;
  await signIn(p.doc, TOKEN);
  assert.equal(p.app.signedIn(), false);
  assert.deepEqual(alerts(p.doc), [EN['err.otp_unavailable']]);
  let form = formLabelled(p.doc, EN['signin.title']);
  assert.throws(() => fieldIn(form, EN['signin.otp']), /field/, 'no code field');
  assert.equal(fieldIn(form, EN['signin.token']).value, '');

  // Wrong token.
  p = page(api({}));
  await p.app.ready;
  await signIn(p.doc, 'wrong-token');
  assert.deepEqual(alerts(p.doc), [EN['err.unauthorized']]);

  // Locked out (429 with Retry-After).
  p = page(api({ answer: () => ({ status: 429, body: { error: 'too many failed authentication attempts' },
    headers: { 'Retry-After': '42' } }) }));
  await p.app.ready;
  await signIn(p.doc, TOKEN);
  assert.deepEqual(alerts(p.doc), [EN['err.locked'].replace('{seconds}', '42')]);

  // The browser guard refused (console off, or plain HTTP to a remote address).
  p = page((url) => ({ status: 403, body: { error: 'forbidden', reason: 'browser_request' } }));
  await p.app.ready;
  await settle();
  assert.deepEqual(alerts(p.doc), [EN['err.browser_request']]);
  form = formLabelled(p.doc, EN['signin.title']);
  assert.ok(fieldIn(form, EN['signin.token']));
});

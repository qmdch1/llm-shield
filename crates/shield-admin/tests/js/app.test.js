'use strict';
// Smoke test of the page: app.js with i18n.js and core.js against the
// stub DOM of dom.js (every markup, code and URL sink throws there) and a
// stub fetch that plays the admin API. Walks sign-in with a one-time code,
// the overview, security events with attacker text in every field, the
// raw request step, blocks, audit trail, reload, the end of the
// second-factor session and sign-out; then the views of an auditor, the
// sign-in errors, the automatic sign-out after a time without input (with
// a fake clock), sign-out that ends the server's second-factor session,
// the sign-in notice and the previous access.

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
  return Object.assign({ id: role + '-1', role, expires_at: null, mfa: false, permissions: permissions(role),
    previous_access: null }, extra || {});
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
  halt: { global: null, global_all: 0, global_agents: 0, failsafe: false, principals_all: 0, principals_agents: 1,
    refused: { global_all: 0, global_agents: 0, principal_all: 0, principal_agents: 2 }, persistence: 'saved' },
  // A section this version does not know: shown generically, as text.
  future_section: { widgets: 2, label: XSS },
  future_list: [{ name: XSS, state: 'up' }]
};

const BLOCK = { target: 'ip:10.0.0.7', scope: 'all', ip: null, level: 2, until: '2026-12-10T04:00:00Z',
  strike_count: 3, suppressed_hits: 0 };

const HALT = { target: 'key:billing-app', scope: 'agents', origin: 'auto', since: '2026-12-10T02:30:00Z', until: null,
  actor: 'circuit-breaker', note: XSS, node: 'shield-a' };

/**
 * The admin API: `role`, `mfa` (the token needs a code), `config` (more
 * values of config.json), `me` (more fields of whoami, or a function of
 * the whoami count), and `answer` to change answers. Every call is kept
 * (URL and init).
 */
function api(opts) {
  const o = Object.assign({ role: 'admin', mfa: false }, opts);
  const state = { sessionOpen: !o.mfa, ended: 0, whoami: 0 };
  return function (url, init) {
    const h = init.headers || {};
    if (url === '/console/config.json') {
      return { status: 200, body: Object.assign({ language: o.language || 'en', version: '0.2.0', node: 'shield-a' },
        o.config || {}) };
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
    if (init.method === 'GET' && url === '/admin/whoami') state.whoami += 1;
    const more = typeof o.me === 'function' ? o.me(state.whoami) : o.me;
    const me = whoami(o.role, Object.assign(o.mfa ? { mfa: true, mfa_session_expires_at: '2026-12-10T03:15:00Z' } : {},
      more || {}));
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
      ['GET', '/admin/halts', '/admin/halts', () => ({ items: [HALT], stats: STATUS.halt })],
      ['POST', '/admin/halts', '/admin/halts', () => Object.assign({}, HALT, JSON.parse(init.body),
        { origin: 'manual', replaced: null, persistence: 'saved' })],
      ['POST', '/admin/halts/key%3Abilling-app/release', '/admin/halts/{target}/release',
        () => ({ released: 'key:billing-app', records: [HALT], persistence: 'saved' })],
      ['GET', '/admin/audit/access-log', '/admin/audit/access-log', () => ({ items: [
        { ts: '2026-12-10T02:59:00Z', admin_id: 'admin-1', client_ip: '127.0.0.1', endpoint: 'GET /admin/status',
          query: null, status: 200 },
        { ts: '2026-12-10T02:58:00Z', admin_id: 'audrey', client_ip: '127.0.0.1', endpoint: 'POST /admin/reload',
          query: 'denied insufficient_role: required=operator role=auditor', status: 403 }] })],
      ['GET', '/admin/audit/verify', '/admin/audit/verify', () => ({ ok: true, checked: 14, first_seq: 1, last_seq: 14,
        incremental: false, tables: [] })],
      ['POST', '/admin/reload', '/admin/reload', () => ({ outcome: 'applied', config: '/etc/shield/shield.yaml',
        trigger: 'admin:admin-1', duration_ms: 12, applied: ['detect.rules'], restart_required: [], warnings: [] })],
      ['POST', '/admin/session/end', '/admin/session/end', () => {
        state.ended += 1;
        const ended = o.mfa && state.sessionOpen;
        if (o.mfa) state.sessionOpen = false;
        return { ended };
      }]
    ];
    for (const [method, route, template, answer] of routes) {
      if (init.method === method && p === route) return deny(template) || { status: 200, body: answer() };
    }
    return { status: 404, body: { error: 'not found' } };
  };
}

/**
 * A page with a stub fetch answering through `handler` (an answer, or
 * 'hang': never answers until aborted, or 'reject': no connection), a
 * stub window, a clock that only moves with `advance(ms)` and timers that
 * only run when a test runs them (`timers`: intervals by id, `timeouts`).
 */
function page(handler) {
  const doc = new D.Document();
  const win = new D.Window();
  const calls = [];
  const timers = new Map();
  const timeouts = new Map();
  let nextTimer = 1;
  let clock = NOW;
  const env = {
    document: doc,
    window: win,
    fetch: function (url, init) {
      calls.push({ url, init: Object.assign({}, init, { headers: Object.assign({}, init.headers) }) });
      const a = handler(url, init);
      if (a === 'reject') return Promise.reject(new TypeError('Failed to fetch'));
      if (a === 'hang') {
        return new Promise(function (resolve, reject) {
          if (init.signal) {
            init.signal.addEventListener('abort', function () { reject(new Error('AbortError')); });
          }
        });
      }
      return Promise.resolve({
        ok: a.status >= 200 && a.status < 300,
        status: a.status,
        headers: { get: (n) => (a.headers || {})[n] || null },
        text: async () => (a.text !== undefined ? a.text : JSON.stringify(a.body))
      });
    },
    setInterval: function (fn, ms) { const id = nextTimer++; timers.set(id, Object.assign(fn.bind(null), { ms })); return id; },
    clearInterval: function (id) { timers.delete(id); },
    setTimeout: function (fn, ms) { const id = nextTimer++; timeouts.set(id, { fn, ms }); return id; },
    clearTimeout: function (id) { timeouts.delete(id); },
    AbortController: AbortController,
    // Not random: each sign-in gets the next of a known sequence.
    random: function (n) { sessions += 1; return new Uint8Array(n).fill(sessions); },
    // Blobs and their URLs, recorded (report export).
    Blob: function (parts, opts) { this.parts = parts; this.type = opts && opts.type; },
    createObjectURL: function (blob) { blobs.push(blob); return 'blob:console/' + blobs.length; },
    revokeObjectURL: function (url) { revoked.push(url); },
    now: () => clock
  };
  let sessions = 0;
  const blobs = [];
  const revoked = [];
  const app = start(env);
  return {
    doc, win, calls, timers, timeouts, app, blobs, revoked,
    advance: function (ms) { clock += ms; },
    /** Runs every interval once (as a browser would after `advance`). */
    tick: function () { for (const fn of Array.from(timers.values())) fn(); }
  };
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
    EN['nav.audit'], EN['nav.export'], EN['nav.tokens'], EN['nav.config'], EN['nav.reload']]);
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
    EN['nav.audit'], EN['nav.export']]);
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

test('kill switch: halts listed, engaged and released after a confirmation; an auditor only reads', async () => {
  const p = page(api({ role: 'operator' }));
  const { doc, calls } = p;
  await p.app.ready;
  await signIn(doc, TOKEN);
  // The overview says what is halted.
  let text = D.pageText(doc);
  assert.ok(text.includes(EN['ov.halt']) && text.includes(EN['ov.halt_principals']));

  buttonIn(nav(doc), EN['nav.blocks']).click();
  await settle();
  assert.ok(calls.some((c) => c.init.method === 'GET' && c.url === '/admin/halts'));
  text = D.pageText(doc);
  assert.ok(text.includes(EN['ha.title']) && text.includes('key:billing-app'));
  assert.ok(text.includes(EN['ha.scope_agents']) && text.includes(EN['ha.origin_auto']));
  assert.ok(text.includes(XSS), 'the note stays text');
  assertNoInjectedElements(doc);

  // Engage: a target and a note are mandatory; the whole service needs a
  // confirmation that says what it does; nothing is sent before it.
  let form = formLabelled(doc, EN['ha.engage']);
  assert.equal(fieldIn(form, EN['col.target']).value, 'global', 'the whole service by default');
  assert.equal(fieldIn(form, EN['ha.scope']).value, 'agents', 'agent traffic by default');
  type(fieldIn(form, EN['col.target']), 'everything');
  submit(form);
  assert.ok(alerts(doc).includes(EN['form.target_invalid']));
  type(fieldIn(form, EN['col.target']), ' global ');
  submit(form);
  assert.ok(alerts(doc).includes(EN['form.note_required']));
  type(fieldIn(form, EN['bl.note']), ' incident 12 ');
  const scope = fieldIn(form, EN['ha.scope']);
  scope.value = 'all';
  scope.dispatch('change');
  submit(form);
  let confirm = visibleElements(main(doc), 'section').find((s) => s.getAttribute('class') === 'confirm');
  assert.ok(confirm, 'confirmation step');
  assert.ok(confirm.textContent.includes(EN['ha.global_all_warning']));
  assert.ok(confirm.textContent.includes(EN['ha.scope_all']));
  assert.ok(!calls.some((c) => c.init.method === 'POST'), 'nothing sent before the confirmation');
  // Back keeps the values.
  buttonIn(confirm, EN['common.back']).click();
  form = formLabelled(doc, EN['ha.engage']);
  assert.equal(fieldIn(form, EN['ha.scope']).value, 'all');
  submit(form);
  confirm = visibleElements(main(doc), 'section').find((s) => s.getAttribute('class') === 'confirm');
  buttonIn(confirm, EN['ha.engage_run']).click();
  await settle();
  let sent = calls.filter((c) => c.init.method === 'POST' && c.url === '/admin/halts');
  assert.equal(sent.length, 1);
  assert.deepEqual(JSON.parse(sent[0].init.body), { target: 'global', scope: 'all', note: 'incident 12' });
  assert.ok(D.pageText(doc).includes(EN['ha.engaged'].replace('{target}', 'global')));
  assert.ok(calls.filter((c) => c.url === '/admin/halts').length >= 3, 'list reloaded');

  // One address, agent traffic, for an hour: no whole-service warning.
  form = formLabelled(doc, EN['ha.engage']);
  type(fieldIn(form, EN['col.target']), '10.0.0.9');
  const duration = fieldIn(form, EN['bl.duration']);
  duration.value = '1h';
  duration.dispatch('change');
  type(fieldIn(form, EN['bl.note']), 'scanner');
  submit(form);
  confirm = visibleElements(main(doc), 'section').find((s) => s.getAttribute('class') === 'confirm');
  assert.ok(confirm.textContent.includes('ip:10.0.0.9'));
  assert.ok(!confirm.textContent.includes(EN['ha.global_agents_warning']));
  buttonIn(confirm, EN['ha.engage_run']).click();
  await settle();
  sent = calls.filter((c) => c.init.method === 'POST' && c.url === '/admin/halts');
  assert.deepEqual(JSON.parse(sent[1].init.body), { target: 'ip:10.0.0.9', scope: 'agents', note: 'scanner',
    duration_secs: 3600 });

  // Resume: a note, then a confirmation.
  buttonIn(main(doc), EN['ha.resume']).click();
  const resume = formLabelled(doc, EN['ha.resume_title']);
  submit(resume);
  assert.ok(alerts(doc).includes(EN['form.note_required']));
  type(fieldIn(resume, EN['bl.note']), 'false positive, ticket 4712');
  submit(resume);
  confirm = visibleElements(main(doc), 'section').find((s) => s.getAttribute('class') === 'confirm');
  assert.ok(confirm.textContent.includes('key:billing-app'));
  assert.ok(!calls.some((c) => c.url.endsWith('/release')), 'nothing sent before the confirmation');
  buttonIn(confirm, EN['ha.resume_run']).click();
  await settle();
  const rel = calls.find((c) => c.init.method === 'POST' && c.url === '/admin/halts/key%3Abilling-app/release');
  assert.ok(rel, 'release sent');
  assert.deepEqual(JSON.parse(rel.init.body), { note: 'false positive, ticket 4712' });
  assert.ok(D.pageText(doc).includes(EN['ha.resumed'].replace('{target}', 'key:billing-app')));
  assertRequestPolicy(calls);
  assertNoInjectedElements(doc);

  // An auditor sees the halts, and no control to change them.
  const a = page(api({ role: 'auditor' }));
  await a.app.ready;
  await signIn(a.doc, TOKEN);
  buttonIn(nav(a.doc), EN['nav.blocks']).click();
  await settle();
  text = D.pageText(a.doc);
  assert.ok(text.includes('key:billing-app'));
  assert.ok(!hasButtonIn(main(a.doc), EN['ha.resume']), 'no resume');
  assert.throws(() => formLabelled(a.doc, EN['ha.engage']), /form/, 'no halt form');
  assert.ok(!a.calls.some((c) => c.init.method === 'POST'));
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

  // The token's codes are locked (too many wrong ones): the token is kept
  // and the code field stays, for the next code after the wait.
  p = page(api({ answer: () => ({ status: 429,
    body: { error: 'too many failed authentication attempts', reason: 'otp_locked' },
    headers: { 'Retry-After': '60' } }) }));
  await p.app.ready;
  await signIn(p.doc, TOKEN);
  assert.deepEqual(alerts(p.doc), [EN['err.otp_locked'].replace('{seconds}', '60')]);
  assert.equal(p.app.signedIn(), false);
  fieldIn(formLabelled(p.doc, EN['signin.title']), EN['signin.otp']);

  // The browser guard refused (console off, or plain HTTP to a remote address).
  p = page((url) => ({ status: 403, body: { error: 'forbidden', reason: 'browser_request' } }));
  await p.app.ready;
  await settle();
  assert.deepEqual(alerts(p.doc), [EN['err.browser_request']]);
  form = formLabelled(p.doc, EN['signin.title']);
  assert.ok(fieldIn(form, EN['signin.token']));
});

// ------------------------------------------------------------ idle sign-out, sign-out, notice

const MIN = 60000;

function idleWarning(doc) {
  return visibleElements(doc.documentElement, 'section').find((s) => s.getAttribute('class') === 'idle-warning') || null;
}

function sessionEnds(calls) {
  return calls.filter((c) => c.url === '/admin/session/end');
}

/** Requests other than the session end made after `from` (an index into `calls`). */
function dataRequests(calls, from) {
  return calls.slice(from).filter((c) => c.url !== '/admin/session/end');
}

/** The page signed out by the idle clock: the sign-in form, the reason, nothing loaded, nothing listening. */
function assertIdleSignedOut(p, minutes) {
  const { doc, win } = p;
  assert.equal(p.app.signedIn(), false);
  assert.equal(p.app.idle(), 'stopped');
  const form = formLabelled(doc, EN['signin.title']);
  assert.equal(fieldIn(form, EN['signin.token']).value, '');
  assert.deepEqual(alerts(doc), [EN['idle.signed_out'].replace('{minutes}', String(minutes))]);
  assert.equal(nav(doc), undefined, 'no menu');
  assert.equal(idleWarning(doc), null);
  assert.ok(!D.pageText(doc).includes(EN['ov.ok_text']), 'no data left in the page');
  assert.deepEqual(win.listeners.entries, [], 'input listeners removed');
  assert.deepEqual(doc.listeners.entries, [], 'visibility listener removed');
  assert.equal(p.timers.size, 0, 'no timer left');
  assertNoSecretInPage(doc);
}

test('idle sign-out: warning a minute before, input resets, automatic refresh does not', async () => {
  const p = page(api({ role: 'admin', config: { idle_minutes: 3 } }));
  const { doc, win, calls } = p;
  await p.app.ready;
  assert.ok(D.pageText(doc).includes(EN['signin.idle_note'].replace('{minutes}', '3')), 'said on the sign-in page');
  assert.equal(p.app.idle(), 'stopped', 'no token, no clock');
  assert.deepEqual(win.listeners.entries, []);
  await signIn(doc, TOKEN);
  assert.equal(p.app.signedIn(), true);
  assert.equal(p.app.idle(), 'active');
  // Listeners: passive, on the capture phase; the return events too.
  for (const type of ['keydown', 'pointerdown', 'pointermove', 'wheel', 'touchstart']) {
    const l = win.listeners.of(type);
    assert.equal(l.length, 1, type);
    assert.ok(l[0].passive && l[0].capture, type);
  }
  assert.equal(win.listeners.of('focus').length, 1);
  assert.equal(win.listeners.of('pageshow').length, 1);
  assert.equal(doc.listeners.of('visibilitychange').length, 1);
  const tick = [...p.timers.values()].find((f) => f.ms === 1000);
  assert.ok(tick, 'a one-second idle tick');

  // Two minutes of automatic refreshes (the overview polls every 30 s) and
  // their answers: not activity.
  for (let i = 0; i < 4; i++) {
    p.advance(30000);
    p.tick();
    await settle();
  }
  assert.ok(calls.filter((c) => c.url === '/admin/status').length >= 5, 'the overview polled');
  assert.equal(p.app.idle(), 'warn');
  let w = idleWarning(doc);
  assert.ok(w, 'warning shown at T-60 s');
  assert.equal(w.getAttribute('aria-label'), EN['idle.label']);
  const alert = visibleElements(w, 'p').find((x) => x.getAttribute('role') === 'alert');
  assert.equal(alert.textContent, EN['idle.warning'].replace('{seconds}', '60'));
  const timer = visibleElements(w, 'span').find((x) => x.getAttribute('role') === 'timer');
  assert.equal(timer.getAttribute('aria-live'), 'off', 'the countdown is not read out every second');
  assert.equal(timer.textContent, EN['idle.countdown'].replace('{seconds}', '60'));
  p.advance(15000);
  tick();
  assert.equal(timer.textContent, EN['idle.countdown'].replace('{seconds}', '45'), 'counts down');
  assert.equal(visibleElements(w, 'p').filter((x) => x.getAttribute('role') === 'alert').length, 1, 'announced once');

  // Any real input counts: the warning goes, the clock starts again.
  win.dispatch('pointermove');
  assert.equal(idleWarning(doc), null);
  assert.equal(p.app.idle(), 'active');
  p.advance(2 * MIN);
  tick();
  assert.ok(idleWarning(doc), 'warning again two minutes after the input');
  // "Stay signed in" (as a screen reader activates it: a click alone).
  buttonIn(idleWarning(doc), EN['idle.stay']).click();
  assert.equal(idleWarning(doc), null);
  assert.equal(p.app.idle(), 'active');
  // The language switch keeps a shown warning.
  p.advance(2 * MIN + 30000);
  tick();
  const lang = visibleElements(doc.documentElement, 'select').find((s) => s.getAttribute('aria-label') === EN['hdr.language']);
  lang.value = 'ko';
  lang.dispatch('change');
  w = idleWarning(doc);
  assert.ok(w && w.textContent.includes(KO['idle.warning'].replace('{seconds}', '30')), 'warning in Korean');
  lang.value = 'en';
  lang.dispatch('change');

  // Throttled: inputs less than a second apart move the clock once.
  win.dispatch('keydown');
  const t0 = calls.length;
  p.advance(500);
  win.dispatch('pointermove');
  p.advance(3 * MIN - 500);
  tick();
  // Signed out exactly at the limit counted from the first input.
  assertIdleSignedOut(p, 3);
  const ends = sessionEnds(calls);
  assert.equal(ends.length, 1, 'the server session is ended');
  assert.equal(ends[0].init.method, 'POST');
  assert.equal(ends[0].init.headers.Authorization, 'Bearer ' + TOKEN);
  assert.deepEqual(dataRequests(calls, t0), [], 'no data request at or after the limit');
  // Nothing runs any more.
  const n = calls.length;
  p.advance(10 * MIN);
  p.tick();
  win.dispatch('pointermove');
  doc.dispatch('visibilitychange');
  await settle();
  assert.equal(calls.length, n);
  assertRequestPolicy(calls);
});

test('idle limit passed while the tab was hidden or the computer slept: signed out on return, before drawing', async () => {
  const cases = [
    ['visibilitychange', (p) => { p.doc.hidden = false; p.doc.dispatch('visibilitychange'); }],
    ['focus', (p) => p.win.dispatch('focus')],
    ['pageshow', (p) => p.win.dispatch('pageshow', { persisted: true })],
    ['the first input after waking', (p) => p.win.dispatch('pointermove')],
    ['the first key after waking', (p) => p.win.dispatch('keydown')],
    ['the one-second tick', (p) => [...p.timers.values()].find((f) => f.ms === 1000)()],
    ['the overview refresh firing first', (p) => [...p.timers.values()].find((f) => f.ms === 30000)()],
    ['the header clock firing first', (p) => [...p.timers.values()].find((f) => f.ms === 15000)()]
  ];
  for (const [what, wake] of cases) {
    const p = page(api({ role: 'auditor', mfa: true, config: { idle_minutes: 1 } }));
    await p.app.ready;
    await signIn(p.doc, TOKEN);
    await signIn(p.doc, TOKEN, '123456');
    assert.equal(p.app.signedIn(), true, what);
    // Hidden, then asleep for two minutes: no timer ran in between.
    p.doc.hidden = true;
    p.advance(2 * MIN);
    const before = p.calls.length;
    wake(p);
    assertIdleSignedOut(p, 1);
    assert.deepEqual(dataRequests(p.calls, before), [], what + ': nothing loaded');
    assert.equal(sessionEnds(p.calls).length, 1, what + ': session end sent');
    await settle();
    assert.equal(p.app.signedIn(), false, what);
    p.doc.hidden = false;
  }
  // Within the limit, returning keeps the session.
  const p = page(api({ role: 'admin', config: { idle_minutes: 2 } }));
  await p.app.ready;
  await signIn(p.doc, TOKEN);
  p.advance(MIN);
  p.doc.dispatch('visibilitychange');
  p.win.dispatch('pageshow');
  assert.equal(p.app.signedIn(), true);
  assert.equal(p.app.idle(), 'warn', 'a one-minute warning (half of two minutes is more than 60 s: 60 s)');
});

test('idle_minutes 0 turns the automatic sign-out off; a bad value means the default', async () => {
  let p = page(api({ role: 'auditor', config: { idle_minutes: 0 } }));
  await p.app.ready;
  assert.ok(!D.pageText(p.doc).includes('without keyboard'), 'no idle note');
  await signIn(p.doc, TOKEN);
  assert.equal(p.app.idle(), 'stopped');
  assert.deepEqual(p.win.listeners.entries, []);
  p.advance(24 * 60 * MIN);
  p.tick();
  await settle();
  assert.equal(p.app.signedIn(), true);
  for (const bad of ['5', -1, 1.5, 721, null]) {
    p = page(api({ config: { idle_minutes: bad } }));
    await p.app.ready;
    assert.ok(D.pageText(p.doc).includes(EN['signin.idle_note'].replace('{minutes}', '10')), JSON.stringify(bad));
  }
});

test('the token kept for a new one-time code is forgotten after the idle limit too', async () => {
  const p = page(api({ role: 'operator', mfa: true, config: { idle_minutes: 1 } }));
  await p.app.ready;
  await signIn(p.doc, TOKEN);
  assert.ok(alerts(p.doc).includes(EN['err.otp_required']));
  assert.equal(p.app.idle(), 'active', 'the tab holds the token while it waits for the code');
  p.advance(MIN);
  p.tick();
  assert.equal(p.app.idle(), 'stopped');
  const form = formLabelled(p.doc, EN['signin.title']);
  assert.throws(() => fieldIn(form, EN['signin.otp']), /field/, 'back to the token');
  assert.equal(fieldIn(form, EN['signin.token']).value, '');
  assert.equal(sessionEnds(p.calls).length, 0, 'never signed in: nothing to end');
  assertNoSecretInPage(p.doc);
});

test('sign-out ends the server session and always completes, also when that request fails or hangs', async () => {
  for (const mode of ['ok', 'otp_required', 'error', 'reject', 'hang']) {
    const handler = api({
      role: 'auditor',
      mfa: true,
      answer: (url) => {
        if (url !== '/admin/session/end') return null;
        if (mode === 'otp_required') return { status: 401, body: { error: 'otp_required' } };
        if (mode === 'error') return { status: 503, body: { error: 'admin audit log unavailable' } };
        if (mode === 'reject' || mode === 'hang') return mode;
        return null;
      }
    });
    const p = page(handler);
    await p.app.ready;
    await signIn(p.doc, TOKEN);
    await signIn(p.doc, TOKEN, '123456');
    assert.equal(p.app.signedIn(), true, mode);
    buttonIn(p.doc.documentElement, EN['hdr.signout']).click();
    // Signed out at once, before any answer.
    assert.equal(p.app.signedIn(), false, mode);
    assert.equal(p.app.idle(), 'stopped', mode);
    assert.deepEqual(alerts(p.doc), [EN['signin.signed_out']], mode);
    assertNoSecretInPage(p.doc);
    const ends = sessionEnds(p.calls);
    assert.equal(ends.length, 1, mode);
    assert.equal(ends[0].init.headers.Authorization, 'Bearer ' + TOKEN, mode);
    assert.equal(ends[0].init.headers['X-Shield-OTP'], undefined, mode);
    assert.equal(ends[0].init.body, '{}', mode);
    assert.ok(ends[0].init.signal, mode + ': can be cancelled');
    // A short timeout cancels a request that does not answer.
    const timeout = [...p.timeouts.values()];
    assert.equal(timeout.length, 1, mode);
    assert.ok(timeout[0].ms <= 5000, mode);
    await settle();
    if (mode === 'hang') {
      assert.equal(ends[0].init.signal.aborted, false);
      timeout[0].fn();
      await settle();
      assert.equal(ends[0].init.signal.aborted, true, 'aborted after the timeout');
    } else {
      assert.equal(p.timeouts.size, 0, mode + ': timeout cleared after the answer');
    }
    // Whatever the answer: still signed out, the sign-in form as it was
    // (no code field: the answer is not looked at), nothing else sent.
    assert.equal(p.app.signedIn(), false, mode);
    const form = formLabelled(p.doc, EN['signin.title']);
    assert.throws(() => fieldIn(form, EN['signin.otp']), /field/, mode);
    assert.deepEqual(alerts(p.doc), [EN['signin.signed_out']], mode);
    assert.equal(p.calls.length, ends.length + p.calls.indexOf(ends[0]), mode + ': nothing after it');
    assertRequestPolicy(p.calls);
    // Signing in again works: with a code where the server ended the
    // session, without one where it could not.
    await signIn(p.doc, TOKEN);
    if (mode === 'ok') {
      assert.deepEqual(alerts(p.doc), [EN['err.otp_required']]);
      await signIn(p.doc, TOKEN, '123456');
    }
    assert.equal(p.app.signedIn(), true, mode);
  }
});

test('the sign-in notice is plain text with its line breaks, before and after a session', async () => {
  const notice = '경고: 인가된 사용자만\r\nAuthorized use only.\n' + XSS +
    '</script>' + XSS2 + '\n\tline\u202e 4';
  const p = page(api({ role: 'auditor', config: { notice } }));
  const { doc } = p;
  await p.app.ready;
  const region = visibleElements(doc.documentElement, 'section').find((s) => s.getAttribute('class') === 'notice');
  assert.ok(region, 'notice shown');
  assert.equal(region.getAttribute('role'), 'region');
  assert.equal(region.getAttribute('aria-label'), EN['signin.notice']);
  const text = region.childNodes[0];
  assert.equal(text.tagName, 'P');
  assert.equal(text.getAttribute('class'), 'notice-text');
  assert.equal(text.childNodes.length, 1);
  assert.equal(text.childNodes[0].nodeType, 3, 'one text node');
  assert.equal(text.childNodes[0].data,
    '경고: 인가된 사용자만\nAuthorized use only.\n' + XSS + '</script>' + XSS2 +
    '\n\tline  4');
  // Above the form.
  const parent = region.parentNode;
  assert.ok(parent.childNodes.indexOf(region) < parent.childNodes.indexOf(formLabelled(doc, EN['signin.title'])));
  assertNoInjectedElements(doc);
  // Not on the signed-in pages; back after sign-out.
  await signIn(doc, TOKEN);
  assert.equal(p.app.signedIn(), true);
  assert.ok(!visibleElements(doc.documentElement, 'section').some((s) => s.getAttribute('class') === 'notice'));
  buttonIn(doc.documentElement, EN['hdr.signout']).click();
  assert.ok(visibleElements(doc.documentElement, 'section').some((s) => s.getAttribute('class') === 'notice'));
  assertNoInjectedElements(doc);

  // None, or blank: no region.
  for (const none of [null, '', ' \n ', 42]) {
    const q = page(api({ config: { notice: none } }));
    await q.app.ready;
    assert.ok(!visibleElements(q.doc.documentElement, 'section').some((s) => s.getAttribute('class') === 'notice'),
      JSON.stringify(none));
  }
});

test('the previous access is shown as the first sign-in found it', async () => {
  const first = { ts: '2026-12-09T23:41:35Z', client_ip: '10.0.0.9' };
  const later = { ts: '2026-12-10T02:59:00Z', client_ip: '127.0.0.1' };
  let expire = false;
  const p = page(api({
    role: 'auditor',
    mfa: true,
    me: (n) => ({ id: 'sso:lee', previous_access: n <= 2 ? first : later }),
    answer: (url, init, state) => {
      if (expire && init.headers['X-Shield-OTP'] === undefined) {
        state.sessionOpen = false;
        expire = false;
        return { status: 401, body: { error: 'otp_required' } };
      }
      return null;
    }
  }));
  const { doc } = p;
  await p.app.ready;
  await signIn(doc, TOKEN);
  await signIn(doc, TOKEN, '123456');
  assert.equal(p.app.signedIn(), true);
  const prevOf = () => visibleElements(doc.documentElement, 'span').find((s) => s.getAttribute('class') === 'prev');
  let prev = prevOf();
  assert.ok(prev, 'shown in the header');
  assert.ok(prev.textContent.startsWith(EN['hdr.prev']), prev.textContent);
  assert.ok(prev.textContent.includes(EN['hdr.prev_ip'].replace('{ip}', '10.0.0.9')), prev.textContent);
  const t = visibleElements(prev, 'time')[0];
  assert.equal(t.getAttribute('datetime'), first.ts);
  assert.equal(t.getAttribute('title'), '2026-12-09 23:41:35 UTC', 'UTC on hover');
  assert.equal(t.textContent, require('../../assets/console/core.js').formatLocal(first.ts), 'local time');
  // The header clock redraws it: still the value of the sign-in.
  [...p.timers.values()].find((f) => f.ms === 15000)();
  assert.equal(prevOf().textContent, prev.textContent);
  // The second-factor session ends; a new code: still the first value.
  expire = true;
  buttonIn(nav(doc), EN['nav.events']).click();
  await settle();
  assert.equal(p.app.signedIn(), false);
  type(fieldIn(formLabelled(doc, EN['signin.title']), EN['signin.otp']), '123456');
  submit(formLabelled(doc, EN['signin.title']));
  await settle();
  assert.equal(p.app.signedIn(), true);
  prev = prevOf();
  assert.ok(prev.textContent.includes('10.0.0.9') && !prev.textContent.includes('127.0.0.1'), prev.textContent);
  // A new sign-in after sign-out takes the server's new value (the
  // sign-out ended the second-factor session: a code again).
  buttonIn(doc.documentElement, EN['hdr.signout']).click();
  await signIn(doc, TOKEN);
  assert.ok(alerts(doc).includes(EN['err.otp_required']));
  await signIn(doc, TOKEN, '123456');
  assert.ok(prevOf().textContent.includes('127.0.0.1'), prevOf().textContent);
  assertNoInjectedElements(doc);

  // None recorded since the restart (Korean too); an older server without
  // the field shows nothing; an unknown address.
  for (const [value, lang, want] of [
    [null, 'en', EN['hdr.prev_none']],
    [null, 'ko', KO['hdr.prev_none']],
    [{ ts: first.ts, client_ip: null }, 'en', EN['hdr.prev_ip_unknown']],
    [{ ts: 'not a time', client_ip: XSS }, 'en', null],
    [undefined, 'en', null]
  ]) {
    const q = page(api({ role: 'admin', language: lang, me: () => (value === undefined ? { previous_access: undefined } : { previous_access: value }) }));
    await q.app.ready;
    const form = formLabelled(q.doc, (lang === 'ko' ? KO : EN)['signin.title']);
    type(fieldIn(form, (lang === 'ko' ? KO : EN)['signin.token']), TOKEN);
    submit(form);
    await settle();
    assert.equal(q.app.signedIn(), true);
    const span = visibleElements(q.doc.documentElement, 'span').find((s) => s.getAttribute('class') === 'prev');
    if (want === null) assert.equal(span, undefined, JSON.stringify(value));
    else assert.ok(span && span.textContent.includes(want), JSON.stringify(value));
    assertNoInjectedElements(q.doc);
  }
});

test('a token refused while the page waits for a new code takes its previous access with it', async () => {
  let refuse = false;
  let expire = false;
  const p = page(api({
    role: 'operator',
    mfa: true,
    me: (n) => ({ previous_access: { ts: '2026-12-0' + Math.min(n, 9) + 'T00:00:00Z', client_ip: '10.0.0.' + n } }),
    answer: (url, init, state) => {
      if (refuse) {
        refuse = false;
        return { status: 401, body: { error: 'unauthorized' } };
      }
      if (expire && init.headers['X-Shield-OTP'] === undefined) {
        state.sessionOpen = false;
        expire = false;
        return { status: 401, body: { error: 'otp_required' } };
      }
      return null;
    }
  }));
  const { doc } = p;
  await p.app.ready;
  await signIn(doc, TOKEN);
  await signIn(doc, TOKEN, '123456');
  const prev = () => visibleElements(doc.documentElement, 'span').find((x) => x.getAttribute('class') === 'prev');
  assert.ok(prev().textContent.includes('10.0.0.1'), prev().textContent);
  // The session ends on the server, then the token is refused (revoked).
  expire = true;
  buttonIn(nav(doc), EN['nav.events']).click();
  await settle();
  assert.equal(p.app.signedIn(), false);
  refuse = true;
  type(fieldIn(formLabelled(doc, EN['signin.title']), EN['signin.otp']), '123456');
  submit(formLabelled(doc, EN['signin.title']));
  await settle();
  assert.deepEqual(alerts(doc), [EN['err.unauthorized']]);
  assert.equal(p.app.idle(), 'stopped', 'the token is gone');
  // The next sign-in shows what the server says now.
  await signIn(doc, TOKEN);
  await signIn(doc, TOKEN, '123456');
  assert.equal(p.app.signedIn(), true);
  assert.ok(prev().textContent.includes('10.0.0.2'), prev().textContent);
  assertNoSecretInPage(doc);
});

test('the server idle clock: session id and seconds since input on every request, input reported within 30 s', async () => {
  const MIN = 60000;
  let idleAnswer = false;
  const p = page(api({
    role: 'admin',
    config: { idle_minutes: 10 },
    answer: (url) => (idleAnswer && url.startsWith('/admin/') ? { status: 401, body: { error: 'console_idle' } } : null)
  }));
  const { doc, win, calls } = p;
  await p.app.ready;
  await signIn(doc, TOKEN);
  assert.equal(p.app.signedIn(), true);
  const apiCalls = () => calls.filter((c) => c.url.startsWith('/admin/'));
  const first = apiCalls();
  assert.ok(first.length >= 1);
  const sid = first[0].init.headers['X-Shield-Console-Session'];
  assert.match(sid, /^[0-9a-f]{32}$/);
  for (const c of first) {
    assert.equal(c.init.headers['X-Shield-Console-Session'], sid, c.url);
    assert.equal(c.init.headers['X-Shield-Console-Idle'], '0', c.url);
  }
  // The overview's refreshes report a growing idle time.
  p.advance(30000);
  p.tick();
  await settle();
  const refresh = apiCalls().slice(first.length);
  assert.ok(refresh.length >= 1, 'refreshed');
  for (const c of refresh) assert.equal(c.init.headers['X-Shield-Console-Idle'], '30', c.url);
  // Input with nothing sent for 30 s: one GET /admin/whoami reports it.
  const n = calls.length;
  win.dispatch('pointermove');
  p.advance(5000);
  [...p.timers.values()].find((f) => f.ms === 1000)();
  await settle();
  assert.equal(calls.length, n, 'within 30 s of the last request: nothing extra');
  p.advance(25000);
  [...p.timers.values()].find((f) => f.ms === 1000)();
  await settle();
  const beat = calls.slice(n).filter((c) => c.url === '/admin/whoami');
  assert.equal(beat.length, 1, 'one report');
  assert.equal(beat[0].init.headers['X-Shield-Console-Idle'], '30', 'the input 30 s ago');
  assert.equal(beat[0].init.headers['X-Shield-Console-Session'], sid);
  // Without new input: no further report.
  const m = calls.length;
  p.advance(31000);
  [...p.timers.values()].find((f) => f.ms === 1000)();
  await settle();
  assert.equal(calls.slice(m).filter((c) => c.url === '/admin/whoami').length, 0);
  // The server's clock ran out: signed out with the reason, token forgotten.
  idleAnswer = true;
  p.advance(MIN / 2);
  p.tick();
  await settle();
  assert.equal(p.app.signedIn(), false);
  assert.ok(alerts(doc).includes(EN['err.console_idle']), JSON.stringify(alerts(doc)));
  assertNoSecretInPage(doc);
  // A new sign-in uses a new session id.
  idleAnswer = false;
  const k = calls.length;
  await signIn(doc, TOKEN);
  assert.equal(p.app.signedIn(), true);
  const again = calls.slice(k).filter((c) => c.url.startsWith('/admin/'));
  assert.ok(again.length >= 1);
  assert.match(again[0].init.headers['X-Shield-Console-Session'], /^[0-9a-f]{32}$/);
  assert.notEqual(again[0].init.headers['X-Shield-Console-Session'], sid);
  // Sign-out sends the session id with the end of the session.
  buttonIn(doc.documentElement, EN['hdr.signout']).click();
  const ends = sessionEnds(calls);
  assert.equal(ends[ends.length - 1].init.headers['X-Shield-Console-Session'],
    again[0].init.headers['X-Shield-Console-Session']);
  assertRequestPolicy(calls);
});

test('without the idle sign-out no idle time is reported', async () => {
  const p = page(api({ role: 'admin', config: { idle_minutes: 0 } }));
  await p.app.ready;
  await signIn(p.doc, TOKEN);
  const c = p.calls.filter((x) => x.url.startsWith('/admin/'));
  assert.ok(c.length >= 1);
  for (const x of c) {
    assert.match(x.init.headers['X-Shield-Console-Session'], /^[0-9a-f]{32}$/);
    assert.equal(x.init.headers['X-Shield-Console-Idle'], undefined);
  }
});

test('report export: pages joined into one file, saved through a blob: link, every role', async () => {
  const pages = {
    csv: [
      { text: '\ufeffid,ts\r\n1,a\r\n2,b\r\n', headers: { 'X-Shield-Export-Rows': '2', 'X-Shield-Export-Next': 'c1' } },
      { text: '3,c\r\n', headers: { 'X-Shield-Export-Rows': '1' } }
    ],
    json: [
      { body: { items: [{ id: '1' }, { id: '2' }], next_cursor: 'c1' },
        headers: { 'X-Shield-Export-Rows': '2', 'X-Shield-Export-Next': 'c1' } },
      { body: { items: [{ id: '3', user_agent: XSS }], next_cursor: null }, headers: { 'X-Shield-Export-Rows': '1' } }
    ]
  };
  for (const role of ['auditor', 'admin']) {
    for (const fmt of ['csv', 'json']) {
      const seen = [];
      const p = page(api({
        role,
        answer: (url) => {
          if (!url.startsWith('/admin/export/')) return null;
          seen.push(url);
          const u = new URL(url, 'x:/');
          const ans = pages[fmt][u.searchParams.get('cursor') === 'c1' ? 1 : 0];
          return Object.assign({ status: 200 }, ans);
        }
      }));
      await p.app.ready;
      await signIn(p.doc, TOKEN);
      buttonIn(nav(p.doc), EN['nav.export']).click();
      assert.equal(p.app.view(), 'export');
      const main = p.doc.documentElement;
      const ds = fieldIn(main, EN['ex.dataset']);
      ds.value = 'audit';
      ds.dispatch('change');
      const f = fieldIn(main, EN['ex.format']);
      f.value = fmt;
      f.dispatch('change');
      buttonIn(main, EN['ex.run']).click();
      await settle();
      assert.equal(seen.length, 2, role + ' ' + fmt);
      assert.match(seen[0], /^\/admin\/export\/audit\?from=[^&]+&to=[^&]+&format=/);
      assert.ok(!seen[0].includes('cursor='));
      assert.ok(seen[1].endsWith('&cursor=c1'));
      assert.equal(p.doc.downloads.length, 1);
      const dl = p.doc.downloads[0];
      assert.match(dl.name, new RegExp('^shield-audit-\\d{8}T\\d{6}Z-\\d{8}T\\d{6}Z\\.' + fmt + '$'));
      assert.ok(dl.href.startsWith('blob:'));
      assert.ok(dl.attached, 'clicked while in the document');
      assert.deepEqual(p.revoked, [dl.href], 'revoked after the click');
      assert.equal(p.blobs.length, 1);
      const content = p.blobs[0].parts.join('');
      if (fmt === 'csv') {
        assert.equal(content, '\ufeffid,ts\r\n1,a\r\n2,b\r\n3,c\r\n');
        assert.equal(p.blobs[0].type, 'text/csv;charset=utf-8');
      } else {
        const doc = JSON.parse(content);
        assert.equal(doc.rows, 3);
        assert.equal(doc.truncated, false);
        assert.deepEqual(doc.items.map((i) => i.id), ['1', '2', '3']);
        assert.equal(p.blobs[0].type, 'application/json');
      }
      assert.ok(D.pageText(p.doc).includes(EN['ex.done'].replace('{rows}', '3').replace('{name}', dl.name)));
      assertNoSecretInPage(p.doc);
      assertRequestPolicy(p.calls);
    }
  }
});

test('report export errors are shown and nothing is saved', async () => {
  const p = page(api({
    role: 'auditor',
    answer: (url) => (url.startsWith('/admin/export/') ? { status: 400, body: { error: 'the range must not exceed 366 days' } } : null)
  }));
  await p.app.ready;
  await signIn(p.doc, TOKEN);
  buttonIn(nav(p.doc), EN['nav.export']).click();
  const main = p.doc.documentElement;
  // A custom range without a start: refused in the page.
  const range = fieldIn(main, EN['form.range']);
  range.value = 'custom';
  range.dispatch('change');
  buttonIn(main, EN['ex.run']).click();
  await settle();
  assert.ok(alerts(p.doc).includes(EN['ex.range_required']), JSON.stringify(alerts(p.doc)));
  range.value = '24h';
  range.dispatch('change');
  buttonIn(main, EN['ex.run']).click();
  await settle();
  assert.ok(alerts(p.doc).includes(EN['err.bad_request'].replace('{message}', 'the range must not exceed 366 days')),
    JSON.stringify(alerts(p.doc)));
  assert.equal(p.doc.downloads.length, 0);
  assert.equal(p.blobs.length, 0);
  assert.equal(p.app.signedIn(), true);
});

// ------------------------------------------------------------ token management

const NEW_SECRET = 'shield-auditor-' + 'NEWSECRETVALUE0123456789abcdefghij';

function tokensApi(extra) {
  const posts = [];
  let lists = 0;
  const list = () => ({
    admin: [
      { id: 'admin-1', role: 'admin', expires_at: null, expired: false, allowed_ips: [], mfa: false },
      { id: 'ci', role: 'auditor', expires_at: '2026-12-01T00:00:00Z', expired: true, allowed_ips: ['10.0.0.0/8'],
        mfa: false }
    ],
    api: [{ id: XSS2, models: ['*'], enabled: true, expires_at: null, expired: false, allowed_ips: [] }],
    base: 'b' + lists, you: 'admin-1', second_factor_required: true, changes_enabled: true, second_factor: true
  });
  const handler = api(Object.assign({
    role: 'admin',
    answer: (url, init) => {
      if (!url.startsWith('/admin/tokens')) return null;
      if (init.method === 'GET') {
        lists += 1;
        return { status: 200, body: list() };
      }
      const body = JSON.parse(init.body);
      posts.push({ url, body });
      if (body.dry_run) {
        return { status: 200, body: { dry_run: true, changed: true, diff: [' admin:', '+  - id: x', '+    sha256: <redacted>', '+' + XSS], diff_truncated: false, base: body.base } };
      }
      if (url.endsWith('/revoke')) return { status: 409, body: { error: 'config_changed', message: 'changed' } };
      if (url === '/admin/tokens') {
        return { status: 201, body: { kind: body.kind, id: body.id, secret: NEW_SECRET, diff: [], base: 'next' } };
      }
      return { status: 200, body: { dry_run: false, diff: [], base: 'next' } };
    }
  }, extra || {}));
  return { handler, posts, lists: () => lists };
}

test('token management: list, preview, create with the secret shown once, change, revoke', async () => {
  const t = tokensApi();
  const p = page(t.handler);
  await p.app.ready;
  await signIn(p.doc, TOKEN);
  buttonIn(nav(p.doc), EN['nav.tokens']).click();
  await settle();
  assert.equal(p.app.view(), 'tokens');
  const root = p.doc.documentElement;
  let text = D.pageText(p.doc);
  assert.ok(text.includes(EN['tk.you']), 'the token in use is marked');
  assert.ok(text.includes(XSS2), 'ids are text');
  assert.ok(text.includes(EN['tk.expired']));
  // The token in use has no buttons; the other two have both.
  assert.equal(visibleElements(root, 'button').filter((b) => b.textContent === EN['tk.edit']).length, 2);
  assert.equal(visibleElements(root, 'button').filter((b) => b.textContent === EN['tk.revoke']).length, 2);

  // A bad id is refused in the page.
  let form = formLabelled(p.doc, EN['tk.create']);
  type(fieldIn(form, EN['tk.id']), 'bad id');
  submit(form);
  await settle();
  assert.ok(alerts(p.doc).includes(EN['tk.id_invalid']), JSON.stringify(alerts(p.doc)));
  assert.equal(t.posts.length, 0);

  // Create: preview first, then the change; the secret is shown once.
  form = formLabelled(p.doc, EN['tk.create']);
  type(fieldIn(form, EN['tk.id']), 'new-bot');
  type(fieldIn(form, EN['tk.networks']), '10.0.0.0/8, 203.0.113.7');
  submit(form);
  await settle();
  assert.deepEqual(t.posts[0], { url: '/admin/tokens', body: { dry_run: true, base: 'b1',
    allowed_ips: ['10.0.0.0/8', '203.0.113.7'], role: 'auditor', kind: 'admin', id: 'new-bot' } });
  text = D.pageText(p.doc);
  assert.ok(text.includes('+    sha256: <redacted>') && text.includes(XSS), 'the preview is text');
  buttonIn(root, EN['tk.run_create']).click();
  await settle();
  assert.deepEqual(t.posts[1].body, { base: 'b1', allowed_ips: ['10.0.0.0/8', '203.0.113.7'], role: 'auditor',
    kind: 'admin', id: 'new-bot' });
  assert.ok(D.pageText(p.doc).includes(NEW_SECRET));
  assert.ok(D.pageText(p.doc).includes(EN['tk.secret_once']));
  assert.equal(t.lists(), 2, 'the list is loaded again');
  buttonIn(root, EN['tk.secret_done']).click();
  assert.ok(!D.pageText(p.doc).includes(NEW_SECRET), 'gone once closed');

  // Change the API key: disabled, expiry removed.
  const editButtons = visibleElements(root, 'button').filter((b) => b.textContent === EN['tk.edit']);
  editButtons[1].click();
  form = formLabelled(p.doc, EN['tk.change']);
  const enabled = visibleElements(form, 'input').find((i) => i.getAttribute('type') === 'checkbox');
  enabled.checked = false;
  enabled.dispatch('change');
  const exp = fieldIn(form, EN['tk.expires']);
  exp.value = 'never';
  exp.dispatch('change');
  submit(form);
  await settle();
  assert.equal(t.posts[2].url, '/admin/tokens/api/' + encodeURIComponent(XSS2));
  assert.deepEqual(t.posts[2].body, { dry_run: true, base: 'b2', allowed_ips: [], expires_at: null, enabled: false });
  buttonIn(root, EN['tk.run_edit']).click();
  await settle();
  assert.equal(t.posts[3].body.dry_run, undefined);
  assert.equal(t.lists(), 3);

  // Revoke: preview at once, confirmed; the file changed meanwhile.
  visibleElements(root, 'button').filter((b) => b.textContent === EN['tk.revoke'])[0].click();
  await settle();
  assert.deepEqual(t.posts[4], { url: '/admin/tokens/admin/ci/revoke', body: { dry_run: true, base: 'b3' } });
  assert.ok(D.pageText(p.doc).includes(EN['tk.revoke_warn']));
  buttonIn(root, EN['tk.run_revoke']).click();
  await settle();
  assert.ok(alerts(p.doc).includes(EN['err.config_changed']), JSON.stringify(alerts(p.doc)));
  assert.equal(t.lists(), 4, 'loaded again after the conflict');
  assert.equal(p.app.signedIn(), true);
  assertNoInjectedElements(p.doc);
  assertRequestPolicy(p.calls);
});

test('token management needs the admin role and, when configured, a second factor', async () => {
  for (const role of ['operator', 'auditor']) {
    const p = page(tokensApi({ role }).handler);
    await p.app.ready;
    await signIn(p.doc, TOKEN);
    assert.ok(!navLabels(p.doc).includes(EN['nav.tokens']), role);
  }
  const p = page(tokensApi({
    answer: (url) => (url === '/admin/tokens' ? { status: 403, body: { error: 'forbidden', reason: 'second_factor_required' } } : null)
  }).handler);
  await p.app.ready;
  await signIn(p.doc, TOKEN);
  buttonIn(nav(p.doc), EN['nav.tokens']).click();
  await settle();
  assert.ok(alerts(p.doc).includes(EN['err.second_factor_required']), JSON.stringify(alerts(p.doc)));
  assert.equal(p.app.signedIn(), true);
});

test('token and configuration changes are read only when off or without a second factor', async () => {
  for (const [extra, key] of [[{ changes_enabled: false, second_factor: true }, 'tk.changes_off'],
    [{ changes_enabled: true, second_factor: false }, 'tk.needs_factor'], [{}, 'tk.changes_off']]) {
    const lists = () => Object.assign({
      admin: [{ id: 'admin-1', role: 'admin', expires_at: null, expired: false, allowed_ips: [], mfa: false },
        { id: 'ci', role: 'auditor', expires_at: null, expired: false, allowed_ips: [], mfa: false }],
      api: [], base: 'b', you: 'admin-1'
    }, extra);
    const config = () => Object.assign({ base: 'c', settings: { upstream: 'http://10.0.0.5:11434', input: 'block',
      output: 'mask', mode: 'enforce', allow: [], alerts: [] }, editable: [] }, extra);
    const p = page(api({
      role: 'admin',
      answer: (url, init) => {
        if (init.method !== 'GET') return { status: 500, body: {} };
        if (url === '/admin/tokens') return { status: 200, body: lists() };
        if (url === '/admin/config') return { status: 200, body: config() };
        return null;
      }
    }));
    await p.app.ready;
    await signIn(p.doc, TOKEN);
    buttonIn(nav(p.doc), EN['nav.tokens']).click();
    await settle();
    const root = p.doc.documentElement;
    assert.ok(D.pageText(p.doc).includes(EN[key]), key);
    assert.equal(visibleElements(root, 'button').filter((b) => b.textContent === EN['tk.edit']).length, 0);
    assert.equal(visibleElements(root, 'button').filter((b) => b.textContent === EN['tk.revoke']).length, 0);
    assert.ok(!visibleElements(root, 'form').some((f) => f.getAttribute('aria-label') === EN['tk.create']));
    buttonIn(nav(p.doc), EN['nav.config']).click();
    await settle();
    assert.ok(D.pageText(p.doc).includes(EN[key]), key);
    assert.ok(!visibleElements(root, 'form').some((f) => f.getAttribute('aria-label') === EN['cf.change']));
  }
});

// ------------------------------------------------------------ configuration editing

test('configuration editing: current values, one setting previewed, confirmed, reloaded', async () => {
  const posts = [];
  let gets = 0;
  const settings = { upstream: 'http://10.0.0.5:11434', input: 'block', output: 'mask', mode: 'enforce',
    allow: ['10.0.0.0/8'], alerts: [{ index: 0, url: 'https://hooks.example.com/...', min_severity: 'high', format: 'slack',
      signed: false }, { index: 1, url: XSS, min_severity: null, format: 'json', signed: true }] };
  const p = page(api({
    role: 'admin',
    answer: (url, init) => {
      if (url !== '/admin/config') return null;
      if (init.method === 'GET') {
        gets += 1;
        return { status: 200, body: { base: 'c' + gets, settings, editable: [], changes_enabled: true, second_factor: true } };
      }
      const body = JSON.parse(init.body);
      posts.push(body);
      if (body.dry_run) {
        return { status: 200, body: { dry_run: true, diff: ['-mode: enforce', '+mode: shadow'], notes: ['mode set to shadow'],
          base: body.base } };
      }
      if (body.setting === 'upstream') return { status: 422, body: { error: 'invalid', message: 'not an http(s) URL' } };
      return { status: 200, body: { dry_run: false, diff: [], notes: ['mode set to shadow', XSS], base: 'n',
        reload: { outcome: 'applied' } } };
    }
  }));
  await p.app.ready;
  await signIn(p.doc, TOKEN);
  buttonIn(nav(p.doc), EN['nav.config']).click();
  await settle();
  assert.equal(p.app.view(), 'config');
  const root = p.doc.documentElement;
  let text = D.pageText(p.doc);
  assert.ok(text.includes('http://10.0.0.5:11434') && text.includes('10.0.0.0/8') && text.includes(XSS));

  let form = formLabelled(p.doc, EN['cf.change']);
  const setting = fieldIn(form, EN['cf.setting']);
  setting.value = 'mode';
  setting.dispatch('change');
  form = formLabelled(p.doc, EN['cf.change']);
  const value = fieldIn(form, EN['cf.value']);
  assert.equal(value.value, 'enforce', 'starts at the current value');
  value.value = 'shadow';
  value.dispatch('change');
  submit(form);
  await settle();
  assert.deepEqual(posts[0], { dry_run: true, setting: 'mode', base: 'c1', value: 'shadow' });
  text = D.pageText(p.doc);
  assert.ok(text.includes('+mode: shadow') && text.includes(EN['cf.shadow_warn']));
  buttonIn(root, EN['cf.run']).click();
  await settle();
  assert.deepEqual(posts[1], { setting: 'mode', base: 'c1', value: 'shadow' });
  assert.equal(gets, 2, 'loaded again');
  assert.ok(D.pageText(p.doc).includes('mode set to shadow'));

  // An alert target is removed by its position; the server's refusal is shown.
  form = formLabelled(p.doc, EN['cf.change']);
  const s2 = fieldIn(form, EN['cf.setting']);
  s2.value = 'alert_remove';
  s2.dispatch('change');
  form = formLabelled(p.doc, EN['cf.change']);
  const which = fieldIn(form, EN['cf.value']);
  which.value = '1';
  which.dispatch('change');
  submit(form);
  await settle();
  assert.deepEqual(posts[2], { dry_run: true, setting: 'alert_remove', base: 'c2', index: 1 });
  buttonIn(root, EN['common.back']).click();
  form = formLabelled(p.doc, EN['cf.change']);
  const s3 = fieldIn(form, EN['cf.setting']);
  s3.value = 'upstream';
  s3.dispatch('change');
  form = formLabelled(p.doc, EN['cf.change']);
  type(fieldIn(form, EN['cf.value']), 'ftp://x');
  submit(form);
  await settle();
  buttonIn(root, EN['cf.run']).click();
  await settle();
  assert.ok(alerts(p.doc).includes(EN['err.rejected'].replace('{message}', 'not an http(s) URL')),
    JSON.stringify(alerts(p.doc)));
  assertNoInjectedElements(p.doc);
  assertRequestPolicy(p.calls);
});

'use strict';
// Unit tests of the console's logic without the DOM (core.js).

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const Core = require('../../assets/console/core.js');

const RBAC = path.join(__dirname, '..', '..', 'src', 'rbac.rs');

/** `PERMISSIONS` of rbac.rs: [method, route, role]. */
function permissionTable() {
  const src = fs.readFileSync(RBAC, 'utf8');
  const body = src.slice(src.indexOf('pub const PERMISSIONS'), src.indexOf('];', src.indexOf('pub const PERMISSIONS')));
  const rows = [];
  const re = /\(\s*"([A-Z]+)",\s*"([^"]+)",\s*AdminRole::(\w+),?\s*\)/g;
  let m;
  while ((m = re.exec(body)) !== null) rows.push([m[1], m[2], m[3].toLowerCase()]);
  assert.ok(rows.length > 20, 'parsed the permission table');
  return rows;
}

const RANK = { auditor: 0, operator: 1, admin: 2 };

/** What `GET /admin/whoami` answers for `role` (as rbac::permissions_of). */
function whoami(role) {
  return {
    id: role + '-token',
    role,
    expires_at: null,
    permissions: permissionTable().filter((r) => RANK[role] >= RANK[r[2]]).map((r) => r[0] + ' ' + r[1])
  };
}

test('every action names a route of the permission table', () => {
  const known = new Set(permissionTable().map((r) => r[0] + ' ' + r[1]));
  for (const [name, perm] of Object.entries(Core.ACTIONS)) {
    assert.ok(known.has(perm), name + ': ' + perm + ' is not in rbac::PERMISSIONS');
  }
});

test('permissions decide the views and buttons', () => {
  const auditor = Core.capabilities(whoami('auditor'));
  assert.deepEqual(auditor.views, ['overview', 'events', 'requests', 'blocks', 'audit', 'export']);
  assert.equal(auditor.can.blockCreate, false);
  assert.equal(auditor.can.blockRelease, false);
  assert.equal(auditor.can.reload, false);
  assert.equal(auditor.can.eventRaw, false);
  assert.equal(auditor.can.verify, true);
  // The kill switch: everybody sees it, operators engage and release.
  assert.equal(auditor.can.halts, true);
  assert.equal(auditor.can.haltEngage || auditor.can.haltRelease, false);

  const operator = Core.capabilities(whoami('operator'));
  assert.deepEqual(operator.views, ['overview', 'events', 'requests', 'blocks', 'audit', 'export', 'reload']);
  assert.equal(operator.can.blockCreate, true);
  assert.equal(operator.can.blockRelease, true);
  assert.equal(operator.can.blockForgive, true);
  assert.equal(operator.can.eventRaw, false);
  assert.equal(operator.can.halts && operator.can.haltEngage && operator.can.haltRelease, true);

  const admin = Core.capabilities(whoami('admin'));
  assert.deepEqual(admin.views, ['overview', 'events', 'requests', 'blocks', 'audit', 'export', 'tokens', 'config',
    'reload']);
  assert.equal(operator.can.configGet || operator.can.configSet, false);
  assert.equal(admin.can.eventRaw, true);
  assert.equal(operator.can.tokensList || operator.can.tokenCreate || operator.can.tokenRevoke, false);
  assert.equal(admin.can.tokenCreate && admin.can.tokenUpdate && admin.can.tokenRevoke, true);

  // The raw request needs the admin role on top of the permission.
  const odd = Core.capabilities({ role: 'operator', permissions: ['GET /admin/events/{id}/raw'] });
  assert.equal(odd.can.eventRaw, false);

  // Nothing known: nothing shown.
  for (const me of [null, {}, { permissions: 'GET /admin/status' }, { permissions: [1, null, {}] }]) {
    const c = Core.capabilities(me);
    assert.deepEqual(c.views, []);
    assert.ok(Object.values(c.can).every((v) => v === false));
  }
  // A view shows with any of its permissions.
  assert.deepEqual(Core.capabilities({ permissions: ['GET /admin/stats'] }).views, ['overview']);
  assert.deepEqual(Core.capabilities({ permissions: ['GET /admin/audit/verify'] }).views, ['audit']);
});

test('query strings', () => {
  assert.equal(Core.buildQuery({}), '');
  assert.equal(Core.buildQuery(undefined), '');
  assert.equal(Core.buildQuery({ a: '', b: '  ', c: null, d: undefined, e: NaN, f: {} }), '');
  assert.equal(Core.buildQuery({ limit: 50, from: '2026-12-10T03:00:00Z' }), '?limit=50&from=2026-12-10T03%3A00%3A00Z');
  assert.equal(Core.buildQuery({ ip: ' 10.0.0.7 ', key_id: 'a b&c=d' }), '?ip=10.0.0.7&key_id=a%20b%26c%3Dd');
  assert.equal(Core.buildQuery({ rule_id: 'ko.무시', active: true }), '?rule_id=ko.%EB%AC%B4%EC%8B%9C&active=true');
  assert.equal(Core.buildQuery({ 'we ird': 'x' }), '?we%20ird=x');
});

test('path segments refuse dot segments', () => {
  assert.equal(Core.pathSegment('evt_01'), 'evt_01');
  assert.equal(Core.pathSegment('ip:10.0.0.7'), 'ip%3A10.0.0.7');
  assert.equal(Core.pathSegment('key:a/b?c#d'), 'key%3Aa%2Fb%3Fc%23d');
  assert.equal(Core.pathSegment('user:..'), 'user%3A..');
  for (const bad of ['', '.', '..']) assert.throws(() => Core.pathSegment(bad));
});

test('times are shown in local time with UTC available', () => {
  const iso = '2026-12-10T03:41:35Z';
  assert.equal(Core.formatLocal(iso, 540), '2026-12-10 12:41:35');
  assert.equal(Core.formatLocal(iso, 0), '2026-12-10 03:41:35');
  assert.equal(Core.formatLocal(iso, -300), '2026-12-09 22:41:35');
  assert.equal(Core.formatLocal('2026-12-10T12:41:35.123+09:00', 540), '2026-12-10 12:41:35');
  assert.equal(Core.formatUtc(iso), '2026-12-10 03:41:35 UTC');
  assert.equal(Core.formatLocal('not a time', 540), 'not a time');
  assert.equal(Core.formatLocal(null, 540), '');
  assert.equal(Core.formatUtc(''), '');
  assert.equal(Core.offsetLabel(540), 'UTC+09:00');
  assert.equal(Core.offsetLabel(-270), 'UTC-04:30');
  assert.equal(Core.offsetLabel(0), 'UTC+00:00');
  assert.equal(Core.toIso(Date.UTC(2026, 11, 10, 3, 4, 5, 678)), '2026-12-10T03:04:05Z');
  // The browser's own zone by default.
  const ms = Date.parse(iso);
  assert.equal(Core.formatLocal(iso), Core.formatLocal(iso, -new Date(ms).getTimezoneOffset()));
});

test('datetime-local values and time ranges', () => {
  assert.equal(Core.localInputToIso('2026-12-10T12:00', 540), '2026-12-10T03:00:00Z');
  assert.equal(Core.localInputToIso('2026-12-10T12:00:30', 540), '2026-12-10T03:00:30Z');
  assert.equal(Core.localInputToIso('2026-12-10T00:30', 540), '2026-12-09T15:30:00Z');
  for (const bad of ['', '2026-12-10', '2026-13-10T00:00', '2026-12-10T24:00', 'x']) {
    assert.equal(Core.localInputToIso(bad, 540), null, bad);
  }
  const now = Date.UTC(2026, 11, 10, 12, 0, 0);
  assert.deepEqual(Core.rangeQuery('1h', null, now), { from: '2026-12-10T11:00:00Z' });
  assert.deepEqual(Core.rangeQuery('24h', null, now), { from: '2026-12-09T12:00:00Z' });
  assert.deepEqual(Core.rangeQuery('7d', null, now), { from: '2026-12-03T12:00:00Z' });
  assert.deepEqual(Core.rangeQuery('all', null, now), {});
  assert.deepEqual(Core.rangeQuery('custom', { from: '2026-12-01T09:00', to: '' }, now, 540),
    { from: '2026-12-01T00:00:00Z' });
  assert.deepEqual(Core.rangeQuery('custom', { from: '2026-12-01T09:00', to: '2026-12-02T09:00' }, now, 540),
    { from: '2026-12-01T00:00:00Z', to: '2026-12-02T00:00:00Z' });
  assert.deepEqual(Core.rangeQuery('custom', { from: '2026-12-02T09:00', to: '2026-12-01T09:00' }, now, 540),
    { error: 'form.range_invalid' });
  assert.deepEqual(Core.rangeQuery('custom', { from: 'garbage' }, now, 540), { error: 'form.range_invalid' });
  assert.deepEqual(Core.rangeQuery('toString', null, now), {}, 'no prototype keys');
});

test('durations, relative times', () => {
  assert.equal(Core.humanSecs(40), '40s');
  assert.equal(Core.humanSecs(300), '5m');
  assert.equal(Core.humanSecs(7200), '2h');
  assert.equal(Core.humanSecs(23 * 3600 + 59 * 60), '23h59m');
  assert.equal(Core.humanSecs(86400), '1d');
  assert.equal(Core.humanSecs(86400 + 2 * 3600 + 5), '1d2h');
  assert.equal(Core.humanSecs(-5), '0s');
  assert.equal(Core.secondsUntil('2026-12-10T12:01:00Z', Date.UTC(2026, 11, 10, 12)), 60);
  assert.equal(Core.secondsUntil('2026-12-10T11:59:00Z', Date.UTC(2026, 11, 10, 12)), -60);
  assert.ok(Number.isNaN(Core.secondsUntil(null, 0)));

  // The `shield block --for` syntax.
  const ok = { '90s': 90, '30m': 1800, '24h': 86400, '7d': 604800, '2w': 1209600, '1h30m': 5400, '3600': 3600 };
  for (const [s, n] of Object.entries(ok)) assert.equal(Core.parseDuration(s), n, s);
  assert.equal(Core.parseDuration(' 12h '), 43200);
  for (const bad of ['', '0', '0s', 'h', '1x', '1h 30m', '-5m', '1.5h', 'm30', '3651d', '99999999999999999999']) {
    assert.equal(Core.parseDuration(bad), null, bad);
  }
  assert.equal(Core.parseDuration('3650d'), Core.MAX_BLOCK_SECS);
});

test('block targets', () => {
  assert.equal(Core.normalizeTarget('ip:10.0.0.7'), 'ip:10.0.0.7');
  assert.equal(Core.normalizeTarget(' key:billing-app '), 'key:billing-app');
  assert.equal(Core.normalizeTarget('user:kim@corp'), 'user:kim@corp');
  assert.equal(Core.normalizeTarget('10.0.0.7'), 'ip:10.0.0.7');
  assert.equal(Core.normalizeTarget('2001:db8::1'), 'ip:2001:db8::1');
  assert.equal(Core.normalizeTarget('[2001:db8::1]'), 'ip:2001:db8::1');
  assert.equal(Core.normalizeTarget('::ffff:10.0.0.7'), 'ip:::ffff:10.0.0.7');
  for (const bad of ['', 'kim', 'host:x', 'key:', 'ip: 1', '300.1.1.1', '10.0.0', 'a:b', '1:::2']) {
    assert.equal(Core.normalizeTarget(bad), null, bad);
  }
  // Kill switch targets: the whole service, or a block target.
  assert.equal(Core.normalizeHaltTarget(' global '), 'global');
  assert.equal(Core.normalizeHaltTarget('10.0.0.7'), 'ip:10.0.0.7');
  assert.equal(Core.normalizeHaltTarget('key:billing-app'), 'key:billing-app');
  for (const bad of ['', 'Global', 'global:x', 'all', 'kim']) {
    assert.equal(Core.normalizeHaltTarget(bad), null, bad);
  }
  assert.equal(Core.normalizeTarget('global'), null, 'never a block target');
});

test('notes, tokens and codes', () => {
  assert.deepEqual(Core.checkNote('  ticket 42 '), { ok: true, value: 'ticket 42' });
  assert.deepEqual(Core.checkNote('   '), { ok: false, key: 'form.note_required' });
  assert.deepEqual(Core.checkNote(undefined), { ok: false, key: 'form.note_required' });
  assert.equal(Core.checkNote('가'.repeat(500)).ok, true, '500 Korean characters');
  assert.deepEqual(Core.checkNote('가'.repeat(501)), { ok: false, key: 'form.note_too_long' });
  assert.equal(Core.checkNote('\u{1F600}'.repeat(500)).ok, true, 'characters, not UTF-16 units');

  assert.deepEqual(Core.checkToken('  abc123  '), { ok: true, value: 'abc123' });
  assert.deepEqual(Core.checkToken(''), { ok: false, key: 'err.token_missing' });
  assert.deepEqual(Core.checkToken('ab c'), { ok: false, key: 'err.token_format' });
  assert.deepEqual(Core.checkToken('토큰'), { ok: false, key: 'err.token_format' });
  assert.deepEqual(Core.checkToken('a\nb'), { ok: false, key: 'err.token_format' });
  assert.equal(Core.checkToken('eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJraW0ifQ.c2ln').ok, true, 'a JWT');

  assert.deepEqual(Core.checkOtp('123456'), { ok: true, value: '123456' });
  assert.deepEqual(Core.checkOtp(' 123 456 '), { ok: true, value: '123456' });
  for (const bad of ['', '12345', '1234567', 'abcdef', '12345a']) {
    assert.deepEqual(Core.checkOtp(bad), { ok: false, key: 'err.otp_format' }, bad);
  }
});

test('display text is cleaned of hiding and reordering characters', () => {
  assert.equal(Core.display(null), '-');
  assert.equal(Core.display(undefined), '-');
  assert.equal(Core.display(''), '-');
  assert.equal(Core.display(0), '0');
  assert.equal(Core.display(false), 'false');
  assert.equal(Core.display({ a: 1 }), '{"a":1}');
  assert.equal(Core.display('<img src=x onerror=alert(1)>'), '<img src=x onerror=alert(1)>');
  assert.equal(Core.clean('a\u202Eb\u2066c\u200Bd\uFEFFe\u0007f'), 'a b c d e f');
  assert.equal(Core.clean('line1\nline2\tx\r'), 'line1 line2 x ');
  assert.equal(Core.clean('line1\nline2\tx', true), 'line1\nline2\tx');
  assert.equal(Core.clean('a\u2028b', true), 'a b');
  assert.equal(Core.truncate('abcdef', 4), 'abc\u2026');
  assert.equal(Core.truncate('가나다', 3), '가나다');
});

test('translation with placeholders', () => {
  const dict = { en: { a: 'Hello {name}, {name}! {missing}' }, ko: { a: '안녕 {name}' } };
  assert.equal(Core.translate(dict, 'en', 'a', { name: 'kim' }), 'Hello kim, kim! {missing}');
  assert.equal(Core.translate(dict, 'ko', 'a', { name: '<b>' }), '안녕 <b>');
  assert.equal(Core.translate(dict, 'fr', 'a', { name: 'x' }), 'Hello x, x! {missing}');
  assert.equal(Core.translate(dict, 'en', 'nope'), 'nope');
  assert.equal(Core.translate(dict, 'en', 'toString'), 'toString');
});

test('error messages', () => {
  const E = (status, body, retry) => new Core.ApiError(status, body, retry);
  const cases = [
    [E(0), 'err.network', false, false],
    [undefined, 'err.network', false, false],
    [E(401, { error: 'unauthorized' }), 'err.unauthorized', true, false],
    [E(401, null), 'err.unauthorized', true, false],
    [E(401, { error: 'otp_required' }), 'err.otp_required', true, true],
    [E(401, { error: 'otp_invalid' }), 'err.otp_invalid', true, true],
    // The secret file is unusable on the server: nothing to type in.
    [E(401, { error: 'otp_unavailable' }), 'err.otp_unavailable', true, false],
    [E(401, { error: 'something_new' }), 'err.unauthorized', true, false],
    [E(403, { error: 'forbidden', reason: 'insufficient_role', required_role: 'operator', role: 'auditor' }),
      'err.insufficient_role', false, false],
    [E(403, { error: 'forbidden', reason: 'token_ip_not_allowed' }), 'err.token_ip_not_allowed', false, false],
    [E(403, { error: 'forbidden', reason: 'ip_not_allowed' }), 'err.ip_not_allowed', false, false],
    [E(403, { error: 'forbidden', reason: 'browser_request' }), 'err.browser_request', false, false],
    [E(403, { error: 'forbidden', reason: 'host_not_allowed' }), 'err.host_not_allowed', false, false],
    [E(403, { error: 'forbidden', reason: 'something_new' }), 'err.forbidden', false, false],
    [E(403, { error: 'forbidden', reason: 'toString' }), 'err.forbidden', false, false],
    [E(404, { error: 'not found' }), 'err.not_found', false, false],
    [E(400, { error: 'duration_secs must be > 0' }), 'err.bad_request', false, false],
    [E(422, { outcome: 'rejected', error: 'bad yaml' }), 'err.rejected', false, false],
    [E(429, { error: 'too many failed authentication attempts' }, '42'), 'err.locked', false, false],
    // Too many wrong codes for the token: the token stays, a code is asked
    // for again.
    [E(429, { error: 'too many failed authentication attempts', reason: 'otp_locked' }, '42'),
      'err.otp_locked', false, true],
    [E(429, { error: 'a verification is already running' }, '60'), 'err.busy', false, false],
    [E(503, { error: 'auto-block is not running' }), 'err.unavailable', false, false],
    [E(500, { error: 'internal error' }), 'err.http', false, false]
  ];
  for (const [err, key, signOut, needOtp] of cases) {
    const d = Core.describeError(err);
    assert.equal(d.key, key, JSON.stringify(err));
    assert.equal(d.signOut, signOut, key);
    assert.equal(d.needOtp, needOtp, key);
  }
  const role = Core.describeError(E(403, { reason: 'insufficient_role', required_role: 'operator', role: 'auditor' }));
  assert.deepEqual(role.params, { role: 'auditor', required: 'operator' });
  assert.equal(Core.describeError(E(429, { error: 'too many failed authentication attempts' }, '42')).params.seconds, 42);
  assert.equal(Core.describeError(E(429, { error: 'too many failed authentication attempts' })).params.seconds, 60);
  assert.equal(Core.describeError(E(400, { error: 'bad target' })).params.message, 'bad target');
});

function fakeFetch(answer) {
  const calls = [];
  const f = async (url, init) => {
    calls.push({ url, init });
    const a = typeof answer === 'function' ? answer(url, init) : answer;
    if (a instanceof Error) throw a;
    return {
      ok: a.status >= 200 && a.status < 300,
      status: a.status,
      headers: { get: (n) => (a.headers || {})[n] || null },
      text: async () => (a.body === undefined ? '' : typeof a.body === 'string' ? a.body : JSON.stringify(a.body))
    };
  };
  f.calls = calls;
  return f;
}

test('API requests carry the token, the console header and no ambient credentials', async () => {
  const f = fakeFetch({ status: 200, body: { items: [] } });
  let cred = { token: 'tok-1', otp: '123456' };
  const c = Core.createClient(f, () => cred);
  const r = await c.get('/admin/events', { limit: 50, ip: '', from: '2026-12-10T00:00:00Z' });
  assert.deepEqual(r, { status: 200, data: { items: [] } });
  const first = f.calls[0];
  assert.equal(first.url, '/admin/events?limit=50&from=2026-12-10T00%3A00%3A00Z');
  assert.deepEqual(first.init, {
    method: 'GET',
    headers: {
      'Accept': 'application/json',
      'Authorization': 'Bearer tok-1',
      'X-Shield-Console': '1',
      'X-Shield-OTP': '123456'
    },
    cache: 'no-store',
    credentials: 'omit',
    mode: 'same-origin',
    referrerPolicy: 'no-referrer',
    redirect: 'error'
  });
  cred = { token: 'tok-1', otp: null };
  await c.post('/admin/blocks/ip%3A10.0.0.7/release', { note: 'ticket 1' });
  const second = f.calls[1];
  assert.equal(second.init.method, 'POST');
  assert.equal(second.init.body, '{"note":"ticket 1"}');
  assert.equal(second.init.headers['Content-Type'], 'application/json');
  assert.equal(second.init.headers['X-Shield-OTP'], undefined, 'the code is sent only while needed');
  assert.equal(second.init.credentials, 'omit');
  await c.post('/admin/reload');
  assert.equal(f.calls[2].init.body, '{}');
});

test('API errors', async () => {
  const c = (answer, cred) => Core.createClient(fakeFetch(answer), () => cred || { token: 't' });
  await assert.rejects(c({ status: 401, body: { error: 'otp_required' } }).get('/admin/whoami'),
    (e) => e instanceof Core.ApiError && e.status === 401 && e.body.error === 'otp_required');
  await assert.rejects(c({ status: 429, body: { error: 'x' }, headers: { 'Retry-After': '30' } }).get('/admin/x'),
    (e) => e.status === 429 && e.retryAfter === '30');
  await assert.rejects(c({ status: 502, body: '<html>proxy error</html>' }).get('/admin/x'),
    (e) => e.status === 502 && e.body === null);
  await assert.rejects(c(new TypeError('Failed to fetch')).get('/admin/x'), (e) => e.status === 0);
  // No token: nothing is sent.
  const f = fakeFetch({ status: 200, body: {} });
  await assert.rejects(Core.createClient(f, () => ({ token: null })).get('/admin/status'), (e) => e.status === 401);
  assert.equal(f.calls.length, 0);
});

test('config.json is fetched without a token', async () => {
  const f = fakeFetch({ status: 200, body: { language: 'ko', version: '0.2.0', node: null } });
  const r = await Core.fetchConfig(f);
  assert.equal(r.data.language, 'ko');
  assert.equal(f.calls[0].url, '/console/config.json');
  assert.equal(f.calls[0].init.headers.Authorization, undefined);
  assert.equal(f.calls[0].init.headers['X-Shield-Console'], '1');
  assert.equal(f.calls[0].init.credentials, 'omit');
  assert.equal(f.calls[0].init.mode, 'same-origin');
});

// ------------------------------------------------------------ idle clock, sign-out, notice

test('the idle clock: warning a minute before, input resets, the limit passed while away is final', () => {
  const MIN = 60000;
  const t0 = 1_000_000;
  const idle = Core.createIdle(10 * MIN, t0);
  assert.equal(idle.warnMs, MIN);
  assert.deepEqual(idle.state(t0), { phase: 'active', remainingMs: 10 * MIN });
  assert.equal(idle.state(t0 + 9 * MIN - 1).phase, 'active');
  assert.deepEqual(idle.state(t0 + 9 * MIN), { phase: 'warn', remainingMs: MIN });
  assert.equal(idle.state(t0 + 10 * MIN - 1).phase, 'warn');
  assert.equal(idle.state(t0 + 10 * MIN).phase, 'expired');
  // Looking at the clock (ticks, refreshes) does not move it.
  for (let i = 0; i < 100; i++) idle.state(t0 + i * 1000);
  assert.equal(idle.state(t0 + 10 * MIN).phase, 'expired');

  // Input moves it (at most once a second).
  const b = Core.createIdle(10 * MIN, t0);
  const t1 = t0 + 9 * MIN + 30000;
  assert.equal(b.state(t1).phase, 'warn');
  assert.equal(b.input(t1), 'active', 'input during the warning');
  assert.equal(b.state(t1 + 9 * MIN - 1).phase, 'active');
  assert.equal(b.input(t1 + 500), 'active');
  assert.equal(b.state(t1 + 10 * MIN).phase, 'expired', 'the input 0.5 s later did not move it');
  assert.equal(b.input(t1 + 10 * MIN + 5000), 'expired', 'already over (asleep): input does not save it');
  assert.equal(b.state(t1 + 10 * MIN + 5001).phase, 'expired', 'still over');

  // A short limit warns at half of it; 0 (or nonsense) is off.
  const c = Core.createIdle(MIN, t0);
  assert.equal(c.warnMs, 30000);
  assert.equal(c.state(t0 + 29999).phase, 'active');
  assert.equal(c.state(t0 + 30000).phase, 'warn');
  for (const off of [0, -5, NaN, undefined]) {
    const o = Core.createIdle(off, t0);
    assert.equal(o.state(t0 + 1e12).phase, 'off');
    assert.equal(o.input(t0 + 1e12), 'off');
  }
  // A clock set back starts the count again from the new time.
  const d = Core.createIdle(10 * MIN, t0);
  assert.equal(d.state(t0 - 60 * MIN).phase, 'active');
  assert.equal(d.state(t0 - 51 * MIN).phase, 'warn');
  assert.equal(d.state(t0 - 50 * MIN).phase, 'expired');
});

test('idle_minutes of config.json', () => {
  assert.equal(Core.idleMinutes(0), 0);
  assert.equal(Core.idleMinutes(1), 1);
  assert.equal(Core.idleMinutes(720), 720);
  for (const bad of [721, -1, 1.5, '10', null, undefined, NaN, Infinity, {}]) {
    assert.equal(Core.idleMinutes(bad), Core.IDLE_DEFAULT_MINUTES, String(bad));
  }
  assert.equal(Core.IDLE_DEFAULT_MINUTES, 10);
});

test('the sign-in notice is cleaned text, never markup', () => {
  assert.equal(Core.noticeText('a\r\nb\rc\n\td'), 'a\nb\nc\n\td');
  assert.equal(Core.noticeText('<img src=x onerror=alert(1)></script>'), '<img src=x onerror=alert(1)></script>');
  assert.equal(Core.noticeText('x\u202ey\u2066z\u200b!\u0007'), 'x y z !');
  assert.equal(Core.noticeText('trailing  \n\n'), 'trailing');
  for (const none of [null, undefined, '', '  \n\t ', 5, {}]) assert.equal(Core.noticeText(none), null);
  const long = Core.noticeText('가'.repeat(5000));
  assert.equal(Array.from(long).length, Core.MAX_NOTICE);
});

test('previous access of whoami', () => {
  assert.deepEqual(Core.previousAccess({ previous_access: { ts: '2026-12-10T01:02:03Z', client_ip: '10.0.0.9' } }),
    { ts: '2026-12-10T01:02:03Z', clientIp: '10.0.0.9' });
  assert.deepEqual(Core.previousAccess({ previous_access: { ts: '2026-12-10T01:02:03.250Z', client_ip: null } }),
    { ts: '2026-12-10T01:02:03.250Z', clientIp: null });
  assert.equal(Core.previousAccess({ previous_access: null }), null);
  for (const bad of [{}, null, undefined, { previous_access: 'x' }, { previous_access: { ts: 'yesterday' } },
    { previous_access: { client_ip: '10.0.0.9' } }]) {
    assert.equal(Core.previousAccess(bad), undefined, JSON.stringify(bad));
  }
});

test('session end at sign-out: best effort, bounded, never rejects', async () => {
  const seen = [];
  const answer = (status, body) => async (url, init) => {
    seen.push({ url, init });
    return { ok: status < 300, status, headers: { get: () => null }, text: async () => JSON.stringify(body) };
  };
  const timers = () => {
    const t = { pending: new Map(), next: 1 };
    t.setTimeout = (fn, ms) => { const id = t.next++; t.pending.set(id, { fn, ms }); return id; };
    t.clearTimeout = (id) => { t.pending.delete(id); };
    t.AbortController = AbortController;
    return t;
  };
  let t = timers();
  assert.equal(await Core.endSession(answer(200, { ended: true }), 'tok-1', t), true);
  assert.equal(t.pending.size, 0, 'timeout cleared');
  const c = seen[0];
  assert.equal(c.url, '/admin/session/end');
  assert.equal(c.init.method, 'POST');
  assert.equal(c.init.body, '{}');
  assert.equal(c.init.credentials, 'omit');
  assert.equal(c.init.mode, 'same-origin');
  assert.equal(c.init.cache, 'no-store');
  assert.equal(c.init.redirect, 'error');
  assert.equal(c.init.headers.Authorization, 'Bearer tok-1');
  assert.equal(c.init.headers['X-Shield-Console'], '1');
  assert.ok(c.init.signal);
  assert.equal(await Core.endSession(answer(200, { ended: false }), 'tok-1', timers()), false);
  assert.equal(await Core.endSession(answer(401, { error: 'otp_required' }), 'tok-1', timers()), false);
  assert.equal(await Core.endSession(answer(401, { error: 'unauthorized' }), 'tok-1', timers()), null);
  assert.equal(await Core.endSession(answer(503, { error: 'x' }), 'tok-1', timers()), null);
  assert.equal(await Core.endSession(async () => { throw new TypeError('offline'); }, 'tok-1', timers()), null);
  assert.equal(await Core.endSession(answer(200, {}), '', timers()), null, 'no token: nothing sent');
  assert.equal(seen.length, 5, 'the empty token sent nothing');
  // No answer: the timeout settles it and aborts the request.
  t = timers();
  let signal = null;
  const hanging = Core.endSession((url, init) => {
    signal = init.signal;
    return new Promise((resolve, reject) => init.signal.addEventListener('abort', () => reject(new Error('abort'))));
  }, 'tok-1', t);
  const [timeout] = [...t.pending.values()];
  assert.equal(timeout.ms, Core.END_SESSION_TIMEOUT_MS);
  assert.ok(Core.END_SESSION_TIMEOUT_MS <= 5000);
  timeout.fn();
  assert.equal(await hanging, null);
  assert.equal(signal.aborted, true);
  // Without timers it still never rejects.
  assert.equal(await Core.endSession(async () => { throw new Error('x'); }, 'tok-1'), null);
});

test('console session ids and the headers of the server idle clock', async () => {
  assert.equal(Core.newSessionId((n) => new Uint8Array(n).fill(171)), 'ab'.repeat(16));
  assert.equal(Core.newSessionId((n) => Uint8Array.from({ length: n }, (_, i) => i)),
    '000102030405060708090a0b0c0d0e0f');
  assert.equal(Core.newSessionId(() => new Uint8Array(8)), null, 'too short');
  assert.equal(Core.newSessionId(() => { throw new Error('no crypto'); }), null);
  assert.equal(Core.newSessionId(() => [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 999]), null);
  const f = fakeFetch({ status: 200, body: {} });
  const sid = '0123456789abcdef0123456789abcdef';
  let cred = { token: 't', session: sid, idleSecs: 12.7 };
  const c = Core.createClient(f, () => cred);
  await c.get('/admin/status');
  assert.equal(f.calls[0].init.headers['X-Shield-Console-Session'], sid);
  assert.equal(f.calls[0].init.headers['X-Shield-Console-Idle'], '12');
  cred = { token: 't', session: 'NOT-HEX', idleSecs: -1 };
  await c.get('/admin/status');
  assert.equal(f.calls[1].init.headers['X-Shield-Console-Session'], undefined);
  assert.equal(f.calls[1].init.headers['X-Shield-Console-Idle'], undefined);
  const d = Core.describeError(new Core.ApiError(401, { error: 'console_idle' }, null));
  assert.equal(d.key, 'err.console_idle');
  assert.equal(d.signOut, true);
  assert.equal(d.needOtp, false);
  const g = fakeFetch({ status: 401, body: { error: 'console_idle' } });
  assert.equal(await Core.endSession(g, 'tok-1', {}, sid), false);
  assert.equal(g.calls[0].init.headers['X-Shield-Console-Session'], sid);
});

test('token helpers: ids, lists, paths and previews', () => {
  assert.equal(Core.checkTokenId(' ci-bot_1@x.y '), 'ci-bot_1@x.y');
  for (const bad of ['', 'env', '-a', 'a b', 'a/b', 'a'.repeat(65), '가']) assert.equal(Core.checkTokenId(bad), null, bad);
  assert.deepEqual(Core.splitList(' 10.0.0.0/8,203.0.113.7\n ::1 '), ['10.0.0.0/8', '203.0.113.7', '::1']);
  assert.deepEqual(Core.splitList(''), []);
  assert.equal(Core.splitList(Array(65).fill('a').join(',')), null);
  assert.equal(Core.tokenPath('admin', 'a/b', true), '/admin/tokens/admin/a%2Fb/revoke');
  assert.equal(Core.tokenPath('api', 'k', false), '/admin/tokens/api/k');
  assert.throws(() => Core.tokenPath('user', 'k'));
  assert.throws(() => Core.tokenPath('admin', '..'));
  assert.deepEqual(Core.diffLines({ diff: ['+a', 1, null, '-b'] }), ['+a', '-b']);
  assert.deepEqual(Core.diffLines(null), []);
  assert.equal(Core.changeBlock({ changes_enabled: true, second_factor: true }), null);
  assert.equal(Core.changeBlock({ changes_enabled: false, second_factor: true }), 'tk.changes_off');
  assert.equal(Core.changeBlock({ changes_enabled: true, second_factor: false }), 'tk.needs_factor');
  assert.equal(Core.changeBlock({ changes_enabled: 'true', second_factor: true }), 'tk.changes_off');
  assert.equal(Core.changeBlock(null), 'tk.changes_off');
  const d = Core.describeError({ status: 409, body: { error: 'own_token' } });
  assert.equal(d.key, 'err.own_token');
  assert.equal(Core.describeError({ status: 422, body: { error: 'reload_rejected', message: 'bad' } }).params.message, 'bad');
  assert.equal(Core.describeError({ status: 403, body: { reason: 'second_factor_required' } }).key,
    'err.second_factor_required');
});

test('configuration requests: one setting, checked values', () => {
  const r = (f) => Core.configRequest(f, 'b1');
  assert.deepEqual(r({ setting: 'mode', value: 'shadow' }), { body: { setting: 'mode', base: 'b1', value: 'shadow' } });
  assert.deepEqual(r({ setting: 'alert_add', value: ' https://h.example/x ', minSeverity: 'high' }),
    { body: { setting: 'alert_add', base: 'b1', value: 'https://h.example/x', min_severity: 'high' } });
  assert.deepEqual(r({ setting: 'alert_remove', index: '2' }), { body: { setting: 'alert_remove', base: 'b1', index: 2 } });
  for (const bad of [{ setting: 'raw', value: 'x' }, { setting: 'mode', value: 'off' }, { setting: 'allow_remove', value: 'all' },
    { setting: 'upstream', value: '' }, { setting: 'upstream', value: 'a b' }, { setting: 'alert_remove', index: '-1' },
    { setting: 'alert_add', value: 'https://h', minSeverity: 'loud' }, null]) {
    assert.equal(r(bad).error, 'cf.value_invalid', JSON.stringify(bad));
  }
  assert.equal(Core.configRequest({ setting: 'mode', value: 'shadow' }, null).error, 'tk.not_loaded');
});

/*
 * LLM Shield admin console: logic without the DOM (permissions, query
 * strings, time formatting, validation, error messages, the API client,
 * the idle clock).
 *
 * Loaded by the page as a classic script (global `ShieldCore`) and by the
 * Node tests with require(). No dependencies, no build step.
 */
(function (root, factory) {
  'use strict';
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.ShieldCore = factory();
  }
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  // ------------------------------------------------------------ permissions

  /** Permission strings (`GET /admin/whoami` -> `permissions`) per action. */
  const ACTIONS = {
    status: 'GET /admin/status',
    stats: 'GET /admin/stats',
    events: 'GET /admin/events',
    eventDetail: 'GET /admin/events/{id}',
    eventRaw: 'GET /admin/events/{id}/raw',
    requests: 'GET /admin/requests',
    blocksActive: 'GET /admin/blocks',
    blocksHistory: 'GET /admin/blocks/history',
    blockCreate: 'POST /admin/blocks',
    blockRelease: 'POST /admin/blocks/{target}/release',
    blockForgive: 'POST /admin/blocks/{target}/forgive',
    halts: 'GET /admin/halts',
    haltEngage: 'POST /admin/halts',
    haltRelease: 'POST /admin/halts/{target}/release',
    accessLog: 'GET /admin/audit/access-log',
    verify: 'GET /admin/audit/verify',
    reload: 'POST /admin/reload',
    exportData: 'GET /admin/export/{dataset}',
    tokensList: 'GET /admin/tokens',
    tokenCreate: 'POST /admin/tokens',
    tokenUpdate: 'POST /admin/tokens/{kind}/{id}',
    tokenRevoke: 'POST /admin/tokens/{kind}/{id}/revoke',
    configGet: 'GET /admin/config',
    configSet: 'POST /admin/config'
  };

  /** Views in menu order, each shown when the token may use any of `any`. */
  const VIEWS = [
    { id: 'overview', any: ['status', 'stats'] },
    { id: 'events', any: ['events'] },
    { id: 'requests', any: ['requests'] },
    { id: 'blocks', any: ['blocksActive', 'blocksHistory', 'halts'] },
    { id: 'audit', any: ['accessLog', 'verify'] },
    { id: 'export', any: ['exportData'] },
    { id: 'tokens', any: ['tokensList'] },
    { id: 'config', any: ['configGet'] },
    { id: 'reload', any: ['reload'] }
  ];

  /**
   * What a signed-in token may do, from the `GET /admin/whoami` answer:
   * `{views: [...ids], can: {action: bool}}`. Unknown or malformed input
   * gives nothing.
   */
  function capabilities(me) {
    const perms = new Set();
    if (me && Array.isArray(me.permissions)) {
      for (const p of me.permissions) {
        if (typeof p === 'string') perms.add(p);
      }
    }
    const can = {};
    for (const name of Object.keys(ACTIONS)) can[name] = perms.has(ACTIONS[name]);
    // The stored raw request can hold personal data: admin role only, on
    // top of the permission.
    can.eventRaw = can.eventRaw && !!me && me.role === 'admin';
    const views = VIEWS.filter(function (v) {
      return v.any.some(function (a) { return can[a]; });
    }).map(function (v) { return v.id; });
    return { views: views, can: can };
  }

  // ------------------------------------------------------------ query strings

  /**
   * `?k=v&...` of the non-empty values of `params` (strings are trimmed;
   * null, undefined, '' and non-finite numbers are left out), in key order
   * of the object. '' when nothing is left.
   */
  function buildQuery(params) {
    const parts = [];
    for (const key of Object.keys(params || {})) {
      let v = params[key];
      if (v === undefined || v === null) continue;
      if (typeof v === 'number') {
        if (!Number.isFinite(v)) continue;
        v = String(v);
      } else if (typeof v === 'boolean') {
        v = v ? 'true' : 'false';
      } else if (typeof v !== 'string') {
        continue;
      }
      v = v.trim();
      if (v === '') continue;
      parts.push(encodeURIComponent(key) + '=' + encodeURIComponent(v));
    }
    return parts.length ? '?' + parts.join('&') : '';
  }

  /**
   * One path segment for an API URL. Refuses the empty segment and the dot
   * segments, which a browser would resolve to another path.
   */
  function pathSegment(value) {
    const s = String(value);
    if (s === '' || s === '.' || s === '..') {
      throw new Error('invalid path segment');
    }
    return encodeURIComponent(s);
  }

  // ------------------------------------------------------------ time

  const PRESETS = { '1h': 3600, '24h': 86400, '7d': 604800, '30d': 2592000 };

  function pad(n, width) {
    let s = String(n);
    while (s.length < (width || 2)) s = '0' + s;
    return s;
  }

  /** RFC 3339 UTC without fractions, e.g. `2026-12-10T03:41:35Z`. */
  function toIso(ms) {
    const d = new Date(ms);
    return d.getUTCFullYear() + '-' + pad(d.getUTCMonth() + 1) + '-' + pad(d.getUTCDate()) +
      'T' + pad(d.getUTCHours()) + ':' + pad(d.getUTCMinutes()) + ':' + pad(d.getUTCSeconds()) + 'Z';
  }

  function parseTime(iso) {
    if (typeof iso !== 'string' || iso === '') return NaN;
    return Date.parse(iso);
  }

  /** Minutes east of UTC of the browser's zone at `ms`. */
  function localOffset(ms) {
    return -new Date(ms).getTimezoneOffset();
  }

  function stamp(ms) {
    const d = new Date(ms);
    return d.getUTCFullYear() + '-' + pad(d.getUTCMonth() + 1) + '-' + pad(d.getUTCDate()) + ' ' +
      pad(d.getUTCHours()) + ':' + pad(d.getUTCMinutes()) + ':' + pad(d.getUTCSeconds());
  }

  /**
   * `YYYY-MM-DD HH:MM:SS` in local time (`offsetMinutes` east of UTC;
   * default: the browser's zone). A value that does not parse is returned
   * as given; empty values give ''.
   */
  function formatLocal(iso, offsetMinutes) {
    const ms = parseTime(iso);
    if (Number.isNaN(ms)) return typeof iso === 'string' ? iso : '';
    const off = typeof offsetMinutes === 'number' ? offsetMinutes : localOffset(ms);
    return stamp(ms + off * 60000);
  }

  /** `YYYY-MM-DD HH:MM:SS UTC`, or the value as given when it does not parse. */
  function formatUtc(iso) {
    const ms = parseTime(iso);
    if (Number.isNaN(ms)) return typeof iso === 'string' ? iso : '';
    return stamp(ms) + ' UTC';
  }

  /** `UTC+09:00`, `UTC-04:30`, `UTC+00:00`. */
  function offsetLabel(offsetMinutes) {
    const sign = offsetMinutes < 0 ? '-' : '+';
    const m = Math.abs(offsetMinutes);
    return 'UTC' + sign + pad(Math.floor(m / 60)) + ':' + pad(m % 60);
  }

  /**
   * The value of a `datetime-local` input (`YYYY-MM-DDTHH:MM[:SS]`, local
   * time) as RFC 3339 UTC, or null when it is not one.
   */
  function localInputToIso(value, offsetMinutes) {
    const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2}))?$/.exec(String(value || ''));
    if (!m) return null;
    const y = +m[1], mo = +m[2], d = +m[3], h = +m[4], mi = +m[5], s = +(m[6] || 0);
    if (mo < 1 || mo > 12 || d < 1 || d > 31 || h > 23 || mi > 59 || s > 59) return null;
    const asUtc = Date.UTC(y, mo - 1, d, h, mi, s);
    const off = typeof offsetMinutes === 'number'
      ? offsetMinutes
      : -new Date(y, mo - 1, d, h, mi, s).getTimezoneOffset();
    return toIso(asUtc - off * 60000);
  }

  /**
   * `from` / `to` of a time-range choice: a preset (`1h`, `24h`, `7d`,
   * `30d`), `all`, or `custom` with `datetime-local` values. Returns
   * `{from?, to?}` or `{error: 'form.range_invalid'}`.
   */
  function rangeQuery(preset, custom, nowMs, offsetMinutes) {
    if (Object.prototype.hasOwnProperty.call(PRESETS, preset)) {
      return { from: toIso(nowMs - PRESETS[preset] * 1000) };
    }
    if (preset === 'custom') {
      const c = custom || {};
      const out = {};
      if (c.from) {
        out.from = localInputToIso(c.from, offsetMinutes);
        if (!out.from) return { error: 'form.range_invalid' };
      }
      if (c.to) {
        out.to = localInputToIso(c.to, offsetMinutes);
        if (!out.to) return { error: 'form.range_invalid' };
      }
      if (out.from && out.to && Date.parse(out.from) > Date.parse(out.to)) {
        return { error: 'form.range_invalid' };
      }
      return out;
    }
    return {};
  }

  /** `1d2h`, `23h59m`, `5m`, `40s` (as the `shield` commands print it). */
  function humanSecs(secs) {
    const s0 = Math.max(0, Math.floor(secs));
    const d = Math.floor(s0 / 86400), h = Math.floor(s0 % 86400 / 3600);
    const m = Math.floor(s0 % 3600 / 60), s = s0 % 60;
    if (d === 0 && h === 0 && m === 0) return s + 's';
    if (d === 0 && h === 0) return m + 'm';
    if (d === 0) return m === 0 ? h + 'h' : h + 'h' + m + 'm';
    return h === 0 ? d + 'd' : d + 'd' + h + 'h';
  }

  /** Seconds from `now` until `iso` (negative when past); NaN when unparsable. */
  function secondsUntil(iso, nowMs) {
    const ms = parseTime(iso);
    if (Number.isNaN(ms)) return NaN;
    return Math.floor((ms - nowMs) / 1000);
  }

  // ------------------------------------------------------------ validation

  /** Longest manual block with an explicit duration (as the admin API). */
  const MAX_BLOCK_SECS = 10 * 365 * 24 * 3600;
  /** Longest reason / note (characters), as the admin API. */
  const MAX_NOTE = 500;

  /**
   * Seconds from `30s`, `15m`, `24h`, `7d`, `2w`, combinations such as
   * `1h30m`, or a plain number of seconds (the `shield block --for`
   * syntax). null when invalid, zero or longer than 10 years.
   */
  function parseDuration(text) {
    const s = String(text || '').trim();
    if (s === '') return null;
    let total = 0;
    if (/^\d+$/.test(s)) {
      total = Number(s);
    } else {
      const re = /(\d+)([smhdw])/g;
      const units = { s: 1, m: 60, h: 3600, d: 86400, w: 604800 };
      let consumed = 0;
      let m;
      while ((m = re.exec(s)) !== null) {
        if (m.index !== consumed) return null;
        consumed = re.lastIndex;
        total += Number(m[1]) * units[m[2]];
      }
      if (consumed !== s.length || consumed === 0) return null;
    }
    if (!Number.isSafeInteger(total) || total <= 0 || total > MAX_BLOCK_SECS) return null;
    return total;
  }

  function isIpv4(s) {
    const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s);
    return !!m && m.slice(1).every(function (p) { return Number(p) <= 255; });
  }

  function isIpv6(s) {
    if (!/^[0-9A-Fa-f:.]+$/.test(s) || s.indexOf(':') < 0) return false;
    const colons = s.split(':').length - 1;
    return colons >= 2 && colons <= 7 && s.indexOf(':::') < 0;
  }

  /**
   * A block target as the admin API takes it: `ip:<address>`,
   * `key:<id>`, `user:<id>`, or a bare IP address (made `ip:...`). null
   * when it is none of these (the API checks the details).
   */
  function normalizeTarget(text) {
    const s = String(text || '').trim();
    if (/^(ip|key|user):\S/.test(s)) return s;
    const bare = s.replace(/^\[/, '').replace(/\]$/, '');
    if (isIpv4(bare) || isIpv6(bare)) return 'ip:' + bare;
    return null;
  }

  /**
   * A kill switch target: `global`, or a block target (see
   * normalizeTarget); null when it is neither.
   */
  function normalizeHaltTarget(text) {
    const s = String(text || '').trim();
    if (s === 'global') return s;
    return normalizeTarget(s);
  }

  /** Characters (code points) of `s`. */
  function charCount(s) {
    return Array.from(String(s)).length;
  }

  /**
   * A mandatory free-text reason or note: `{ok: true, value}` (trimmed) or
   * `{ok: false, key}` with the message key.
   */
  function checkNote(text) {
    const s = String(text || '').trim();
    if (s === '') return { ok: false, key: 'form.note_required' };
    if (charCount(s) > MAX_NOTE) return { ok: false, key: 'form.note_too_long' };
    return { ok: true, value: s };
  }

  /** A pasted token: trimmed, visible ASCII only (it goes into a header). */
  function checkToken(text) {
    const s = String(text || '').trim();
    if (s === '') return { ok: false, key: 'err.token_missing' };
    if (!/^[\x21-\x7e]+$/.test(s)) return { ok: false, key: 'err.token_format' };
    return { ok: true, value: s };
  }

  /** A one-time code: six digits (spaces are ignored). */
  function checkOtp(text) {
    const s = String(text || '').replace(/\s+/g, '');
    if (!/^\d{6}$/.test(s)) return { ok: false, key: 'err.otp_format' };
    return { ok: true, value: s };
  }

  // ------------------------------------------------------------ display

  // Controls, bidi overrides / isolates, zero-width and line-separator
  // characters: they hide or reorder text (event fields come from
  // clients). The same set as the `shield` commands neutralise.
  const UNSAFE = /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2028\u2029\u2060-\u2064\u2066-\u2069\ufeff]/g;
  const UNSAFE_LINE = /[\t\n]/g;

  /**
   * Text for display: unsafe characters become a space; with
   * `multiline` false (default) new lines and tabs too.
   */
  function clean(value, multiline) {
    let s = String(value);
    s = s.replace(UNSAFE, ' ');
    if (!multiline) s = s.replace(UNSAFE_LINE, ' ');
    return s;
  }

  /** At most `max` characters, with an ellipsis when cut. */
  function truncate(s, max) {
    const chars = Array.from(String(s));
    if (chars.length <= max) return chars.join('');
    return chars.slice(0, Math.max(0, max - 1)).join('') + '\u2026';
  }

  /** A cell value: '-' for null / undefined / '', else cleaned text. */
  function display(value) {
    if (value === undefined || value === null || value === '') return '-';
    if (typeof value === 'number' || typeof value === 'boolean') return String(value);
    if (typeof value === 'string') return clean(value);
    return clean(JSON.stringify(value));
  }

  // ------------------------------------------------------------ i18n

  /**
   * `dict[lang][key]` with `{name}` placeholders filled from `params`
   * (missing language: English; missing key: the key itself).
   */
  function translate(dict, lang, key, params) {
    const table = dict[lang] || dict.en || {};
    let s = Object.prototype.hasOwnProperty.call(table, key) ? table[key] : key;
    if (params) {
      s = s.replace(/\{([a-z_]+)\}/g, function (all, name) {
        return Object.prototype.hasOwnProperty.call(params, name) && params[name] !== undefined &&
          params[name] !== null ? String(params[name]) : all;
      });
    }
    return s;
  }

  // ------------------------------------------------------------ errors

  /** An API answer other than 2xx (or no answer at all). */
  function ApiError(status, body, retryAfter) {
    this.name = 'ApiError';
    this.status = status;
    this.body = body && typeof body === 'object' ? body : null;
    this.retryAfter = retryAfter || null;
    this.message = 'admin API answered ' + status;
  }
  ApiError.prototype = Object.create(Error.prototype);
  ApiError.prototype.constructor = ApiError;

  function serverText(body) {
    return body && typeof body.error === 'string' ? body.error : '';
  }

  /**
   * What to tell the user about an error: `{key, params, signOut,
   * needOtp}`. `signOut`: the session is over (sign-in view);
   * `needOtp`: show the one-time code field (the token is kept for it).
   *
   * The three answers of the second factor (401): `otp_required` (no
   * code and no second-factor session) and `otp_invalid` (wrong, malformed
   * or used code; counts toward the lockout) ask for a code;
   * `otp_unavailable` (the token's secret file is unusable on the server)
   * cannot be fixed in the console: the token is dropped and the message
   * says that an administrator must fix the server. A 429 with reason
   * `otp_locked` (too many wrong codes for this token, from any address)
   * keeps the token and asks for a code again once the wait is over.
   * `console_idle` (401): the server's idle clock of this console session
   * ran out; the session is over.
   */
  function describeError(err) {
    if (!err || err.status === undefined || err.status === 0) {
      return { key: 'err.network', params: {}, signOut: false, needOtp: false };
    }
    const body = err.body || {};
    const msg = serverText(body);
    const out = { key: 'err.http', params: { status: err.status, message: msg }, signOut: false, needOtp: false };
    switch (err.status) {
      case 401:
        out.signOut = true;
        if (msg === 'otp_required') {
          out.key = 'err.otp_required';
          out.needOtp = true;
        } else if (msg === 'otp_invalid') {
          out.key = 'err.otp_invalid';
          out.needOtp = true;
        } else if (msg === 'otp_unavailable') {
          out.key = 'err.otp_unavailable';
        } else if (msg === 'console_idle') {
          // The server's idle clock ran out (it ended the second-factor
          // session too): a new sign-in, with a new code.
          out.key = 'err.console_idle';
        } else {
          out.key = 'err.unauthorized';
        }
        return out;
      case 403: {
        const reasons = {
          insufficient_role: 'err.insufficient_role',
          token_ip_not_allowed: 'err.token_ip_not_allowed',
          ip_not_allowed: 'err.ip_not_allowed',
          browser_request: 'err.browser_request',
          host_not_allowed: 'err.host_not_allowed',
          second_factor_required: 'err.second_factor_required',
          management_disabled: 'err.management_disabled'
        };
        const r = typeof body.reason === 'string' ? body.reason : '';
        out.key = Object.prototype.hasOwnProperty.call(reasons, r) ? reasons[r] : 'err.forbidden';
        out.params = {
          role: typeof body.role === 'string' ? body.role : '?',
          required: typeof body.required_role === 'string' ? body.required_role : '?'
        };
        return out;
      }
      case 404:
        out.key = 'err.not_found';
        return out;
      case 400:
        out.key = 'err.bad_request';
        return out;
      case 409: {
        // Configuration changes (token management).
        const conflicts = {
          config_changed: 'err.config_changed',
          own_token: 'err.own_token',
          exists: 'err.exists',
          upstream_credentials: 'err.upstream_credentials'
        };
        const e = typeof body.error === 'string' ? body.error : '';
        out.key = Object.prototype.hasOwnProperty.call(conflicts, e) ? conflicts[e] : 'err.http';
        return out;
      }
      case 422:
        out.key = body.error === 'reload_rejected' ? 'err.reload_rejected' : 'err.rejected';
        if (typeof body.message === 'string' && body.message) {
          out.params.message = clean(truncate(body.message, 400));
        }
        return out;
      case 429: {
        const n = parseInt(err.retryAfter, 10);
        out.params.seconds = Number.isFinite(n) && n > 0 ? n : 60;
        if (body.reason === 'otp_locked') {
          out.key = 'err.otp_locked';
          out.needOtp = true;
          return out;
        }
        out.key = /failed authentication/i.test(msg) ? 'err.locked' : 'err.busy';
        return out;
      }
      case 503:
        out.key = 'err.unavailable';
        return out;
      default:
        return out;
    }
  }

  // ------------------------------------------------------------ API client

  /** Options of every request: no cookie, no cache, no referrer, no redirect. */
  function fetchInit(method, headers, body, signal) {
    const init = {
      method: method,
      headers: headers,
      cache: 'no-store',
      credentials: 'omit',
      mode: 'same-origin',
      referrerPolicy: 'no-referrer',
      redirect: 'error'
    };
    if (body !== undefined) init.body = body;
    if (signal) init.signal = signal;
    return init;
  }

  async function readJson(res) {
    let text = '';
    try {
      text = await res.text();
    } catch (e) {
      return null;
    }
    if (!text) return null;
    try {
      return JSON.parse(text);
    } catch (e) {
      return null;
    }
  }

  async function send(fetchFn, url, init) {
    let res;
    try {
      res = await fetchFn(url, init);
    } catch (e) {
      throw new ApiError(0, null, null);
    }
    const data = await readJson(res);
    if (res.ok) return { status: res.status, data: data };
    const retry = res.headers && typeof res.headers.get === 'function' ? res.headers.get('Retry-After') : null;
    throw new ApiError(res.status, data, retry);
  }

  /**
   * Like `send`, for an answer that is not JSON (an export page): resolves
   * to `{status, text, rows, next}` (the `X-Shield-Export-Rows` and
   * `X-Shield-Export-Next` headers).
   */
  async function sendText(fetchFn, url, init) {
    let res;
    try {
      res = await fetchFn(url, init);
    } catch (e) {
      throw new ApiError(0, null, null);
    }
    const header = function (name) {
      return res.headers && typeof res.headers.get === 'function' ? res.headers.get(name) : null;
    };
    if (!res.ok) throw new ApiError(res.status, await readJson(res), header('Retry-After'));
    let text;
    try {
      text = await res.text();
    } catch (e) {
      throw new ApiError(0, null, null);
    }
    const rows = parseInt(header('X-Shield-Export-Rows'), 10);
    return { status: res.status, text: text, rows: Number.isFinite(rows) && rows >= 0 ? rows : 0,
      next: header('X-Shield-Export-Next') || null };
  }

  /** `GET /console/config.json` (no token). */
  function fetchConfig(fetchFn) {
    return send(fetchFn, '/console/config.json',
      fetchInit('GET', { 'Accept': 'application/json', 'X-Shield-Console': '1' }));
  }

  /**
   * The headers of the server's idle clock: the console session id and the
   * whole seconds since the last input (each only when valid).
   */
  function sessionHeaders(headers, session, idleSecs) {
    if (typeof session === 'string' && /^[0-9a-f]{32}$/.test(session)) {
      headers['X-Shield-Console-Session'] = session;
    }
    if (typeof idleSecs === 'number' && Number.isFinite(idleSecs) && idleSecs >= 0) {
      headers['X-Shield-Console-Idle'] = String(Math.min(Math.floor(idleSecs), 999999999));
    }
    return headers;
  }

  /**
   * The admin API client. `credentials()` returns `{token, otp, session,
   * idleSecs}` at call time (the code only while it is still to be sent;
   * the console session id and the seconds since the last input for the
   * server's idle clock). Each call resolves to `{status, data}` or rejects
   * with an ApiError.
   */
  function createClient(fetchFn, credentials) {
    function call(method, path, query, body) {
      const c = credentials() || {};
      if (!c.token) return Promise.reject(new ApiError(401, { error: 'unauthorized' }, null));
      const headers = sessionHeaders({
        'Accept': 'application/json',
        'Authorization': 'Bearer ' + c.token,
        'X-Shield-Console': '1'
      }, c.session, c.idleSecs);
      if (c.otp) headers['X-Shield-OTP'] = c.otp;
      let payload;
      if (body !== undefined) {
        headers['Content-Type'] = 'application/json';
        payload = JSON.stringify(body);
      }
      const how = method === 'TEXT' ? sendText : send;
      return how(fetchFn, path + buildQuery(query), fetchInit(method === 'TEXT' ? 'GET' : method, headers, payload));
    }
    return {
      get: function (path, query) { return call('GET', path, query); },
      getText: function (path, query) { return call('TEXT', path, query); },
      post: function (path, body) { return call('POST', path, undefined, body === undefined ? {} : body); }
    };
  }

  /** Longest wait for `POST /admin/session/end` at sign-out. */
  const END_SESSION_TIMEOUT_MS = 3000;

  /**
   * Best-effort `POST /admin/session/end` with `token` and the console
   * `session` id (sign-out ends the token's second-factor session from
   * this address on the server). Resolves to true (a session was ended),
   * false (there was none, or it was over already: 401 otp_required or
   * console_idle) or null (no token, no answer
   * within the timeout, no connection, any other answer). Never rejects
   * and never waits longer than the timeout when `timers` has
   * `setTimeout` (and `clearTimeout`, `AbortController` to cancel the
   * request).
   */
  function endSession(fetchFn, token, timers, session) {
    if (!token) return Promise.resolve(null);
    const t = timers || {};
    const abort = typeof t.AbortController === 'function' ? new t.AbortController() : null;
    const headers = sessionHeaders({
      'Accept': 'application/json',
      'Authorization': 'Bearer ' + token,
      'X-Shield-Console': '1',
      'Content-Type': 'application/json'
    }, session);
    const request = send(fetchFn, '/admin/session/end',
      fetchInit('POST', headers, '{}', abort ? abort.signal : null)).then(function (res) {
      return !!(res.data && res.data.ended === true);
    }, function (err) {
      const gone = serverText(err && err.body);
      return err && err.status === 401 && (gone === 'otp_required' || gone === 'console_idle') ? false : null;
    });
    if (typeof t.setTimeout !== 'function') return request;
    let timer = null;
    const timeout = new Promise(function (resolve) {
      timer = t.setTimeout(function () {
        if (abort) abort.abort();
        resolve(null);
      }, END_SESSION_TIMEOUT_MS);
    });
    return Promise.race([request, timeout]).then(function (v) {
      if (typeof t.clearTimeout === 'function') t.clearTimeout(timer);
      return v;
    });
  }

  // ------------------------------------------------------------ session facts

  /**
   * `previous_access` of a `GET /admin/whoami` answer: `{ts, clientIp}`
   * (clientIp null when the server did not know the address), null when
   * the server recorded none since its start, undefined when the answer
   * has no such field (an older server) or it is malformed.
   */
  function previousAccess(me) {
    if (!me || typeof me !== 'object' || !Object.prototype.hasOwnProperty.call(me, 'previous_access')) {
      return undefined;
    }
    const p = me.previous_access;
    if (p === null) return null;
    if (!p || typeof p !== 'object' || Number.isNaN(parseTime(p.ts))) return undefined;
    return { ts: p.ts, clientIp: typeof p.client_ip === 'string' && p.client_ip ? p.client_ip : null };
  }

  /** Longest notice shown (characters), as `admin.console.notice`. */
  const MAX_NOTICE = 2000;

  /**
   * The sign-in notice of config.json as display text: line breaks kept
   * (as \n), hiding and reordering characters removed, at most
   * MAX_NOTICE characters; null when there is none. It is shown as a text
   * node, never as markup.
   */
  function noticeText(value) {
    if (typeof value !== 'string') return null;
    const s = truncate(clean(value.replace(/\r\n?/g, '\n'), true), MAX_NOTICE).replace(/\s+$/, '');
    return s.trim() === '' ? null : s;
  }

  // ------------------------------------------------------------ idle clock

  /** The server's default of `admin.console.idle_minutes`. */
  const IDLE_DEFAULT_MINUTES = 10;
  const IDLE_MAX_MINUTES = 720;
  /** Inputs closer together than this move the clock only once. */
  const IDLE_THROTTLE_MS = 1000;
  /** The warning comes this long before the sign-out (half the limit for a shorter limit). */
  const IDLE_WARN_MS = 60000;

  /**
   * `idle_minutes` of config.json: a whole number 0..720 (0: off); any
   * other value gives the server's default.
   */
  function idleMinutes(value) {
    return typeof value === 'number' && Number.isInteger(value) && value >= 0 && value <= IDLE_MAX_MINUTES
      ? value : IDLE_DEFAULT_MINUTES;
  }

  /**
   * The idle clock of a signed-in page: `limitMs` without input (0: off),
   * counted from `startMs`. Measured with timestamps, never by counting
   * timer ticks (browsers slow timers down in background tabs and stop
   * them while the computer sleeps).
   *
   * - `state(nowMs)`: `{phase, remainingMs}`, phase `off`, `active`,
   *   `warn` (the warning is due) or `expired` (sign out now);
   * - `input(nowMs)`: a keyboard, pointer, wheel or touch input. Returns
   *   `expired` without moving the clock when the limit had passed
   *   already (the tab was hidden or the computer slept: the input that
   *   wakes the page must not save it), else the phase after the input.
   *   Inputs less than a second apart move the clock once.
   *
   * A clock set back restarts the count from the new time.
   */
  function createIdle(limitMs, startMs) {
    const limit = Number.isFinite(limitMs) && limitMs > 0 ? limitMs : 0;
    const warnMs = Math.min(IDLE_WARN_MS, limit / 2);
    let last = startMs;
    function state(nowMs) {
      if (limit === 0) return { phase: 'off', remainingMs: Infinity };
      if (nowMs < last) last = nowMs;
      const remainingMs = last + limit - nowMs;
      if (remainingMs <= 0) return { phase: 'expired', remainingMs: 0 };
      return { phase: remainingMs <= warnMs ? 'warn' : 'active', remainingMs: remainingMs };
    }
    function input(nowMs) {
      const before = state(nowMs);
      if (before.phase === 'off' || before.phase === 'expired') return before.phase;
      if (nowMs - last >= IDLE_THROTTLE_MS) last = nowMs;
      return state(nowMs).phase;
    }
    /** The time of the last input that moved the clock (the start before any). */
    function lastInput() {
      return last;
    }
    return { state: state, input: input, lastInput: lastInput, limitMs: limit, warnMs: warnMs };
  }

  /**
   * A new console session id: 32 lowercase hex digits from `random(n)`,
   * which returns `n` random bytes (the browser's crypto.getRandomValues).
   * null when `random` gives anything else (the page then cannot sign in).
   */
  function newSessionId(random) {
    let bytes;
    try {
      bytes = random(16);
    } catch (e) {
      return null;
    }
    if (!bytes || bytes.length !== 16) return null;
    let out = '';
    for (let i = 0; i < 16; i++) {
      const b = bytes[i];
      if (typeof b !== 'number' || !Number.isInteger(b) || b < 0 || b > 255) return null;
      out += (b < 16 ? '0' : '') + b.toString(16);
    }
    return out;
  }

  /** Longest time the page lets input go unreported to the server's idle clock. */
  const IDLE_REPORT_MS = 30000;

  // ------------------------------------------------------------ report export

  const EXPORT_DATASETS = ['events', 'requests', 'audit'];
  const EXPORT_FORMATS = ['csv', 'json'];
  /** Rows assembled into one file at most (the server's `export::MAX_ROWS`). */
  const EXPORT_MAX_ROWS = 100000;

  /**
   * `{from, to}` of an export (both ends; a preset ends now), or
   * `{error}`.
   */
  function exportRange(preset, custom, nowMs, offsetMinutes) {
    const r = rangeQuery(preset, custom, nowMs, offsetMinutes);
    if (r.error) return r;
    const out = { from: r.from, to: r.to || toIso(nowMs) };
    if (!out.from) return { error: 'ex.range_required' };
    if (Date.parse(out.from) >= Date.parse(out.to)) return { error: 'form.range_invalid' };
    return out;
  }

  /** `shield-events-20261210T030000Z-20261211T030000Z.csv`. */
  function exportName(dataset, range, format) {
    const s = function (iso) { return String(iso).replace(/[^0-9A-Za-z]/g, ''); };
    return 'shield-' + dataset + '-' + s(range.from) + '-' + s(range.to) + '.' + format;
  }

  /**
   * Every page of an export (`getText(path, query)` -> `{text, rows,
   * next}`) as one file: `{text, rows, truncated, name, type}`. CSV pages
   * are joined (the server sends the header row with the first page only);
   * JSON pages become one document with all items. Stops after
   * EXPORT_MAX_ROWS rows (`truncated`). `onProgress(rows)` after each page.
   */
  async function exportAll(getText, dataset, format, range, onProgress) {
    const parts = [];
    let items = [];
    let rows = 0;
    let cursor = null;
    let truncated = false;
    for (;;) {
      const res = await getText('/admin/export/' + pathSegment(dataset),
        { from: range.from, to: range.to, format: format, cursor: cursor || undefined });
      if (format === 'json') {
        let page = null;
        try {
          page = JSON.parse(res.text);
        } catch (e) {
          page = null;
        }
        if (!page || !Array.isArray(page.items)) throw new ApiError(0, null, null);
        items = items.concat(page.items);
      } else {
        parts.push(res.text);
      }
      rows += res.rows;
      if (onProgress) onProgress(rows);
      cursor = res.next;
      if (!cursor) break;
      if (rows >= EXPORT_MAX_ROWS) {
        truncated = true;
        break;
      }
    }
    const text = format === 'json'
      ? JSON.stringify({ dataset: dataset, from: range.from, to: range.to, rows: rows, truncated: truncated,
        items: items }, null, 1)
      : parts.join('');
    return { text: text, rows: rows, truncated: truncated, name: exportName(dataset, range, format),
      type: format === 'json' ? 'application/json' : 'text/csv;charset=utf-8' };
  }

  // ------------------------------------------------------------ tokens

  /** Token roles and kinds (`/admin/tokens`). */
  const TOKEN_ROLES = ['admin', 'operator', 'auditor'];
  const TOKEN_KINDS = ['admin', 'api'];
  const TOKEN_ID = /^[A-Za-z0-9][A-Za-z0-9._@-]{0,63}$/;
  const MAX_LIST = 64;

  /** A token id the server accepts (it checks again). */
  function checkTokenId(value) {
    const s = String(value || '').trim();
    return TOKEN_ID.test(s) && s !== 'env' ? s : null;
  }

  /**
   * A list typed as text (commas, spaces or new lines between entries):
   * the entries, or null when there are more than MAX_LIST or one is too
   * long. The server checks every entry.
   */
  function splitList(value) {
    const items = String(value || '').split(/[\s,]+/).filter(function (x) { return x !== ''; });
    if (items.length > MAX_LIST || items.some(function (x) { return x.length > 128; })) return null;
    return items;
  }

  /** `/admin/tokens/{kind}/{id}`, plus `/revoke` when asked. */
  function tokenPath(kind, id, revoke) {
    if (TOKEN_KINDS.indexOf(kind) < 0) throw new Error('invalid token kind');
    return '/admin/tokens/' + kind + '/' + pathSegment(id) + (revoke ? '/revoke' : '');
  }

  /** The settings `POST /admin/config` changes, and the values of the fixed ones. */
  const CONFIG_SETTINGS = ['upstream', 'input', 'output', 'mode', 'allow_add', 'allow_remove', 'alert_add',
    'alert_remove'];
  const CONFIG_CHOICES = {
    input: ['block', 'alert', 'off'],
    output: ['block', 'mask', 'mask-full', 'alert', 'off'],
    mode: ['enforce', 'shadow']
  };
  const SEVERITY_NAMES = ['info', 'low', 'medium', 'high', 'critical'];

  /**
   * The body of `POST /admin/config` from the form `f` (`setting`, `value`,
   * `minSeverity`, `index`): `{body}` or `{error: key}`. The server checks
   * every value again, with the code of `shield set`.
   */
  function configRequest(f, base) {
    if (typeof base !== 'string' || !base) return { error: 'tk.not_loaded' };
    const name = f && CONFIG_SETTINGS.indexOf(f.setting) >= 0 ? f.setting : null;
    if (!name) return { error: 'cf.value_invalid' };
    const body = { setting: name, base: base };
    if (name === 'alert_remove') {
      const i = parseInt(f.index, 10);
      if (!Number.isInteger(i) || i < 0) return { error: 'cf.value_invalid' };
      body.index = i;
      return { body: body };
    }
    const v = String(f.value || '').trim();
    if (Object.prototype.hasOwnProperty.call(CONFIG_CHOICES, name)) {
      if (CONFIG_CHOICES[name].indexOf(v) < 0) return { error: 'cf.value_invalid' };
    } else if (v === '' || v.length > 2048 || /\s/.test(v) || v === 'all') {
      return { error: 'cf.value_invalid' };
    }
    body.value = v;
    if (name === 'alert_add' && f.minSeverity) {
      if (SEVERITY_NAMES.indexOf(f.minSeverity) < 0) return { error: 'cf.value_invalid' };
      body.min_severity = f.minSeverity;
    }
    return { body: body };
  }

  /**
   * Why the caller cannot change tokens or settings, from the answer of
   * `GET /admin/tokens` or `GET /admin/config`: a message key, or null when
   * changes are possible. Changes need `changes_enabled`
   * (`admin.manage.enabled`) and a request that passed a second factor
   * (`second_factor`); anything else, a missing field included, is read
   * only (the server refuses the change anyway).
   */
  function changeBlock(data) {
    if (!data || data.changes_enabled !== true) return 'tk.changes_off';
    if (data.second_factor !== true) return 'tk.needs_factor';
    return null;
  }

  /** The lines of a change preview (`diff`), as text lines only. */
  function diffLines(data) {
    const lines = data && Array.isArray(data.diff) ? data.diff : [];
    return lines.filter(function (l) { return typeof l === 'string'; }).slice(0, 400);
  }

  return {
    ACTIONS: ACTIONS,
    VIEWS: VIEWS,
    TOKEN_ROLES: TOKEN_ROLES,
    TOKEN_KINDS: TOKEN_KINDS,
    checkTokenId: checkTokenId,
    splitList: splitList,
    tokenPath: tokenPath,
    diffLines: diffLines,
    changeBlock: changeBlock,
    CONFIG_SETTINGS: CONFIG_SETTINGS,
    CONFIG_CHOICES: CONFIG_CHOICES,
    SEVERITY_NAMES: SEVERITY_NAMES,
    configRequest: configRequest,
    PRESETS: PRESETS,
    MAX_NOTE: MAX_NOTE,
    MAX_BLOCK_SECS: MAX_BLOCK_SECS,
    capabilities: capabilities,
    buildQuery: buildQuery,
    pathSegment: pathSegment,
    toIso: toIso,
    formatLocal: formatLocal,
    formatUtc: formatUtc,
    offsetLabel: offsetLabel,
    localOffset: localOffset,
    localInputToIso: localInputToIso,
    rangeQuery: rangeQuery,
    humanSecs: humanSecs,
    secondsUntil: secondsUntil,
    parseDuration: parseDuration,
    normalizeTarget: normalizeTarget,
    normalizeHaltTarget: normalizeHaltTarget,
    checkNote: checkNote,
    checkToken: checkToken,
    checkOtp: checkOtp,
    clean: clean,
    truncate: truncate,
    display: display,
    translate: translate,
    ApiError: ApiError,
    describeError: describeError,
    fetchConfig: fetchConfig,
    createClient: createClient,
    END_SESSION_TIMEOUT_MS: END_SESSION_TIMEOUT_MS,
    endSession: endSession,
    previousAccess: previousAccess,
    MAX_NOTICE: MAX_NOTICE,
    noticeText: noticeText,
    IDLE_DEFAULT_MINUTES: IDLE_DEFAULT_MINUTES,
    IDLE_WARN_MS: IDLE_WARN_MS,
    idleMinutes: idleMinutes,
    createIdle: createIdle,
    newSessionId: newSessionId,
    EXPORT_DATASETS: EXPORT_DATASETS,
    EXPORT_FORMATS: EXPORT_FORMATS,
    EXPORT_MAX_ROWS: EXPORT_MAX_ROWS,
    exportRange: exportRange,
    exportName: exportName,
    exportAll: exportAll,
    IDLE_REPORT_MS: IDLE_REPORT_MS
  };
});

/*
 * LLM Shield admin console: the page (DOM).
 *
 * Rules this file keeps (a test scans for them):
 * - every value from the API is untrusted (event evidence is attacker
 *   text): it reaches the page only as text nodes and plain attribute
 *   values, through h() / text() below; never as markup;
 * - no markup parser, no code from strings, no URL attributes;
 * - the token and the one-time code live only in variables of start():
 *   nothing is written to storage, cookies, URLs or the browser console;
 * - sign-out (also the automatic one after `idle_minutes` without input)
 *   forgets the token and everything loaded before it asks the server to
 *   end the second-factor session, and never waits for that answer.
 *
 * Loaded by the page as a classic script after i18n.js and core.js; the
 * Node tests require() it and call start() with a stub document.
 */
(function (root, factory) {
  'use strict';
  if (typeof module === 'object' && module.exports) {
    module.exports = factory(require('./i18n.js'), require('./core.js'));
  } else {
    const app = factory(root.ShieldI18n, root.ShieldCore);
    root.ShieldConsole = app;
    app.start({
      document: root.document,
      window: root,
      fetch: root.fetch.bind(root),
      setInterval: root.setInterval.bind(root),
      clearInterval: root.clearInterval.bind(root),
      setTimeout: root.setTimeout.bind(root),
      clearTimeout: root.clearTimeout.bind(root),
      AbortController: root.AbortController,
      random: function (n) { return root.crypto.getRandomValues(new Uint8Array(n)); },
      Blob: root.Blob,
      createObjectURL: function (blob) { return root.URL.createObjectURL(blob); },
      revokeObjectURL: function (url) { root.URL.revokeObjectURL(url); },
      now: function () { return Date.now(); }
    });
  }
})(typeof globalThis !== 'undefined' ? globalThis : this, function (I18N, Core) {
  'use strict';

  const EVENT_TYPES = [
    'inbound.alert', 'inbound.blocked', 'response.alert', 'response.redacted', 'response.blocked',
    'egress.blocked', 'principal.quarantined', 'principal.released', 'digest', 'system.degraded',
    'system.config_reload', 'system.checkpoint', 'system.model_integrity'
  ];
  const SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'];
  const SEVERITY_BADGE = { info: 'muted', low: 'info', medium: 'warn', high: 'bad', critical: 'bad' };
  const SEVERITY_LABELS = { info: 'sev.info', low: 'sev.low', medium: 'sev.medium', high: 'sev.high', critical: 'sev.critical' };
  const VERDICTS = ['allow', 'alert', 'redact', 'block', 'error'];
  const VERDICT_BADGE = { allow: 'ok', alert: 'warn', redact: 'info', block: 'bad', error: 'muted' };
  const VERDICT_LABELS = {
    allow: 'verdict.allow', alert: 'verdict.alert', redact: 'verdict.redact', block: 'verdict.block', error: 'verdict.error'
  };
  const VIEW_TITLES = {
    overview: 'nav.overview',
    events: 'nav.events',
    requests: 'nav.requests',
    blocks: 'nav.blocks',
    audit: 'nav.audit',
    export: 'nav.export',
    tokens: 'nav.tokens',
    config: 'nav.config',
    reload: 'nav.reload'
  };

  /** Titles of the table chains of a verification report (`tables[].chain`). */
  const CHAIN_TITLES = {
    block_history: 'au.chain_blocks',
    admin_access_log: 'au.chain_admin',
    request_log: 'au.chain_requests'
  };
  const RANGE_LABELS = {
    '1h': 'range.1h', '24h': 'range.24h', '7d': 'range.7d', '30d': 'range.30d',
    all: 'range.all', custom: 'range.custom'
  };
  const SCOPE_LABELS = { all: 'scope.all', unauthenticated: 'scope.unauthenticated', key_from_ip: 'scope.key_from_ip' };
  const HALT_SCOPES = { agents: 'ha.scope_agents', all: 'ha.scope_all' };
  const HALT_ORIGINS = { manual: 'ha.origin_manual', auto: 'ha.origin_auto', failsafe: 'ha.origin_failsafe' };
  const DURATIONS = {
    '10m': 'dur.10m', '1h': 'dur.1h', '24h': 'dur.24h', '7d': 'dur.7d', '30d': 'dur.30d',
    custom: 'dur.custom', until: 'dur.until', indefinite: 'dur.indefinite'
  };
  const LIMITS = ['50', '100', '200', '500'];
  const DATASET_LABELS = { events: 'ex.ds_events', requests: 'ex.ds_requests', audit: 'ex.ds_audit' };
  const ROLE_LABELS = { admin: 'tk.role_admin', operator: 'tk.role_operator', auditor: 'tk.role_auditor' };
  const KIND_LABELS = { admin: 'tk.kind_admin', api: 'tk.kind_api' };
  const EXPIRY_LABELS = { keep: 'tk.exp_keep', never: 'tk.exp_never', at: 'tk.exp_at' };
  const SETTING_LABELS = {
    upstream: 'cf.s_upstream', input: 'cf.s_input', output: 'cf.s_output', mode: 'cf.s_mode',
    allow_add: 'cf.s_allow_add', allow_remove: 'cf.s_allow_remove', alert_add: 'cf.s_alert_add',
    alert_remove: 'cf.s_alert_remove'
  };
  /** Per kind of token change: confirmation title, its button, the announcement. */
  const CHANGE_LABELS = {
    create: { confirm: 'tk.confirm_create', run: 'tk.run_create', done: 'tk.done_create' },
    edit: { confirm: 'tk.confirm_edit', run: 'tk.run_edit', done: 'tk.done_edit' },
    revoke: { confirm: 'tk.confirm_revoke', run: 'tk.run_revoke', done: 'tk.done_revoke' }
  };
  /** Top-level keys of `/admin/status` drawn by name; any other key is drawn generically. */
  const STATUS_KNOWN = ['ok', 'components', 'history', 'siem', 'cluster', 'inspect_cache', 'access_records', 'notify',
    'halt'];
  const REFRESH_MS = 30000;
  const CLOCK_MS = 15000;
  /** How often the idle clock is compared with the time (it is not a counter). */
  const IDLE_TICK_MS = 1000;
  /** Input that counts as activity (the page's own refreshes and API answers do not). */
  const INPUT_EVENTS = ['keydown', 'pointerdown', 'pointermove', 'wheel', 'touchstart'];
  /** Moments the page may come back from a hidden tab or a sleeping computer. */
  const RETURN_EVENTS = ['focus', 'pageshow'];
  /** Input listeners: passive, and on the capture phase (nothing in the page can hide input from them). */
  const LISTEN = { capture: true, passive: true };
  /**
   * Return listeners: the window's and document's own events only (not the
   * focus changes inside the page, which do not bubble).
   */
  const RETURN = { passive: true };
  /** Attributes h() may set; anything else (event handlers, URLs, inline style) throws. */
  const ATTRS = new Set([
    'class', 'id', 'type', 'title', 'role', 'scope', 'colspan', 'lang', 'tabindex', 'autocomplete',
    'inputmode', 'maxlength', 'min', 'max', 'step', 'placeholder', 'spellcheck', 'autocapitalize',
    'rows', 'size', 'datetime', 'aria-live', 'aria-label', 'aria-describedby', 'aria-current',
    'aria-pressed', 'aria-busy', 'aria-hidden', 'aria-invalid', 'aria-atomic', 'required'
  ]);
  const PROPS = new Set(['value', 'checked', 'disabled', 'hidden']);

  function start(env) {
    const doc = env.document;
    const win = env.window || null;
    const now = env.now;
    const S = {
      lang: 'en',
      version: '',
      node: null,
      // From config.json: minutes without input before the automatic
      // sign-out (0: off) and the sign-in notice (text or null).
      idleMinutes: Core.IDLE_DEFAULT_MINUTES,
      notice: null,
      // The idle clock while the tab holds a token (Core.createIdle), its
      // timer and whether the warning is shown.
      idle: null,
      idleTimer: null,
      idleWarn: false,
      // `{value}` of `previous_access` captured at sign-in (kept while only
      // a new one-time code is asked for); null before.
      prev: null,
      token: null,
      otp: null,
      // The console session id of the server's idle clock (new at every
      // sign-in that enters the token; memory only), the input time last
      // reported to the server and when the last request went out.
      session: null,
      reported: null,
      lastSent: 0,
      me: null,
      caps: null,
      view: null,
      signin: { key: null, params: {}, needOtp: false },
      clock: null,
      // Incremented at sign-in and sign-out: answers to requests of an
      // earlier session are dropped (see `api`).
      gen: 0
    };
    const client = Core.createClient(env.fetch, function () {
      const c = { token: S.token, otp: S.otp, session: S.session };
      if (S.idle !== null) {
        // Every request tells the server's idle clock how long ago the
        // last input was (the page's own refreshes report a growing time).
        const last = S.idle.lastInput();
        c.idleSecs = Math.max(0, (now() - last) / 1000);
        S.reported = last;
        S.lastSent = now();
      }
      return c;
    });

    /** `promise`, settled only while the session that started it lasts. */
    function current(promise) {
      const gen = S.gen;
      return new Promise(function (resolve, reject) {
        promise.then(function (v) { if (gen === S.gen) resolve(v); },
          function (e) { if (gen === S.gen) reject(e); });
      });
    }

    /** The API client of signed-in views. */
    const api = {
      get: function (path, query) { return current(client.get(path, query)); },
      getText: function (path, query) { return current(client.getText(path, query)); },
      post: function (path, body) { return current(client.post(path, body)); }
    };
    const R = {};

    // ---------------------------------------------------------- helpers

    function t(key, params) {
      return Core.translate(I18N, S.lang, key, params);
    }

    function append(el, child) {
      if (child === undefined || child === null || child === false) return;
      if (Array.isArray(child)) {
        for (const c of child) append(el, c);
      } else if (typeof child === 'object' && child.nodeType) {
        el.appendChild(child);
      } else {
        el.appendChild(doc.createTextNode(String(child)));
      }
    }

    /** An element with whitelisted attributes and text / element children. */
    function h(tag, attrs) {
      const el = doc.createElement(tag);
      if (attrs) {
        for (const k of Object.keys(attrs)) {
          const v = attrs[k];
          if (v === undefined || v === null || v === false) continue;
          if (PROPS.has(k)) {
            el[k] = v;
          } else if (ATTRS.has(k)) {
            el.setAttribute(k, v === true ? '' : Core.clean(v));
          } else {
            throw new Error('attribute not allowed: ' + k);
          }
        }
      }
      for (let i = 2; i < arguments.length; i++) append(el, arguments[i]);
      return el;
    }

    /** A data value as a text node ('-' when empty, unsafe characters removed). */
    function text(value, max) {
      const s = Core.display(value);
      return doc.createTextNode(max ? Core.truncate(s, max) : s);
    }

    function clear(el) {
      while (el.firstChild) el.removeChild(el.firstChild);
    }

    function on(el, type, fn) {
      el.addEventListener(type, fn);
      return el;
    }

    function button(label, cls, fn) {
      return on(h('button', { type: 'button', class: cls || 'secondary' }, label), 'click', fn);
    }

    function badge(kind, label) {
      return h('span', { class: 'badge badge-' + kind }, label);
    }

    /** A time from the API: local time, UTC in the title. */
    function time(iso) {
      if (iso === undefined || iso === null || iso === '') return text(null);
      return h('time', { datetime: iso, title: Core.formatUtc(iso) }, Core.formatLocal(iso));
    }

    function relative(iso) {
      const s = Core.secondsUntil(iso, now());
      if (Number.isNaN(s)) return '';
      return s > 0 ? t('time.in', { rel: Core.humanSecs(s) }) : t('time.ago', { rel: Core.humanSecs(-s) });
    }

    /** A table: `columns` = [label, ...], `rows` = [[cell, ...], ...]. */
    function table(columns, rows, caption) {
      const head = h('tr', null, columns.map(function (c) { return h('th', { scope: 'col' }, c); }));
      const body = h('tbody', null, rows.map(function (r) {
        return h('tr', null, r.map(function (c) { return h('td', null, c); }));
      }));
      return h('div', { class: 'table-wrap' },
        h('table', null, caption ? h('caption', null, caption) : null, h('thead', null, head), body));
    }

    /** Key / value rows of an object from the API (nested values as text). */
    function kvTable(pairs) {
      return h('div', { class: 'table-wrap' }, h('table', { class: 'kv' }, h('tbody', null,
        pairs.map(function (p) {
          return h('tr', null, h('th', { scope: 'row' }, p[0]), h('td', null, p[1]));
        }))));
    }

    /** Rows of an object; `labels` names known keys (others show the key itself). */
    function objectPairs(obj, labels) {
      if (!obj || typeof obj !== 'object') return [];
      return Object.keys(obj).map(function (k) {
        const v = obj[k];
        const label = labels && Object.prototype.hasOwnProperty.call(labels, k) ? labels[k] : text(k, 80);
        return [label, v !== null && typeof v === 'object' ? text(v, 400) : text(v)];
      });
    }

    /**
     * Any JSON value as a table, list or text: sections of `/admin/status`
     * this page does not know yet (added by a later version or another
     * component) are still shown, never dropped or trusted as markup.
     */
    function genericValue(v) {
      if (Array.isArray(v)) {
        if (v.length === 0) return h('p', { class: 'muted' }, t('common.none'));
        const rows = v.slice(0, 200);
        if (rows.every(function (x) { return x !== null && typeof x === 'object' && !Array.isArray(x); })) {
          const cols = [];
          for (const x of rows) {
            for (const k of Object.keys(x)) {
              if (cols.indexOf(k) < 0 && cols.length < 12) cols.push(k);
            }
          }
          return table(cols.map(function (c) { return text(c, 80); }), rows.map(function (x) {
            return cols.map(function (c) { return text(x[c], 200); });
          }));
        }
        return h('ul', { class: 'list' }, rows.map(function (x) { return h('li', null, text(x, 400)); }));
      }
      if (v !== null && typeof v === 'object') return kvTable(objectPairs(v));
      return h('p', null, text(v, 400));
    }

    function select(options, value, label, onChange) {
      const el = h('select', { 'aria-label': label },
        options.map(function (o) { return h('option', { value: o[0] }, o[1]); }));
      el.value = value;
      if (onChange) on(el, 'change', function () { onChange(el.value); });
      return el;
    }

    function field(label, control, hint) {
      return h('label', { class: 'field' }, h('span', { class: 'field-label' }, label), control,
        hint ? h('span', { class: 'hint' }, hint) : null);
    }

    function input(type, value, attrs, onInput) {
      const el = h('input', Object.assign({ type: type, value: value || '', spellcheck: 'false', autocomplete: 'off' }, attrs || {}));
      if (onInput) on(el, 'input', function () { onInput(el.value); });
      return el;
    }

    function errorBox() {
      return h('p', { class: 'error', role: 'alert', hidden: true });
    }

    function setMessage(box, message) {
      clear(box);
      if (message) {
        box.appendChild(doc.createTextNode(message));
        box.hidden = false;
      } else {
        box.hidden = true;
      }
    }

    function announce(message) {
      if (R.live) setMessage(R.live, message);
    }

    /** Handles a failed request: the session ends, or `box` explains. */
    function fail(err, box) {
      const d = Core.describeError(err);
      if (d.signOut) {
        signOut(d);
        return;
      }
      if (box) setMessage(box, t(d.key, d.params));
    }

    function nowLocalStamp() {
      return Core.formatLocal(Core.toIso(now()));
    }

    // ---------------------------------------------------------- shell

    function buildShell() {
      const root = doc.getElementById('app');
      clear(root);
      R.lang = select([['ko', '한국어'], ['en', 'English']], S.lang, t('hdr.language'), function (v) {
        S.lang = v === 'ko' ? 'ko' : 'en';
        renderAll();
        if (R.lang) R.lang.focus();
      });
      R.session = h('div', { class: 'session', hidden: true });
      R.signout = button(t('hdr.signout'), 'secondary', function () {
        signOut({ key: 'signin.signed_out', params: {}, needOtp: false }, true);
      });
      R.signout.hidden = true;
      R.nav = h('nav', { class: 'tabs', 'aria-label': t('nav.label'), hidden: true });
      R.idle = h('section', { class: 'idle-warning', 'aria-label': t('idle.label'), hidden: true });
      R.idleCount = null;
      R.main = h('main', { id: 'main', tabindex: '-1' });
      R.live = h('p', { class: 'live', role: 'status', 'aria-live': 'polite', hidden: true });
      const zone = timeZone();
      root.appendChild(h('header', { class: 'topbar' },
        h('div', { class: 'brand' }, h('strong', null, 'LLM Shield'), ' ', h('span', null, t('app.title')),
          S.node ? h('span', { class: 'node', title: t('hdr.node') }, text(S.node)) : null),
        R.session,
        h('div', { class: 'tools' }, R.lang, R.signout)));
      root.appendChild(R.idle);
      root.appendChild(R.nav);
      root.appendChild(R.live);
      root.appendChild(R.main);
      root.appendChild(h('footer', null,
        h('span', null, t('footer.times', { zone: zone, offset: Core.offsetLabel(Core.localOffset(now())) })),
        S.version ? h('span', null, t('footer.version', { version: S.version })) : null));
      doc.documentElement.setAttribute('lang', S.lang);
      doc.title = t('app.page_title');
      drawIdleWarning(null);
    }

    function timeZone() {
      try {
        return Intl.DateTimeFormat().resolvedOptions().timeZone || '';
      } catch (e) {
        return '';
      }
    }

    function renderSession() {
      clear(R.session);
      if (!S.me) {
        R.session.hidden = true;
        return;
      }
      const me = S.me;
      const parts = [
        h('span', null, t('hdr.signed_in_as'), ' ', h('strong', null, text(me.id))),
        badge('info', Core.display(me.role))
      ];
      if (me.expires_at) {
        parts.push(h('span', null, t('hdr.token_expires'), ' ', time(me.expires_at), ' (', relative(me.expires_at), ')'));
      } else {
        parts.push(h('span', null, t('hdr.token_no_expiry')));
      }
      if (me.mfa === true) {
        const left = me.mfa_session_expires_at ? Core.secondsUntil(me.mfa_session_expires_at, now()) : NaN;
        if (Number.isNaN(left)) {
          parts.push(h('span', null, t('hdr.mfa_on')));
        } else if (left > 0) {
          parts.push(h('span', { title: Core.formatUtc(me.mfa_session_expires_at) },
            t('hdr.mfa_left', { rel: Core.humanSecs(left) })));
        } else {
          parts.push(badge('warn', t('hdr.mfa_ended')));
        }
      } else if (me.mfa === false) {
        parts.push(h('span', null, t('hdr.mfa_off')));
      }
      const prev = S.prev ? S.prev.value : undefined;
      if (prev === null) {
        parts.push(h('span', { class: 'prev' }, t('hdr.prev_none')));
      } else if (prev) {
        parts.push(h('span', { class: 'prev' }, t('hdr.prev'), ' ', time(prev.ts), ' ',
          prev.clientIp ? t('hdr.prev_ip', { ip: Core.display(prev.clientIp) }) : t('hdr.prev_ip_unknown')));
      }
      append(R.session, parts);
      R.session.hidden = false;
    }

    function renderNav() {
      clear(R.nav);
      if (!S.caps) {
        R.nav.hidden = true;
        return;
      }
      for (const id of S.caps.views) {
        const b = button(t(VIEW_TITLES[id]), 'tab', function () { show(id); });
        if (id === S.view) b.setAttribute('aria-current', 'page');
        R.nav.appendChild(b);
      }
      R.nav.hidden = false;
    }

    function renderAll() {
      buildShell();
      if (S.me) {
        renderSession();
        renderNav();
        R.signout.hidden = false;
        drawView();
      } else {
        renderSignin();
      }
    }

    function drawView() {
      clear(R.main);
      const v = VIEWS[S.view];
      R.main.appendChild(h('h1', null, t(VIEW_TITLES[S.view])));
      v.render(R.main);
    }

    function show(id) {
      if (!S.caps || S.caps.views.indexOf(id) < 0) return;
      if (S.view && VIEWS[S.view].leave) VIEWS[S.view].leave();
      S.view = id;
      renderNav();
      drawView();
      VIEWS[id].enter();
      R.main.focus();
    }

    // ---------------------------------------------------------- sign-in

    function renderSignin() {
      clear(R.main);
      const box = errorBox();
      const token = input('password', S.token || '', {
        autocomplete: 'off', autocapitalize: 'off', 'aria-describedby': 'signin-note', required: true
      });
      const otp = input('text', '', {
        inputmode: 'numeric', autocomplete: 'one-time-code', maxlength: '8', placeholder: '123456'
      });
      const otpField = field(t('signin.otp'), otp, t('signin.otp_hint'));
      otpField.hidden = !S.signin.needOtp;
      const submit = h('button', { type: 'submit', class: 'primary' }, t('signin.submit'));
      const form = h('form', { class: 'signin', 'aria-label': t('signin.title') },
        h('h1', null, t('signin.title')),
        h('p', { id: 'signin-note', class: 'note' }, t('signin.note')),
        S.idleMinutes > 0 ? h('p', { class: 'note' }, t('signin.idle_note', { minutes: S.idleMinutes })) : null,
        field(t('signin.token'), token),
        otpField,
        h('div', { class: 'actions' }, submit),
        box);
      on(form, 'submit', function (ev) {
        ev.preventDefault();
        const tk = Core.checkToken(token.value);
        if (!tk.ok) {
          setMessage(box, t(tk.key));
          token.focus();
          return;
        }
        let code = null;
        if (!otpField.hidden) {
          const c = Core.checkOtp(otp.value);
          if (!c.ok) {
            setMessage(box, t(c.key));
            otp.focus();
            return;
          }
          code = c.value;
        }
        if (S.session === null) S.session = Core.newSessionId(env.random);
        if (S.session === null) {
          setMessage(box, t('signin.no_random'));
          return;
        }
        submit.disabled = true;
        setMessage(box, t('signin.checking'));
        S.token = tk.value;
        S.otp = code;
        idleStart();
        client.get('/admin/whoami').then(function (res) {
          // The code is good for the second-factor session: never sent again.
          S.otp = null;
          token.value = '';
          otp.value = '';
          signedIn(res.data);
        }, function (err) {
          S.otp = null;
          otp.value = '';
          submit.disabled = false;
          const d = Core.describeError(err);
          if (d.needOtp) {
            otpField.hidden = false;
            S.signin = { key: d.key, params: d.params, needOtp: true };
            setMessage(box, t(d.key, d.params));
            otp.focus();
            return;
          }
          // Refused (or no answer): the token is dropped, also from the field,
          // with what its earlier sign-in captured.
          S.token = null;
          S.session = null;
          S.prev = null;
          idleStop();
          token.value = '';
          otpField.hidden = true;
          S.signin = { key: d.key, params: d.params, needOtp: false };
          setMessage(box, t(d.key, d.params));
          token.focus();
        });
      });
      if (S.notice) {
        // Operator text, readable by anyone who reaches the listener: a
        // text node only (line breaks kept by the style sheet).
        R.main.appendChild(h('section', { class: 'notice', role: 'region', 'aria-label': t('signin.notice') },
          h('p', { class: 'notice-text' }, S.notice)));
      }
      R.main.appendChild(form);
      if (S.signin.key) setMessage(box, t(S.signin.key, S.signin.params));
      (S.signin.needOtp ? otp : token).focus();
    }

    function signedIn(me) {
      S.gen += 1;
      S.me = me && typeof me === 'object' ? me : {};
      S.caps = Core.capabilities(S.me);
      S.signin = { key: null, params: {}, needOtp: false };
      // The previous access as the first sign-in of this token found it;
      // a new code after the second-factor session ended keeps it.
      if (S.prev === null) S.prev = { value: Core.previousAccess(S.me) };
      resetViews();
      if (S.caps.views.length === 0) {
        signOut({ key: 'signin.no_views', params: {}, needOtp: false }, true);
        return;
      }
      idleStart();
      S.view = S.caps.views[0];
      renderAll();
      VIEWS[S.view].enter();
      if (S.clock === null) {
        S.clock = env.setInterval(function () {
          if (!idleCheck()) renderSession();
        }, CLOCK_MS);
      }
      announce(t('signin.welcome', { id: Core.display(S.me.id) }));
    }

    /**
     * Ends the session: forgets the code, the answers already shown and,
     * unless only a new one-time code is needed, the token. With
     * `endServerSession` (the sign-out button, the idle sign-out) it then
     * asks the server to end the token's second-factor session, with the
     * token it has just forgotten; the page does not wait for the answer.
     */
    function signOut(d, endServerSession) {
      const token = S.token;
      const session = S.session;
      const wasSignedIn = S.me !== null;
      if (S.view && VIEWS[S.view].leave) VIEWS[S.view].leave();
      if (S.clock !== null) {
        env.clearInterval(S.clock);
        S.clock = null;
      }
      S.gen += 1;
      const needOtp = !!(d && d.needOtp);
      if (!needOtp) {
        S.token = null;
        S.session = null;
        S.reported = null;
        S.prev = null;
        idleStop();
      }
      S.otp = null;
      S.me = null;
      S.caps = null;
      S.view = null;
      resetViews();
      S.signin = { key: d ? d.key : null, params: d ? d.params : {}, needOtp: needOtp };
      renderAll();
      if (endServerSession && token && wasSignedIn) {
        Core.endSession(env.fetch, token, {
          setTimeout: env.setTimeout, clearTimeout: env.clearTimeout, AbortController: env.AbortController
        }, session);
      }
    }

    // ---------------------------------------------------------- idle sign-out

    /**
     * Starts the idle clock while the tab holds a token (no-op when it runs
     * or `idle_minutes` is 0). Input listeners are passive and on the
     * capture phase; the clock is compared with the time on every tick and
     * whenever the page may come back from a hidden tab or a sleeping
     * computer.
     */
    function idleStart() {
      if (S.idle !== null || !(S.idleMinutes > 0)) return;
      S.idle = Core.createIdle(S.idleMinutes * 60000, now());
      S.idleWarn = false;
      if (win) {
        for (const type of INPUT_EVENTS) win.addEventListener(type, onInput, LISTEN);
        for (const type of RETURN_EVENTS) win.addEventListener(type, onReturn, RETURN);
      }
      doc.addEventListener('visibilitychange', onReturn, RETURN);
      S.idleTimer = env.setInterval(onReturn, IDLE_TICK_MS);
    }

    /** Stops the idle clock and removes its listeners and timer. */
    function idleStop() {
      if (S.idle === null) return;
      S.idle = null;
      if (win) {
        for (const type of INPUT_EVENTS) win.removeEventListener(type, onInput, LISTEN);
        for (const type of RETURN_EVENTS) win.removeEventListener(type, onReturn, RETURN);
      }
      doc.removeEventListener('visibilitychange', onReturn, RETURN);
      if (S.idleTimer !== null) env.clearInterval(S.idleTimer);
      S.idleTimer = null;
      if (S.idleWarn) {
        S.idleWarn = false;
        drawIdleWarning(null);
      }
    }

    /**
     * Compares the idle clock with the time: signs out when the limit has
     * passed (true), shows or updates the warning when it is due, removes
     * it otherwise.
     */
    function idleCheck() {
      if (S.idle === null) return false;
      const st = S.idle.state(now());
      if (st.phase === 'expired') {
        idleSignOut();
        return true;
      }
      const seconds = Math.ceil(st.remainingMs / 1000);
      if (st.phase === 'warn') {
        if (!S.idleWarn) {
          S.idleWarn = true;
          drawIdleWarning(seconds);
        } else if (R.idleCount) {
          clear(R.idleCount);
          R.idleCount.appendChild(doc.createTextNode(t('idle.countdown', { seconds: seconds })));
        }
      } else if (S.idleWarn) {
        S.idleWarn = false;
        drawIdleWarning(null);
      }
      return false;
    }

    function onReturn() {
      if (!idleCheck()) reportInput();
    }

    /**
     * Tells the server's idle clock about input it has not heard of when
     * the page has sent nothing for IDLE_REPORT_MS (any request reports it;
     * this one only when nothing else went out).
     */
    function reportInput() {
      if (S.idle === null || S.me === null || S.reported === null) return;
      if (S.idle.lastInput() <= S.reported) return;
      if (now() - S.lastSent < Core.IDLE_REPORT_MS) return;
      api.get('/admin/whoami').then(function () {}, function (err) { fail(err); });
    }

    /** Real input: signs out if the limit passed while away, else counts as activity. */
    function onInput() {
      if (S.idle === null) return;
      if (S.idle.input(now()) === 'expired') {
        idleSignOut();
        return;
      }
      if (S.idleWarn) idleCheck();
    }

    function idleSignOut() {
      signOut({ key: 'idle.signed_out', params: { minutes: S.idleMinutes }, needOtp: false }, true);
    }

    /**
     * The warning (`seconds` left; null: none): announced once by screen
     * readers when it appears (role alert); the countdown is a timer that
     * is not read out on every change.
     */
    function drawIdleWarning(seconds) {
      if (!R.idle) return;
      clear(R.idle);
      R.idleCount = null;
      if (!S.idleWarn || S.idle === null) {
        R.idle.hidden = true;
        return;
      }
      const secs = seconds !== null ? seconds : Math.ceil(S.idle.state(now()).remainingMs / 1000);
      R.idleCount = h('span', { role: 'timer', 'aria-live': 'off' }, t('idle.countdown', { seconds: secs }));
      const stay = button(t('idle.stay'), 'primary', function () {
        onInput();
        if (R.main) R.main.focus();
      });
      R.idle.appendChild(h('p', { role: 'alert' }, t('idle.warning', { seconds: secs })));
      R.idle.appendChild(h('p', { class: 'idle-count' }, R.idleCount));
      R.idle.appendChild(h('div', { class: 'actions' }, stay));
      R.idle.hidden = false;
    }

    // ---------------------------------------------------------- shared pieces

    function rangeControls(st, onChange) {
      const from = input('datetime-local', st.from, { step: '1' }, function (v) { st.from = v; });
      const to = input('datetime-local', st.to, { step: '1' }, function (v) { st.to = v; });
      const custom = h('span', { class: 'custom-range' }, field(t('form.from'), from), field(t('form.to'), to));
      custom.hidden = st.range !== 'custom';
      const choice = select(['1h', '24h', '7d', 'custom'].map(function (r) { return [r, t(RANGE_LABELS[r])]; }),
        st.range, t('form.range'), function (v) {
          st.range = v;
          custom.hidden = v !== 'custom';
          if (onChange) onChange();
        });
      return [field(t('form.range'), choice), custom];
    }

    function textFilter(st, key, label, attrs) {
      return field(label, input('text', st[key], attrs, function (v) { st[key] = v; }));
    }

    function selectFilter(st, key, label, values, labels) {
      const opts = [['', t('form.any')]].concat(values.map(function (v) {
        return [v, labels ? t(labels[v]) : v];
      }));
      return field(label, select(opts, st[key], label, function (v) { st[key] = v; }));
    }

    function limitFilter(st) {
      return field(t('form.limit'), select(LIMITS.map(function (l) { return [l, l]; }), st.limit, t('form.limit'),
        function (v) { st.limit = v; }));
    }

    /**
     * A paged list (cursor paging): `st.list` = {query, cursors, current,
     * items, next, loading}. `fetchPage(query)` returns the request
     * promise; `render(el)` draws it.
     */
    function newList() {
      return { query: null, cursors: [], current: null, items: null, next: null, loading: false };
    }

    function loadPage(st, path, cursor, redraw) {
      const list = st.list;
      list.loading = true;
      redraw();
      const q = Object.assign({}, list.query, { cursor: cursor || undefined });
      return api.get(path, q).then(function (res) {
        const data = res.data || {};
        list.items = Array.isArray(data.items) ? data.items : [];
        list.next = typeof data.next_cursor === 'string' && data.next_cursor ? data.next_cursor : null;
        list.current = cursor || null;
        list.loading = false;
        st.error = null;
        redraw();
      }, function (err) {
        list.loading = false;
        st.error = err;
        redraw();
      });
    }

    function pager(st, path, redraw) {
      const list = st.list;
      const page = list.cursors.length + 1;
      const prev = button(t('list.prev'), 'secondary', function () {
        loadPage(st, path, list.cursors.pop(), redraw);
      });
      prev.disabled = list.cursors.length === 0 || list.loading;
      const first = button(t('list.first'), 'secondary', function () {
        list.cursors = [];
        loadPage(st, path, null, redraw);
      });
      first.disabled = list.cursors.length === 0 || list.loading;
      const next = button(t('list.next'), 'secondary', function () {
        list.cursors.push(list.current);
        loadPage(st, path, list.next, redraw);
      });
      next.disabled = !list.next || list.loading;
      return h('div', { class: 'pager' }, first, prev, h('span', null, t('list.page', { page: page })), next);
    }

    /** Shows a list's error, loading state or emptiness; false when there is nothing to draw. */
    function listStatus(el, st, emptyKey) {
      if (st.error) {
        const box = errorBox();
        el.appendChild(box);
        fail(st.error, box);
        st.error = null;
        return false;
      }
      if (st.list.loading) {
        el.appendChild(h('p', { class: 'muted', 'aria-busy': 'true' }, t('common.loading')));
        return false;
      }
      if (st.list.items === null) return false;
      if (st.list.items.length === 0) {
        el.appendChild(h('p', { class: 'muted' }, t(emptyKey)));
        return false;
      }
      return true;
    }

    function clientCell(r) {
      const ip = r.client_ip || r.peer_ip || '-';
      let who = '';
      if (r.user_id) who = ' user:' + r.user_id;
      else if (r.key_id) who = ' key:' + r.key_id;
      return text(ip + who, 80);
    }

    function confirmPanel(opts) {
      const box = errorBox();
      const ok = h('button', { type: 'button', class: opts.danger ? 'danger' : 'primary' }, opts.confirm);
      const back = h('button', { type: 'button', class: 'secondary' }, t('common.back'));
      const panel = h('section', { class: 'confirm', role: 'group', 'aria-label': opts.title },
        h('h3', null, opts.title),
        opts.warn ? h('p', { class: 'warn' }, opts.warn) : null,
        kvTable(opts.rows),
        h('div', { class: 'actions' }, ok, back),
        box);
      on(ok, 'click', function () {
        ok.disabled = true;
        back.disabled = true;
        Promise.resolve(opts.run(box)).then(function () {
          ok.disabled = false;
          back.disabled = false;
        });
      });
      on(back, 'click', opts.back);
      return { panel: panel, focus: function () { back.focus(); } };
    }

    // ---------------------------------------------------------- views

    const VIEWS = {};

    function resetViews() {
      for (const id of Object.keys(VIEWS)) VIEWS[id].reset();
    }

    // ----- overview

    VIEWS.overview = (function () {
      let st;
      function reset() {
        if (st && st.timer !== null) env.clearInterval(st.timer);
        st = { status: null, stats: null, statusErr: null, statsErr: null, updated: null, auto: true,
          timer: null, statsRange: '24h', statsGroup: 'category', el: null, loading: false };
      }
      reset();

      function load() {
        if (!S.caps) return Promise.resolve();
        const jobs = [];
        st.loading = true;
        if (S.caps.can.status) {
          jobs.push(api.get('/admin/status').then(function (r) { st.status = r.data; st.statusErr = null; },
            function (e) { st.statusErr = e; }));
        }
        if (S.caps.can.stats) jobs.push(loadStats());
        return Promise.all(jobs).then(function () {
          st.loading = false;
          st.updated = now();
          redraw();
        });
      }

      function loadStats() {
        const range = Core.rangeQuery(st.statsRange, null, now());
        const q = { group_by: st.statsGroup, from: range.from };
        return api.get('/admin/stats', q).then(function (r) { st.stats = r.data; st.statsErr = null; },
          function (e) { st.statsErr = e; });
      }

      function tick() {
        // An automatic refresh is not activity, and never runs past the
        // idle limit (a timer may fire first after the computer slept).
        if (idleCheck() || doc.hidden || S.view !== 'overview') return;
        load();
      }

      function startTimer() {
        if (st.timer === null && st.auto) st.timer = env.setInterval(tick, REFRESH_MS);
      }

      function stopTimer() {
        if (st.timer !== null) {
          env.clearInterval(st.timer);
          st.timer = null;
        }
      }

      function render(main) {
        const refresh = button(t('common.refresh'), 'primary', function () { load(); });
        const auto = h('input', { type: 'checkbox', checked: st.auto });
        on(auto, 'change', function () {
          st.auto = auto.checked;
          if (st.auto) startTimer();
          else stopTimer();
        });
        const updated = h('span', { class: 'muted' });
        st.el = { status: h('section', { class: 'panel' }), stats: h('section', { class: 'panel' }), updated: updated };
        main.appendChild(h('div', { class: 'toolbar' }, refresh,
          h('label', { class: 'check' }, auto, ' ', t('ov.auto')), updated));
        main.appendChild(st.el.status);
        main.appendChild(st.el.stats);
        redraw();
      }

      function redraw() {
        if (!st.el || S.view !== 'overview') return;
        clear(st.el.updated);
        st.el.updated.appendChild(doc.createTextNode(st.loading && !st.updated ? t('common.loading')
          : st.updated ? t('ov.updated', { time: Core.formatLocal(Core.toIso(st.updated)) }) : ''));
        drawStatus(st.el.status);
        // A refused refresh (401) signs out while the status is drawn.
        if (S.view !== 'overview') return;
        drawStats(st.el.stats);
      }

      function drawStatus(el) {
        clear(el);
        if (!S.caps.can.status) {
          el.hidden = true;
          return;
        }
        el.hidden = false;
        el.appendChild(h('h2', null, t('ov.status')));
        if (st.statusErr) {
          const box = errorBox();
          el.appendChild(box);
          fail(st.statusErr, box);
          return;
        }
        const s = st.status;
        if (!s) {
          el.appendChild(h('p', { class: 'muted' }, t('common.loading')));
          return;
        }
        el.appendChild(h('p', { class: 'overall' }, s.ok === true
          ? [badge('ok', t('ov.ok')), ' ', t('ov.ok_text')]
          : [badge('bad', t('ov.not_ok')), ' ', t('ov.not_ok_text')]));
        if (s.halt && typeof s.halt === 'object') {
          // Kill switch: what is halted, first, so nobody misses it.
          const x = s.halt;
          el.appendChild(h('h3', null, t('ov.halt')));
          const global = Object.prototype.hasOwnProperty.call(HALT_SCOPES, x.global)
            ? badge(x.global === 'all' ? 'bad' : 'warn', t(HALT_SCOPES[x.global])) : badge('ok', t('common.no'));
          el.appendChild(kvTable([
            [t('ov.halt_global'), global],
            [t('ov.halt_failsafe'), x.failsafe === true ? badge('bad', t('common.yes')) : t('common.no')],
            [t('ov.halt_principals'), text((Number(x.principals_all) || 0) + (Number(x.principals_agents) || 0))],
            [t('ov.halt_persistence'), x.persistence === 'failed' ? badge('bad', Core.display(x.persistence))
              : text(x.persistence)]
          ]));
        }
        const comps = Array.isArray(s.components) ? s.components : [];
        el.appendChild(h('h3', null, t('ov.components')));
        if (comps.length === 0) {
          el.appendChild(h('p', { class: 'muted' }, t('ov.components_none')));
        } else {
          el.appendChild(table([t('col.component'), t('col.reason')], comps.map(function (c) {
            return [text(c && c.component), text(c && c.reason, 400)];
          })));
        }
        const hist = s.history && typeof s.history === 'object' ? s.history : null;
        if (hist) {
          el.appendChild(h('h3', null, t('ov.history')));
          const integrity = String(hist.integrity || '');
          el.appendChild(kvTable([
            [t('ov.history_mode'), hist.mode === 'durable' ? badge('ok', 'durable')
              : badge('bad', Core.display(hist.mode))],
            [t('ov.integrity'), [integrity === 'ok' ? badge('ok', 'ok')
              : badge(integrity === 'pending' ? 'warn' : 'bad', Core.display(integrity)),
            hist.integrity_reason ? [' ', text(hist.integrity_reason, 300)] : null]],
            [t('ov.disk_low'), hist.disk_low === true ? badge('bad', t('common.yes')) : t('common.no')]
          ].concat(objectPairs(hist.stats))));
          const degraded = Array.isArray(hist.degraded) ? hist.degraded : [];
          if (degraded.length) {
            el.appendChild(table([t('col.component'), t('col.reason'), t('col.since')], degraded.map(function (d) {
              return [text(d.component), text(d.reason, 300), time(d.since)];
            }), t('ov.degraded')));
          }
          const tasks = Array.isArray(hist.tasks) ? hist.tasks : [];
          if (tasks.length) {
            el.appendChild(table([t('col.task'), t('col.state'), t('col.restarts'), t('col.last_error')],
              tasks.map(function (k) {
                return [text(k.name), text(k.state), text(k.restarts), text(k.last_error, 200)];
              }), t('ov.tasks')));
          }
        }
        if (Array.isArray(s.siem)) {
          el.appendChild(h('h3', null, t('ov.siem')));
          if (s.siem.length === 0) {
            el.appendChild(h('p', { class: 'muted' }, t('common.none')));
          } else {
            el.appendChild(table([t('col.name'), t('col.transport'), t('col.connected'), t('col.queued'),
              t('col.sent'), t('col.dropped'), t('col.failed'), t('col.last_error')], s.siem.map(function (x) {
              return [text(x.name), text(x.transport),
                x.connected === true ? badge('ok', t('common.yes')) : badge('bad', t('common.no')),
                text(x.queued), text(x.sent), text(x.dropped), text(x.failed), text(x.last_error, 200)];
            })));
          }
        }
        if (s.cluster && typeof s.cluster === 'object') {
          el.appendChild(h('h3', null, t('ov.cluster')));
          el.appendChild(kvTable(objectPairs(s.cluster)));
        }
        if (s.inspect_cache && typeof s.inspect_cache === 'object') {
          el.appendChild(h('h3', null, t('ov.inspect_cache')));
          el.appendChild(kvTable(objectPairs(s.inspect_cache)));
        }
        if (s.access_records && typeof s.access_records === 'object') {
          el.appendChild(h('h3', null, t('ov.access_records')));
          el.appendChild(kvTable(objectPairs(s.access_records,
            { suppressed_refused_total: t('ov.suppressed') })));
        }
        if (s.notify && typeof s.notify === 'object') {
          el.appendChild(h('h3', null, t('ov.notify')));
          el.appendChild(kvTable(objectPairs(s.notify.stats)));
          const off = Array.isArray(s.notify.disabled_targets) ? s.notify.disabled_targets : [];
          if (off.length) {
            el.appendChild(table([t('col.target'), t('col.reason')], off.map(function (d) {
              return [text(d.target_id), text(d.reason, 300)];
            }), t('ov.disabled_targets')));
          }
        }
        for (const key of Object.keys(s)) {
          if (STATUS_KNOWN.indexOf(key) >= 0 || s[key] === null || s[key] === undefined) continue;
          el.appendChild(h('h3', null, text(key, 80)));
          el.appendChild(genericValue(s[key]));
        }
      }

      function drawStats(el) {
        clear(el);
        if (!S.caps.can.stats) {
          el.hidden = true;
          return;
        }
        el.hidden = false;
        el.appendChild(h('h2', null, t('ov.stats')));
        const range = select(['24h', '7d', '30d', 'all'].map(function (r) { return [r, t(RANGE_LABELS[r])]; }),
          st.statsRange, t('form.range'), function (v) { st.statsRange = v; loadStats().then(redraw); });
        const group = select([['category', t('ov.by_category')], ['key_id', t('ov.by_key')], ['day', t('ov.by_day')]],
          st.statsGroup, t('ov.group'), function (v) { st.statsGroup = v; loadStats().then(redraw); });
        el.appendChild(h('div', { class: 'filters' }, field(t('form.range'), range), field(t('ov.group'), group)));
        if (st.statsErr) {
          const box = errorBox();
          el.appendChild(box);
          fail(st.statsErr, box);
          return;
        }
        const items = st.stats && Array.isArray(st.stats.items) ? st.stats.items : null;
        if (!items) {
          el.appendChild(h('p', { class: 'muted' }, t('common.loading')));
          return;
        }
        if (items.length === 0) {
          el.appendChild(h('p', { class: 'muted' }, t('ov.stats_none')));
          return;
        }
        let total = 0;
        for (const i of items) total += Number(i.count) || 0;
        el.appendChild(table([t('col.key'), t('col.count')], items.map(function (i) {
          return [text(i.key === null || i.key === undefined ? t('ov.none_key') : i.key), text(i.count)];
        }).concat([[h('strong', null, t('ov.total')), h('strong', null, String(total))]])));
      }

      return {
        reset: reset,
        render: render,
        enter: function () { load(); startTimer(); },
        leave: function () { stopTimer(); st.el = null; }
      };
    })();

    // ----- security events

    VIEWS.events = (function () {
      let st;
      function defaults() {
        return { range: '24h', from: '', to: '', type: '', severity: '', ip: '', key_id: '', user_id: '',
          rule_id: '', limit: '50' };
      }
      function reset() {
        st = { f: defaults(), list: newList(), error: null, el: null, detail: null };
      }
      reset();

      function search(box) {
        const r = Core.rangeQuery(st.f.range, { from: st.f.from, to: st.f.to }, now());
        if (r.error) {
          setMessage(box, t(r.error));
          return;
        }
        setMessage(box, null);
        st.list = newList();
        st.list.query = { from: r.from, to: r.to, type: st.f.type, severity: st.f.severity, ip: st.f.ip,
          key_id: st.f.key_id, user_id: st.f.user_id, rule_id: st.f.rule_id, limit: st.f.limit };
        st.detail = null;
        drawDetail();
        loadPage(st, '/admin/events', null, drawList);
      }

      function render(main) {
        const box = errorBox();
        const form = h('form', { class: 'filters', 'aria-label': t('form.filters') },
          rangeControls(st.f),
          selectFilter(st.f, 'type', t('col.type'), EVENT_TYPES),
          selectFilter(st.f, 'severity', t('col.severity'), SEVERITIES, SEVERITY_LABELS),
          textFilter(st.f, 'ip', t('col.client_ip'), { placeholder: '10.0.0.7' }),
          textFilter(st.f, 'key_id', t('col.key_id')),
          textFilter(st.f, 'user_id', t('col.user_id')),
          textFilter(st.f, 'rule_id', t('col.rule'), { placeholder: 'en.ignore_previous' }),
          limitFilter(st.f),
          h('div', { class: 'actions' }, h('button', { type: 'submit', class: 'primary' }, t('common.search')),
            button(t('common.reset'), 'secondary', function () { st.f = defaults(); drawView(); })),
          box);
        on(form, 'submit', function (ev) { ev.preventDefault(); search(box); });
        st.el = { list: h('section', { class: 'panel', 'aria-label': t('ev.results') }), detail: h('section', { class: 'panel detail', hidden: true }) };
        main.appendChild(form);
        main.appendChild(st.el.list);
        main.appendChild(st.el.detail);
        drawList();
        drawDetail();
      }

      function drawList() {
        if (!st.el || S.view !== 'events') return;
        const el = st.el.list;
        clear(el);
        if (!listStatus(el, st, 'ev.none')) return;
        const canDetail = S.caps.can.eventDetail;
        el.appendChild(table([t('col.time'), t('col.type'), t('col.severity'), t('col.action'), t('col.rule'),
          t('col.client'), t('col.request'), t('col.reason'), canDetail ? t('col.detail') : null].filter(Boolean),
        st.list.items.map(function (e) {
          const reason = e.reason_text || e.summary || '';
          const row = [time(e.ts), text(e.type), sevBadge(e.severity), text(e.action), text(e.rule_id, 60),
            clientCell(e), text(e.request_id), h('span', { title: Core.clean(reason) }, text(reason, 160))];
          if (canDetail) {
            row.push(button(t('ev.show'), 'link', function () { openDetail(e.event_id || e.id); }));
          }
          return row;
        })));
        el.appendChild(pager(st, '/admin/events', drawList));
      }

      function sevBadge(sev) {
        const k = Object.prototype.hasOwnProperty.call(SEVERITY_BADGE, sev) ? SEVERITY_BADGE[sev] : 'muted';
        const label = SEVERITIES.indexOf(sev) >= 0 ? t(SEVERITY_LABELS[sev]) : Core.display(sev);
        return badge(k, label);
      }

      function openDetail(id) {
        if (typeof id !== 'string' || id === '') return;
        st.detail = { id: id, data: null, error: null, raw: null, rawStep: null };
        drawDetail();
        let path;
        try {
          path = '/admin/events/' + Core.pathSegment(id);
        } catch (e) {
          st.detail.error = new Core.ApiError(404, null, null);
          drawDetail();
          return;
        }
        api.get(path).then(function (r) {
          if (!st.detail || st.detail.id !== id) return;
          st.detail.data = r.data || {};
          drawDetail();
        }, function (err) {
          if (!st.detail || st.detail.id !== id) return;
          st.detail.error = err;
          drawDetail();
        });
        if (st.el) st.el.detail.focus();
      }

      function drawDetail() {
        if (!st.el || S.view !== 'events') return;
        const el = st.el.detail;
        clear(el);
        const d = st.detail;
        if (!d) {
          el.hidden = true;
          return;
        }
        el.hidden = false;
        el.setAttribute('tabindex', '-1');
        el.appendChild(h('div', { class: 'toolbar' }, h('h2', null, t('ev.detail'), ' ', h('code', null, text(d.id))),
          button(t('common.close'), 'secondary', function () { st.detail = null; drawDetail(); })));
        if (d.error) {
          const box = errorBox();
          el.appendChild(box);
          fail(d.error, box);
          return;
        }
        if (!d.data) {
          el.appendChild(h('p', { class: 'muted' }, t('common.loading')));
          return;
        }
        const e = d.data;
        const fields = [
          ['col.time', time(e.ts)], ['col.type', text(e.type)], ['col.severity', sevBadge(e.severity)],
          ['col.action', text(e.action)], ['col.stage', text(e.stage)], ['col.rule', text(e.rule_id)],
          ['col.category', text(e.category)], ['col.score', text(e.score)],
          ['col.client_ip', text(e.client_ip)], ['col.peer_ip', text(e.peer_ip)],
          ['col.key_id', text(e.key_id)], ['col.user_id', text(e.user_id)],
          ['col.model', text(e.model)], ['col.method', text(e.method)], ['col.path', text(e.path)],
          ['col.request', text(e.request_id)], ['col.user_agent', text(e.user_agent, 300)],
          ['col.reason', text(e.reason_text, 1000)], ['col.summary', text(e.summary, 1000)],
          ['col.block_target', text(e.block_target)], ['col.level', text(e.block_level)],
          ['col.until', time(e.block_until)], ['col.strikes', text(e.strike_count)],
          ['col.shadow', e.shadow === true ? t('common.yes') : t('common.no')],
          ['col.body_size', text(e.body_size)], ['col.prompt_tokens', text(e.prompt_tokens)]
        ];
        el.appendChild(kvTable(fields.map(function (f) { return [t(f[0]), f[1]]; })));
        const findings = Array.isArray(e.findings) ? e.findings : [];
        el.appendChild(h('h3', null, t('ev.findings')));
        if (findings.length === 0) {
          el.appendChild(h('p', { class: 'muted' }, t('common.none')));
        } else {
          el.appendChild(h('p', { class: 'note' }, t('ev.evidence_note')));
          el.appendChild(table(['#', t('col.detector'), t('col.rule'), t('col.category'), t('col.method'),
            t('col.score'), t('col.stage'), t('col.evidence')], findings.map(function (f) {
            return [text(f.idx), text(f.detector), text(f.rule_id), text(f.category), text(f.method),
              text(f.score), text(f.stage), h('span', { class: 'evidence' }, text(f.evidence, 500))];
          })));
        }
        const deliveries = Array.isArray(e.deliveries) ? e.deliveries : [];
        el.appendChild(h('h3', null, t('ev.deliveries')));
        if (deliveries.length === 0) {
          el.appendChild(h('p', { class: 'muted' }, t('common.none')));
        } else {
          el.appendChild(table([t('col.target'), t('col.status'), t('col.attempts'), t('col.http'),
            t('col.last_error'), t('col.delivered_at'), t('col.created_at')], deliveries.map(function (x) {
            return [text(x.target_url || x.target_id, 120), text(x.status), text(x.attempts),
              text(x.last_http_status), text(x.last_error, 200), time(x.delivered_at), time(x.created_at)];
          })));
        }
        if (S.caps.can.eventRaw) drawRaw(el, d);
      }

      function drawRaw(el, d) {
        el.appendChild(h('h3', null, t('ev.raw')));
        if (d.raw && d.raw.data) {
          const r = d.raw.data;
          el.appendChild(h('p', { class: 'warn' }, t('ev.raw_shown', { bytes: Core.display(r.bytes) })));
          el.appendChild(h('pre', { class: 'raw' }, doc.createTextNode(Core.clean(String(r.body || ''), true))));
          el.appendChild(button(t('ev.raw_hide'), 'secondary', function () { d.raw = null; drawDetail(); }));
          return;
        }
        if (d.rawStep === 'confirm') {
          const c = confirmPanel({
            title: t('ev.raw_confirm_title'),
            warn: t('ev.raw_warning'),
            rows: [[t('ev.detail'), text(d.id)]],
            confirm: t('ev.raw_show'),
            danger: true,
            back: function () { d.rawStep = null; drawDetail(); },
            run: function (box) {
              return api.get('/admin/events/' + Core.pathSegment(d.id) + '/raw').then(function (r) {
                d.raw = { data: r.data || {} };
                d.rawStep = null;
                drawDetail();
              }, function (err) { fail(err, box); });
            }
          });
          el.appendChild(c.panel);
          c.focus();
          return;
        }
        el.appendChild(h('p', { class: 'note' }, t('ev.raw_note')));
        el.appendChild(button(t('ev.raw_button'), 'secondary', function () { d.rawStep = 'confirm'; drawDetail(); }));
      }

      return {
        reset: reset,
        render: render,
        enter: function () {
          if (st.list.query === null) search(errorBox());
        },
        leave: function () { st.el = null; }
      };
    })();

    // ----- access records

    VIEWS.requests = (function () {
      let st;
      function defaults() {
        return { range: '24h', from: '', to: '', ip: '', key_id: '', user_id: '', model: '', verdict: '',
          status: '', limit: '50' };
      }
      function reset() {
        st = { f: defaults(), list: newList(), error: null, el: null };
      }
      reset();

      function search(box) {
        const r = Core.rangeQuery(st.f.range, { from: st.f.from, to: st.f.to }, now());
        if (r.error) {
          setMessage(box, t(r.error));
          return;
        }
        const status = st.f.status.trim();
        if (status !== '' && !/^[1-5]\d\d$/.test(status)) {
          setMessage(box, t('form.status_invalid'));
          return;
        }
        setMessage(box, null);
        st.list = newList();
        st.list.query = { from: r.from, to: r.to, ip: st.f.ip, key_id: st.f.key_id, user_id: st.f.user_id,
          model: st.f.model, verdict: st.f.verdict, status: status, limit: st.f.limit };
        loadPage(st, '/admin/requests', null, drawList);
      }

      function render(main) {
        const box = errorBox();
        const form = h('form', { class: 'filters', 'aria-label': t('form.filters') },
          rangeControls(st.f),
          textFilter(st.f, 'ip', t('col.client_ip'), { placeholder: '10.0.0.7' }),
          textFilter(st.f, 'key_id', t('col.key_id')),
          textFilter(st.f, 'user_id', t('col.user_id')),
          textFilter(st.f, 'model', t('col.model')),
          selectFilter(st.f, 'verdict', t('col.verdict'), VERDICTS, VERDICT_LABELS),
          textFilter(st.f, 'status', t('col.status'), { inputmode: 'numeric', maxlength: '3', size: '4', placeholder: '403' }),
          limitFilter(st.f),
          h('div', { class: 'actions' }, h('button', { type: 'submit', class: 'primary' }, t('common.search')),
            button(t('common.reset'), 'secondary', function () { st.f = defaults(); drawView(); })),
          box);
        on(form, 'submit', function (ev) { ev.preventDefault(); search(box); });
        main.appendChild(h('p', { class: 'note' }, t('rq.note')));
        st.el = { list: h('section', { class: 'panel', 'aria-label': t('rq.results') }) };
        main.appendChild(form);
        main.appendChild(st.el.list);
        drawList();
      }

      function drawList() {
        if (!st.el || S.view !== 'requests') return;
        const el = st.el.list;
        clear(el);
        if (!listStatus(el, st, 'rq.none')) return;
        el.appendChild(table([t('col.time'), t('col.verdict'), t('col.status'), t('col.client'), t('col.model'),
          t('col.path'), t('col.tokens'), t('col.latency'), t('col.request')], st.list.items.map(function (r) {
          const v = String(r.verdict || '');
          const label = VERDICTS.indexOf(v) >= 0 ? t(VERDICT_LABELS[v]) : Core.display(v);
          const tokens = r.prompt_tokens === null && r.completion_tokens === null ? '-'
            : Core.display(r.prompt_tokens) + '/' + Core.display(r.completion_tokens);
          return [time(r.ts), badge(VERDICT_BADGE[v] || 'muted', label), text(r.status), clientCell(r),
            text(r.model, 60), text(r.path, 60), text(tokens), text(r.latency_ms), text(r.request_id)];
        })));
        el.appendChild(pager(st, '/admin/requests', drawList));
      }

      return {
        reset: reset,
        render: render,
        enter: function () {
          if (st.list.query === null) search(errorBox());
        },
        leave: function () { st.el = null; }
      };
    })();

    // ----- blocks

    VIEWS.blocks = (function () {
      let st;
      function newHalt() {
        return { target: 'global', scope: 'agents', duration: 'indefinite', custom: '', until: '', note: '', step: 'form' };
      }

      function reset() {
        st = {
          active: null, activeErr: null,
          histTarget: '', list: newList(), error: null,
          block: { target: '', duration: '1h', custom: '', until: '', reason: '', step: 'form' },
          release: null,
          halts: null, haltsErr: null, halt: newHalt(), resume: null,
          el: null
        };
      }
      reset();

      function loadHalts() {
        if (!S.caps.can.halts) return Promise.resolve();
        return api.get('/admin/halts').then(function (r) {
          st.halts = r.data && Array.isArray(r.data.items) ? r.data.items : [];
          st.haltsErr = null;
          drawHalts();
        }, function (err) {
          st.haltsErr = err;
          drawHalts();
        });
      }

      function loadActive() {
        if (!S.caps.can.blocksActive) return Promise.resolve();
        return api.get('/admin/blocks').then(function (r) {
          st.active = r.data && Array.isArray(r.data.items) ? r.data.items : [];
          st.activeErr = null;
          drawActive();
        }, function (err) {
          st.activeErr = err;
          drawActive();
        });
      }

      function loadHistory() {
        if (!S.caps.can.blocksHistory) return Promise.resolve();
        st.list = newList();
        st.list.query = { target: st.histTarget, limit: '50' };
        return loadPage(st, '/admin/blocks/history', null, drawHistory);
      }

      function render(main) {
        st.el = {
          halts: h('section', { class: 'panel' }),
          resume: h('section', { class: 'panel', hidden: true }),
          haltForm: h('section', { class: 'panel' }),
          release: h('section', { class: 'panel', hidden: true }),
          active: h('section', { class: 'panel' }),
          create: h('section', { class: 'panel' }),
          history: h('section', { class: 'panel' })
        };
        main.appendChild(st.el.halts);
        main.appendChild(st.el.resume);
        main.appendChild(st.el.haltForm);
        main.appendChild(st.el.release);
        main.appendChild(st.el.active);
        main.appendChild(st.el.create);
        main.appendChild(st.el.history);
        drawHalts();
        drawResume();
        drawHaltForm();
        drawRelease();
        drawActive();
        drawCreate();
        drawHistory();
      }

      // Kill switch: the halts in effect, resume (release) and engage,
      // each after a confirmation.
      function drawHalts() {
        if (!st.el || S.view !== 'blocks') return;
        const el = st.el.halts;
        clear(el);
        if (!S.caps.can.halts) {
          el.hidden = true;
          return;
        }
        el.appendChild(h('div', { class: 'toolbar' }, h('h2', null, t('ha.title')),
          button(t('common.refresh'), 'secondary', function () { loadHalts(); })));
        if (st.haltsErr) {
          const box = errorBox();
          el.appendChild(box);
          fail(st.haltsErr, box);
          return;
        }
        if (st.halts === null) {
          el.appendChild(h('p', { class: 'muted' }, t('common.loading')));
          return;
        }
        if (st.halts.length === 0) {
          el.appendChild(h('p', { class: 'muted' }, t('ha.none')));
          return;
        }
        const canResume = S.caps.can.haltRelease;
        el.appendChild(table([t('col.target'), t('ha.scope'), t('ha.since'), t('col.until'), t('ha.origin'),
          t('col.actor'), t('col.note'), canResume ? t('col.actions') : null].filter(Boolean), st.halts.map(function (x) {
          const scope = Object.prototype.hasOwnProperty.call(HALT_SCOPES, x.scope)
            ? t(HALT_SCOPES[x.scope]) : Core.display(x.scope);
          const origin = Object.prototype.hasOwnProperty.call(HALT_ORIGINS, x.origin)
            ? t(HALT_ORIGINS[x.origin]) : Core.display(x.origin);
          const row = [h('code', null, text(x.target)), badge(x.scope === 'all' ? 'bad' : 'warn', scope), time(x.since),
            x.until ? h('span', null, time(x.until), ' (', relative(x.until), ')') : badge('warn', t('bl.indefinite')),
            text(origin), text(x.actor), text(x.note, 200)];
          if (canResume) {
            row.push(button(t('ha.resume'), 'secondary', function () {
              st.resume = { target: String(x.target || ''), note: '', step: 'form' };
              drawResume();
            }));
          }
          return row;
        })));
      }

      function drawResume() {
        if (!st.el || S.view !== 'blocks') return;
        const el = st.el.resume;
        clear(el);
        const r = st.resume;
        if (!r) {
          el.hidden = true;
          return;
        }
        el.hidden = false;
        if (r.step === 'confirm') {
          const c = confirmPanel({
            title: t('ha.resume_confirm_title'),
            rows: [[t('col.target'), h('code', null, text(r.target))], [t('bl.note'), text(r.note)]],
            confirm: t('ha.resume_run'),
            back: function () { r.step = 'form'; drawResume(); },
            run: function (box) {
              let path;
              try {
                path = '/admin/halts/' + Core.pathSegment(r.target) + '/release';
              } catch (e) {
                setMessage(box, t('form.target_invalid'));
                return null;
              }
              return api.post(path, { note: r.note }).then(function () {
                announce(t('ha.resumed', { target: Core.display(r.target) }));
                st.resume = null;
                drawResume();
                loadHalts();
              }, function (err) { fail(err, box); });
            }
          });
          el.appendChild(c.panel);
          c.focus();
          return;
        }
        const box = errorBox();
        const note = h('textarea', { rows: '2', maxlength: String(Core.MAX_NOTE), required: true });
        note.value = r.note;
        on(note, 'input', function () { r.note = note.value; });
        const form = h('form', { class: 'stack', 'aria-label': t('ha.resume_title') },
          h('h2', null, t('ha.resume_title'), ' ', h('code', null, text(r.target))),
          field(t('bl.note'), note, t('bl.note_hint')),
          h('div', { class: 'actions' }, h('button', { type: 'submit', class: 'primary' }, t('common.continue')),
            button(t('common.cancel'), 'secondary', function () { st.resume = null; drawResume(); })),
          box);
        on(form, 'submit', function (ev) {
          ev.preventDefault();
          const n = Core.checkNote(note.value);
          if (!n.ok) {
            setMessage(box, t(n.key, { max: Core.MAX_NOTE }));
            note.focus();
            return;
          }
          r.note = n.value;
          r.step = 'confirm';
          drawResume();
        });
        el.appendChild(form);
        note.focus();
      }

      function drawHaltForm() {
        if (!st.el || S.view !== 'blocks') return;
        const el = st.el.haltForm;
        clear(el);
        if (!S.caps.can.haltEngage) {
          el.hidden = true;
          return;
        }
        const x = st.halt;
        el.appendChild(h('h2', null, t('ha.engage')));
        if (x.step === 'confirm') {
          const c = confirmPanel({
            title: t('ha.engage_confirm_title'),
            warn: x.normalized === 'global'
              ? t(x.scope === 'all' ? 'ha.global_all_warning' : 'ha.global_agents_warning') : null,
            rows: [[t('col.target'), h('code', null, text(x.normalized))], [t('ha.scope'), t(HALT_SCOPES[x.scope])],
              [t('bl.duration'), blockSummary(x)], [t('bl.note'), text(x.note)]],
            confirm: t('ha.engage_run'),
            danger: true,
            back: function () { x.step = 'form'; drawHaltForm(); },
            run: function (box) {
              const body = { target: x.normalized, scope: x.scope, note: x.note };
              if (x.duration === 'until') body.until = x.untilIso;
              else if (x.duration !== 'indefinite') body.duration_secs = x.secs;
              return api.post('/admin/halts', body).then(function (res) {
                const data = res.data || {};
                announce(t('ha.engaged', { target: Core.display(data.target || x.normalized) }));
                st.halt = newHalt();
                drawHaltForm();
                loadHalts();
              }, function (err) { fail(err, box); });
            }
          });
          el.appendChild(c.panel);
          c.focus();
          return;
        }
        const box = errorBox();
        const target = input('text', x.target, { placeholder: 'global', required: true },
          function (v) { x.target = v; });
        const scope = select(Object.keys(HALT_SCOPES).map(function (k) { return [k, t(HALT_SCOPES[k])]; }),
          x.scope, t('ha.scope'), function (v) { x.scope = v; });
        const custom = input('text', x.custom, { placeholder: '90m, 12h, 3d', size: '8' }, function (v) { x.custom = v; });
        const customField = field(t('dur.custom'), custom, t('bl.duration_hint'));
        customField.hidden = x.duration !== 'custom';
        const until = input('datetime-local', x.until, { step: '1' }, function (v) { x.until = v; });
        const untilField = field(t('dur.until'), until);
        untilField.hidden = x.duration !== 'until';
        const duration = select(Object.keys(DURATIONS).map(function (d) { return [d, t(DURATIONS[d])]; }),
          x.duration, t('bl.duration'), function (v) {
            x.duration = v;
            customField.hidden = v !== 'custom';
            untilField.hidden = v !== 'until';
          });
        const note = h('textarea', { rows: '2', maxlength: String(Core.MAX_NOTE), required: true });
        note.value = x.note;
        on(note, 'input', function () { x.note = note.value; });
        const form = h('form', { class: 'filters', 'aria-label': t('ha.engage') },
          field(t('col.target'), target, t('ha.target_hint')),
          field(t('ha.scope'), scope, t('ha.scope_hint')),
          field(t('bl.duration'), duration), customField, untilField,
          field(t('bl.note'), note, t('bl.note_hint')),
          h('div', { class: 'actions' }, h('button', { type: 'submit', class: 'primary' }, t('common.continue'))),
          box);
        on(form, 'submit', function (ev) {
          ev.preventDefault();
          const normalized = Core.normalizeHaltTarget(x.target);
          if (!normalized) {
            setMessage(box, t('form.target_invalid'));
            target.focus();
            return;
          }
          const n = Core.checkNote(x.note);
          if (!n.ok) {
            setMessage(box, t(n.key, { max: Core.MAX_NOTE }));
            note.focus();
            return;
          }
          let secs = null;
          let untilIso = null;
          if (x.duration === 'custom') {
            secs = Core.parseDuration(x.custom);
            if (secs === null) {
              setMessage(box, t('form.duration_invalid'));
              custom.focus();
              return;
            }
          } else if (x.duration === 'until') {
            untilIso = Core.localInputToIso(x.until);
            if (!untilIso || Date.parse(untilIso) <= now()) {
              setMessage(box, t('form.until_invalid'));
              until.focus();
              return;
            }
          } else if (x.duration !== 'indefinite') {
            secs = Core.parseDuration(x.duration);
          }
          x.normalized = normalized;
          x.note = n.value;
          x.secs = secs;
          x.untilIso = untilIso;
          x.step = 'confirm';
          drawHaltForm();
        });
        el.appendChild(form);
      }

      function drawActive() {
        if (!st.el || S.view !== 'blocks') return;
        const el = st.el.active;
        clear(el);
        if (!S.caps.can.blocksActive) {
          el.hidden = true;
          return;
        }
        el.appendChild(h('div', { class: 'toolbar' }, h('h2', null, t('bl.active')),
          button(t('common.refresh'), 'secondary', function () { loadActive(); })));
        if (st.activeErr) {
          const box = errorBox();
          el.appendChild(box);
          fail(st.activeErr, box);
          return;
        }
        if (st.active === null) {
          el.appendChild(h('p', { class: 'muted' }, t('common.loading')));
          return;
        }
        if (st.active.length === 0) {
          el.appendChild(h('p', { class: 'muted' }, t('bl.none')));
          return;
        }
        const canRelease = S.caps.can.blockRelease;
        el.appendChild(table([t('col.target'), t('col.scope'), t('col.level'), t('col.until'), t('col.strikes'),
          t('col.suppressed_hits'), canRelease ? t('col.actions') : null].filter(Boolean), st.active.map(function (b) {
          const scope = Object.prototype.hasOwnProperty.call(SCOPE_LABELS, b.scope)
            ? t(SCOPE_LABELS[b.scope], { ip: Core.display(b.ip) }) : Core.display(b.scope);
          const row = [h('code', null, text(b.target)), text(scope), text(b.level),
            b.until ? h('span', null, time(b.until), ' (', relative(b.until), ')') : badge('warn', t('bl.indefinite')),
            text(b.strike_count), text(b.suppressed_hits)];
          if (canRelease) {
            row.push(button(t('bl.release'), 'secondary', function () {
              st.release = { target: String(b.target || ''), note: '', forgive: false, step: 'form' };
              drawRelease();
            }));
          }
          return row;
        })));
      }

      function drawRelease() {
        if (!st.el || S.view !== 'blocks') return;
        const el = st.el.release;
        clear(el);
        const r = st.release;
        if (!r) {
          el.hidden = true;
          return;
        }
        el.hidden = false;
        if (r.step === 'confirm') {
          const c = confirmPanel({
            title: t('bl.release_confirm_title'),
            rows: [[t('col.target'), h('code', null, text(r.target))], [t('bl.note'), text(r.note)],
              [t('bl.forgive'), r.forgive ? t('common.yes') : t('common.no')]],
            confirm: t('bl.release_run'),
            back: function () { r.step = 'form'; drawRelease(); },
            run: function (box) {
              let path;
              try {
                path = '/admin/blocks/' + Core.pathSegment(r.target) + (r.forgive ? '/forgive' : '/release');
              } catch (e) {
                setMessage(box, t('form.target_invalid'));
                return null;
              }
              return api.post(path, { note: r.note }).then(function () {
                announce(t('bl.released', { target: Core.display(r.target) }));
                st.release = null;
                drawRelease();
                loadActive();
                loadHistory();
              }, function (err) { fail(err, box); });
            }
          });
          el.appendChild(c.panel);
          c.focus();
          return;
        }
        const box = errorBox();
        const note = h('textarea', { rows: '2', maxlength: String(Core.MAX_NOTE), required: true });
        note.value = r.note;
        on(note, 'input', function () { r.note = note.value; });
        const forgive = h('input', { type: 'checkbox', checked: r.forgive });
        forgive.disabled = !S.caps.can.blockForgive;
        on(forgive, 'change', function () { r.forgive = forgive.checked; });
        const form = h('form', { class: 'stack', 'aria-label': t('bl.release_title') },
          h('h2', null, t('bl.release_title'), ' ', h('code', null, text(r.target))),
          field(t('bl.note'), note, t('bl.note_hint')),
          h('label', { class: 'check' }, forgive, ' ', t('bl.forgive_label')),
          h('div', { class: 'actions' }, h('button', { type: 'submit', class: 'primary' }, t('common.continue')),
            button(t('common.cancel'), 'secondary', function () { st.release = null; drawRelease(); })),
          box);
        on(form, 'submit', function (ev) {
          ev.preventDefault();
          const n = Core.checkNote(note.value);
          if (!n.ok) {
            setMessage(box, t(n.key, { max: Core.MAX_NOTE }));
            note.focus();
            return;
          }
          r.note = n.value;
          r.step = 'confirm';
          drawRelease();
        });
        el.appendChild(form);
        note.focus();
      }

      function blockSummary(b) {
        if (b.duration === 'indefinite') return t('bl.summary_indefinite');
        if (b.duration === 'until') return t('bl.summary_until', { time: Core.formatLocal(b.untilIso) });
        return t('bl.summary_for', { rel: Core.humanSecs(b.secs) });
      }

      function drawCreate() {
        if (!st.el || S.view !== 'blocks') return;
        const el = st.el.create;
        clear(el);
        if (!S.caps.can.blockCreate) {
          el.hidden = true;
          return;
        }
        const b = st.block;
        el.appendChild(h('h2', null, t('bl.create')));
        if (b.step === 'confirm') {
          const c = confirmPanel({
            title: t('bl.create_confirm_title'),
            warn: b.duration === 'indefinite' ? t('bl.indefinite_warning') : null,
            rows: [[t('col.target'), h('code', null, text(b.normalized))], [t('bl.duration'), blockSummary(b)],
              [t('bl.reason'), text(b.reason)]],
            confirm: t('bl.create_run'),
            danger: true,
            back: function () { b.step = 'form'; drawCreate(); },
            run: function (box) {
              const body = { target: b.normalized, reason: b.reason };
              if (b.duration === 'until') body.until = b.untilIso;
              else if (b.duration !== 'indefinite') body.duration_secs = b.secs;
              return api.post('/admin/blocks', body).then(function (res) {
                const data = res.data || {};
                announce(t('bl.created', { target: Core.display(data.target || b.normalized) }));
                st.block = { target: '', duration: '1h', custom: '', until: '', reason: '', step: 'form' };
                drawCreate();
                loadActive();
                loadHistory();
              }, function (err) { fail(err, box); });
            }
          });
          el.appendChild(c.panel);
          c.focus();
          return;
        }
        const box = errorBox();
        const target = input('text', b.target, { placeholder: 'ip:10.0.0.7', required: true },
          function (v) { b.target = v; });
        const custom = input('text', b.custom, { placeholder: '90m, 12h, 3d', size: '8' }, function (v) { b.custom = v; });
        const customField = field(t('dur.custom'), custom, t('bl.duration_hint'));
        customField.hidden = b.duration !== 'custom';
        const until = input('datetime-local', b.until, { step: '1' }, function (v) { b.until = v; });
        const untilField = field(t('dur.until'), until);
        untilField.hidden = b.duration !== 'until';
        const duration = select(Object.keys(DURATIONS).map(function (d) { return [d, t(DURATIONS[d])]; }),
          b.duration, t('bl.duration'), function (v) {
            b.duration = v;
            customField.hidden = v !== 'custom';
            untilField.hidden = v !== 'until';
          });
        const reason = h('textarea', { rows: '2', maxlength: String(Core.MAX_NOTE), required: true });
        reason.value = b.reason;
        on(reason, 'input', function () { b.reason = reason.value; });
        const form = h('form', { class: 'filters', 'aria-label': t('bl.create') },
          field(t('col.target'), target, t('bl.target_hint')),
          field(t('bl.duration'), duration), customField, untilField,
          field(t('bl.reason'), reason, t('bl.note_hint')),
          h('div', { class: 'actions' }, h('button', { type: 'submit', class: 'primary' }, t('common.continue'))),
          box);
        on(form, 'submit', function (ev) {
          ev.preventDefault();
          const normalized = Core.normalizeTarget(b.target);
          if (!normalized) {
            setMessage(box, t('form.target_invalid'));
            target.focus();
            return;
          }
          const n = Core.checkNote(b.reason);
          if (!n.ok) {
            setMessage(box, t(n.key, { max: Core.MAX_NOTE }));
            reason.focus();
            return;
          }
          let secs = null;
          let untilIso = null;
          if (b.duration === 'custom') {
            secs = Core.parseDuration(b.custom);
            if (secs === null) {
              setMessage(box, t('form.duration_invalid'));
              custom.focus();
              return;
            }
          } else if (b.duration === 'until') {
            untilIso = Core.localInputToIso(b.until);
            if (!untilIso || Date.parse(untilIso) <= now()) {
              setMessage(box, t('form.until_invalid'));
              until.focus();
              return;
            }
          } else if (b.duration !== 'indefinite') {
            secs = Core.parseDuration(b.duration);
          }
          b.normalized = normalized;
          b.reason = n.value;
          b.secs = secs;
          b.untilIso = untilIso;
          b.step = 'confirm';
          drawCreate();
        });
        el.appendChild(form);
      }

      function drawHistory() {
        if (!st.el || S.view !== 'blocks') return;
        const el = st.el.history;
        clear(el);
        if (!S.caps.can.blocksHistory) {
          el.hidden = true;
          return;
        }
        el.appendChild(h('h2', null, t('bl.history')));
        const target = input('text', st.histTarget, { placeholder: 'ip:10.0.0.7' }, function (v) { st.histTarget = v; });
        const form = h('form', { class: 'filters', 'aria-label': t('bl.history') },
          field(t('col.target'), target, t('bl.history_hint')),
          h('div', { class: 'actions' }, h('button', { type: 'submit', class: 'primary' }, t('common.search'))));
        on(form, 'submit', function (ev) { ev.preventDefault(); loadHistory(); });
        el.appendChild(form);
        if (!listStatus(el, st, 'bl.history_none')) return;
        el.appendChild(table([t('col.time'), t('col.action'), t('col.target'), t('col.level'), t('col.until'),
          t('col.actor'), t('col.note'), t('col.request')], st.list.items.map(function (r) {
          return [time(r.ts), text(r.action), h('code', null, text(r.target)), text(r.level), time(r.until),
            text(r.actor), text(r.note, 200), text(r.request_id)];
        })));
        el.appendChild(pager(st, '/admin/blocks/history', drawHistory));
      }

      return {
        reset: reset,
        render: render,
        enter: function () {
          if (st.halts === null) loadHalts();
          if (st.active === null) loadActive();
          if (st.list.query === null) loadHistory();
        },
        leave: function () { st.el = null; }
      };
    })();

    // ----- audit trail

    VIEWS.audit = (function () {
      let st;
      function reset() {
        st = { rows: null, error: null, limit: '100', deniedOnly: false, verify: null, verifyErr: null,
          verifying: false, el: null };
      }
      reset();

      function loadLog() {
        if (!S.caps.can.accessLog) return Promise.resolve();
        st.rows = null;
        drawLog();
        return api.get('/admin/audit/access-log', { limit: st.limit }).then(function (r) {
          st.rows = r.data && Array.isArray(r.data.items) ? r.data.items : [];
          st.error = null;
          drawLog();
        }, function (err) {
          st.error = err;
          st.rows = [];
          drawLog();
        });
      }

      function runVerify() {
        st.verifying = true;
        st.verify = null;
        st.verifyErr = null;
        drawVerify();
        return api.get('/admin/audit/verify').then(function (r) {
          st.verifying = false;
          st.verify = r.data || {};
          drawVerify();
        }, function (err) {
          st.verifying = false;
          st.verifyErr = err;
          drawVerify();
        });
      }

      function render(main) {
        st.el = { verify: h('section', { class: 'panel' }), log: h('section', { class: 'panel' }) };
        main.appendChild(h('p', { class: 'note' }, t('au.note')));
        main.appendChild(st.el.verify);
        main.appendChild(st.el.log);
        drawVerify();
        drawLog();
      }

      function drawVerify() {
        if (!st.el || S.view !== 'audit') return;
        const el = st.el.verify;
        clear(el);
        if (!S.caps.can.verify) {
          el.hidden = true;
          return;
        }
        const run = button(t('au.verify_run'), 'primary', function () { runVerify(); });
        run.disabled = st.verifying;
        el.appendChild(h('div', { class: 'toolbar' }, h('h2', null, t('au.verify')), run));
        el.appendChild(h('p', { class: 'note' }, t('au.verify_note')));
        if (st.verifying) {
          el.appendChild(h('p', { class: 'muted', 'aria-busy': 'true' }, t('au.verifying')));
          return;
        }
        if (st.verifyErr) {
          const box = errorBox();
          el.appendChild(box);
          fail(st.verifyErr, box);
          return;
        }
        const v = st.verify;
        if (!v) return;
        el.appendChild(h('p', { class: 'overall', role: 'status' }, v.ok === true
          ? [badge('ok', t('au.chain_ok')), ' ', t('au.chain_ok_text')]
          : [badge('bad', t('au.chain_broken')), ' ', t('au.chain_broken_text')]));
        const rows = [
          [t('au.checked'), text(v.checked)],
          [t('au.seq_range'), text(Core.display(v.first_seq) + ' - ' + Core.display(v.last_seq))]
        ];
        if (v.ok !== true) {
          rows.push([t('au.broken_seq'), text(v.broken_seq)]);
          rows.push([t('au.broken_event'), text(v.broken_event_id)]);
          rows.push([t('col.reason'), text(v.reason, 500)]);
        }
        rows.push([t('au.incremental'), v.incremental === true ? t('common.yes') : t('common.no')]);
        if (v.checkpoint_seq !== null && v.checkpoint_seq !== undefined) {
          rows.push([t('au.checkpoint'), [text(v.checkpoint_seq), ' ', time(v.checkpoint_ts)]]);
        }
        el.appendChild(kvTable(rows));
        const tables = Array.isArray(v.tables) ? v.tables : [];
        if (tables.length) {
          el.appendChild(table([t('au.chain'), t('col.result'), t('au.checked'), t('au.broken_seq'), t('col.reason')],
            tables.map(function (x) {
              // The chain's own name stays visible: it is what the API, the
              // logs and the guides call it.
              const label = Object.prototype.hasOwnProperty.call(CHAIN_TITLES, x.chain)
                ? [t(CHAIN_TITLES[x.chain]), ' (', text(x.chain), ')'] : text(x.chain);
              // Access records from before the chain existed are listed
              // but not covered: said here, never shown as damage.
              const legacy = typeof x.legacy_unchained === 'number' && x.legacy_unchained > 0
                ? t('au.legacy_unchained', { n: String(x.legacy_unchained) }) : null;
              const note = x.reason ? [text(x.reason, 300), legacy ? ' ' : null, legacy] : (legacy || text(x.reason, 300));
              return [label, x.ok === true ? badge('ok', t('au.chain_ok')) : badge('bad', t('au.chain_broken')),
                text(x.checked), text(x.broken_seq), note];
            })));
        }
      }

      function drawLog() {
        if (!st.el || S.view !== 'audit') return;
        const el = st.el.log;
        clear(el);
        if (!S.caps.can.accessLog) {
          el.hidden = true;
          return;
        }
        el.appendChild(h('h2', null, t('au.log')));
        const limit = select(['50', '100', '500'].map(function (l) { return [l, l]; }), st.limit, t('form.limit'),
          function (v) { st.limit = v; });
        const denied = h('input', { type: 'checkbox', checked: st.deniedOnly });
        on(denied, 'change', function () { st.deniedOnly = denied.checked; drawLog(); });
        const form = h('form', { class: 'filters', 'aria-label': t('au.log') },
          field(t('form.limit'), limit),
          h('label', { class: 'check' }, denied, ' ', t('au.denied_only')),
          h('div', { class: 'actions' }, h('button', { type: 'submit', class: 'primary' }, t('common.refresh'))));
        on(form, 'submit', function (ev) { ev.preventDefault(); loadLog(); });
        el.appendChild(form);
        if (st.error) {
          const box = errorBox();
          el.appendChild(box);
          fail(st.error, box);
          st.error = null;
          return;
        }
        if (st.rows === null) {
          el.appendChild(h('p', { class: 'muted' }, t('common.loading')));
          return;
        }
        const rows = st.deniedOnly ? st.rows.filter(function (r) { return r.admin_id !== '-' && r.status === 403; })
          : st.rows;
        if (rows.length === 0) {
          el.appendChild(h('p', { class: 'muted' }, t('au.none')));
          return;
        }
        el.appendChild(table([t('col.time'), t('col.admin_id'), t('col.client_ip'), t('col.endpoint'), t('col.query'),
          t('col.status')], rows.map(function (r) {
          const status = r.status === null || r.status === undefined ? t('au.pending_status') : r.status;
          return [time(r.ts), text(r.admin_id), text(r.client_ip), text(r.endpoint, 120), text(r.query, 200),
            r.status === 403 ? badge('bad', '403') : text(status)];
        })));
      }

      return {
        reset: reset,
        render: render,
        enter: function () {
          if (st.rows === null) loadLog();
        },
        leave: function () { st.el = null; }
      };
    })();

    // ----- configuration reload

    VIEWS.reload = (function () {
      let st;
      function reset() {
        st = { step: 'idle', report: null, error: null, el: null };
      }
      reset();

      function render(main) {
        st.el = h('section', { class: 'panel' });
        main.appendChild(st.el);
        draw();
      }

      function list(title, items, kind) {
        const arr = Array.isArray(items) ? items : [];
        return [h('h3', null, title, ' (' + arr.length + ')'),
          arr.length === 0 ? h('p', { class: 'muted' }, t('common.none'))
            : h('ul', { class: kind ? 'list-' + kind : 'list' }, arr.map(function (x) { return h('li', null, text(x, 500)); }))];
      }

      function draw() {
        if (!st.el || S.view !== 'reload') return;
        const el = st.el;
        clear(el);
        el.appendChild(h('p', { class: 'note' }, t('rl.note')));
        if (st.step === 'confirm') {
          const c = confirmPanel({
            title: t('rl.confirm_title'),
            warn: t('rl.confirm_warn'),
            rows: [[t('rl.trigger'), text(S.me ? 'admin:' + S.me.id : '')]],
            confirm: t('rl.run'),
            back: function () { st.step = 'idle'; draw(); },
            run: function (box) {
              return api.post('/admin/reload', {}).then(function (r) {
                st.report = r.data || {};
                st.step = 'idle';
                draw();
              }, function (err) {
                if (err && err.status === 422 && err.body) {
                  st.report = err.body;
                  st.step = 'idle';
                  draw();
                  return;
                }
                fail(err, box);
              });
            }
          });
          el.appendChild(c.panel);
          c.focus();
          return;
        }
        el.appendChild(h('div', { class: 'actions' },
          button(t('rl.start'), 'primary', function () { st.step = 'confirm'; draw(); })));
        const r = st.report;
        if (!r) return;
        const applied = r.outcome === 'applied';
        el.appendChild(h('h2', null, t('rl.result')));
        el.appendChild(h('p', { class: 'overall', role: 'status' }, applied
          ? [badge('ok', t('rl.applied')), ' ', t('rl.applied_text')]
          : [badge('bad', t('rl.rejected')), ' ', t('rl.rejected_text')]));
        el.appendChild(kvTable([
          [t('rl.config'), text(r.config)], [t('rl.trigger'), text(r.trigger)],
          [t('rl.duration'), text(Core.display(r.duration_ms) + ' ms')]
        ]));
        if (!applied && r.error) {
          el.appendChild(h('h3', null, t('rl.error')));
          el.appendChild(h('pre', { class: 'raw' }, doc.createTextNode(Core.clean(String(r.error), true))));
        }
        append(el, list(t('rl.applied_keys'), r.applied));
        append(el, list(t('rl.restart_keys'), r.restart_required, 'warn'));
        append(el, list(t('rl.warnings'), r.warnings, 'warn'));
      }

      return { reset: reset, render: render, enter: function () {}, leave: function () { st.el = null; } };
    })();

    // ----- report export

    /**
     * Offers `content` (built by the page from API answers) as a download
     * named `name`. The one place that gives an element a URL, and only a
     * blob: URL the page has just made from its own Blob; it is revoked
     * right after the click.
     */
    function saveFile(content, name, type) {
      const blob = new env.Blob([content], { type: type });
      const link = doc.createElement('a');
      link.download = name;
      const blobUrl = env.createObjectURL(blob);
      link.href = blobUrl;
      link.hidden = true;
      doc.body.appendChild(link);
      link.click();
      doc.body.removeChild(link);
      env.revokeObjectURL(blobUrl);
    }

    VIEWS.export = (function () {
      let st;
      function reset() {
        st = { dataset: 'events', format: 'csv', range: '24h', from: '', to: '', busy: false, rows: 0,
          done: null, el: null, box: null };
      }
      reset();

      function render(main) {
        st.el = h('section', { class: 'panel' });
        main.appendChild(st.el);
        draw();
      }

      function draw() {
        if (!st.el || S.view !== 'export') return;
        const el = st.el;
        clear(el);
        el.appendChild(h('p', { class: 'note' }, t('ex.note', { max: Core.EXPORT_MAX_ROWS })));
        const ds = select(Core.EXPORT_DATASETS.map(function (d) { return [d, t(DATASET_LABELS[d])]; }), st.dataset,
          t('ex.dataset'), function (v) { st.dataset = v; });
        const fmt = select(Core.EXPORT_FORMATS.map(function (f) { return [f, f.toUpperCase()]; }), st.format,
          t('ex.format'), function (v) { st.format = v; });
        const go = button(t('ex.run'), 'primary', run);
        go.disabled = st.busy;
        st.box = errorBox();
        el.appendChild(h('div', { class: 'filters' }, field(t('ex.dataset'), ds), rangeControls(st),
          field(t('ex.format'), fmt)));
        el.appendChild(h('div', { class: 'actions' }, go));
        el.appendChild(st.box);
        const status = st.busy ? t('ex.progress', { rows: st.rows })
          : st.done ? t(st.done.truncated ? 'ex.truncated' : 'ex.done', { rows: st.done.rows, name: st.done.name,
            max: Core.EXPORT_MAX_ROWS }) : '';
        el.appendChild(h('p', { role: 'status', class: st.done && st.done.truncated ? 'warn' : 'muted' }, status));
      }

      function run() {
        const range = Core.exportRange(st.range, { from: st.from, to: st.to }, now());
        if (range.error) {
          setMessage(st.box, t(range.error));
          return;
        }
        st.busy = true;
        st.rows = 0;
        st.done = null;
        draw();
        Core.exportAll(api.getText, st.dataset, st.format, range, function (rows) {
          st.rows = rows;
          draw();
        }).then(function (file) {
          st.busy = false;
          st.done = file;
          saveFile(file.text, file.name, file.type);
          draw();
        }, function (err) {
          st.busy = false;
          draw();
          fail(err, st.box);
        });
      }

      return { reset: reset, render: render, enter: function () {}, leave: function () { st.el = null; } };
    })();

    // ----- token management

    VIEWS.tokens = (function () {
      let st;
      function newForm() {
        return { mode: 'create', kind: 'admin', id: '', role: 'auditor', models: '', expiry: 'never', at: '',
          ips: '', enabled: true, step: 'form', path: null, body: null, diff: null, truncated: false };
      }
      function reset() {
        // `secret`: the secret of the token just created, shown until the
        // user closes it (it is never sent by the server again).
        st = { data: null, error: null, form: newForm(), secret: null, el: null };
      }
      reset();

      function load() {
        return api.get('/admin/tokens').then(function (r) {
          // The form is drawn again only when whether changes are possible
          // changed (a redraw would drop the message of a refused change).
          const before = st.data === null ? 'unloaded' : Core.changeBlock(st.data);
          st.data = r.data || {};
          st.error = null;
          drawList();
          if (before !== Core.changeBlock(st.data)) drawForm();
        }, function (err) {
          st.error = err;
          drawList();
        });
      }

      function render(main) {
        st.el = {
          secret: h('section', { class: 'panel', hidden: true }),
          list: h('section', { class: 'panel' }),
          form: h('section', { class: 'panel' })
        };
        main.appendChild(st.el.secret);
        main.appendChild(st.el.list);
        main.appendChild(st.el.form);
        drawSecret();
        drawList();
        drawForm();
      }

      function drawSecret() {
        if (!st.el || S.view !== 'tokens') return;
        const el = st.el.secret;
        clear(el);
        if (!st.secret) {
          el.hidden = true;
          return;
        }
        el.hidden = false;
        const done = button(t('tk.secret_done'), 'primary', function () {
          st.secret = null;
          drawSecret();
        });
        el.appendChild(h('h2', null, t('tk.secret_title')));
        el.appendChild(h('p', { class: 'warn' }, t('tk.secret_once')));
        el.appendChild(kvTable([
          [t('tk.kind'), text(t(KIND_LABELS[st.secret.kind]))],
          [t('tk.id'), h('code', null, text(st.secret.id))],
          [t('tk.secret'), h('code', { class: 'secret' }, doc.createTextNode(Core.clean(st.secret.secret)))]
        ]));
        el.appendChild(h('div', { class: 'actions' }, done));
        done.focus();
      }

      function expiryCell(x) {
        if (!x.expires_at) return text(t('tk.exp_never'));
        return h('span', null, time(x.expires_at), x.expired ? [' ', badge('bad', t('tk.expired'))] : null);
      }

      function networks(x) {
        return Array.isArray(x.allowed_ips) && x.allowed_ips.length ? text(x.allowed_ips.join(', '), 200)
          : text(t('tk.any'));
      }

      function actions(kind, x) {
        if (kind === 'admin' && S.me && x.id === S.me.id) return badge('info', t('tk.you'));
        const out = [];
        if (Core.changeBlock(st.data)) return h('span', null, out);
        if (S.caps.can.tokenUpdate) {
          out.push(button(t('tk.edit'), 'secondary', function () {
            st.form = Object.assign(newForm(), {
              mode: 'edit', kind: kind, id: String(x.id), role: ROLE_LABELS[x.role] ? x.role : 'auditor',
              expiry: 'keep', ips: Array.isArray(x.allowed_ips) ? x.allowed_ips.join(', ') : '',
              enabled: x.enabled !== false
            });
            drawForm();
          }));
        }
        if (S.caps.can.tokenRevoke) {
          out.push(' ');
          out.push(button(t('tk.revoke'), 'danger', function () {
            st.form = Object.assign(newForm(), { mode: 'revoke', kind: kind, id: String(x.id) });
            preview(st.form);
          }));
        }
        return h('span', null, out);
      }

      function drawList() {
        if (!st.el || S.view !== 'tokens') return;
        const el = st.el.list;
        clear(el);
        el.appendChild(h('div', { class: 'toolbar' }, h('h2', null, t('nav.tokens')),
          button(t('common.refresh'), 'secondary', function () { load(); })));
        el.appendChild(h('p', { class: 'note' }, t('tk.note')));
        if (st.error) {
          const box = errorBox();
          el.appendChild(box);
          fail(st.error, box);
          return;
        }
        if (st.data === null) {
          el.appendChild(h('p', { class: 'muted' }, t('common.loading')));
          return;
        }
        const blocked = Core.changeBlock(st.data);
        if (blocked) el.appendChild(h('p', { class: 'warn' }, t(blocked)));
        const admins = Array.isArray(st.data.admin) ? st.data.admin : [];
        const keys = Array.isArray(st.data.api) ? st.data.api : [];
        el.appendChild(h('h3', null, t('tk.kind_admin'), ' (' + admins.length + ')'));
        el.appendChild(admins.length === 0 ? h('p', { class: 'muted' }, t('common.none'))
          : table([t('tk.id'), t('tk.role'), t('tk.expires'), t('tk.networks'), t('tk.mfa'), t('col.actions')],
            admins.map(function (x) {
              return [h('code', null, text(x.id)), text(ROLE_LABELS[x.role] ? t(ROLE_LABELS[x.role]) : x.role),
                expiryCell(x), networks(x), x.mfa ? badge('ok', t('common.yes')) : text(t('common.no')),
                actions('admin', x)];
            })));
        el.appendChild(h('h3', null, t('tk.kind_api'), ' (' + keys.length + ')'));
        el.appendChild(keys.length === 0 ? h('p', { class: 'muted' }, t('common.none'))
          : table([t('tk.id'), t('tk.models'), t('tk.enabled'), t('tk.expires'), t('tk.networks'), t('col.actions')],
            keys.map(function (x) {
              return [h('code', null, text(x.id)), text(Array.isArray(x.models) ? x.models.join(', ') : x.models, 200),
                x.enabled === false ? badge('warn', t('common.no')) : text(t('common.yes')), expiryCell(x),
                networks(x), actions('api', x)];
            })));
      }

      /** The request of the form, or a message key when it is not valid. */
      function request(f) {
        const base = st.data && typeof st.data.base === 'string' ? st.data.base : null;
        if (!base) return { error: 'tk.not_loaded' };
        if (f.mode === 'revoke') return { path: Core.tokenPath(f.kind, f.id, true), body: { base: base } };
        const ips = Core.splitList(f.ips);
        if (ips === null) return { error: 'tk.list_invalid' };
        const body = { base: base, allowed_ips: ips };
        if (f.expiry === 'at') {
          const iso = Core.localInputToIso(f.at);
          if (!iso) return { error: 'tk.expiry_invalid' };
          body.expires_at = iso;
        } else if (f.expiry === 'never' && f.mode === 'edit') {
          body.expires_at = null;
        }
        if (f.kind === 'admin') body.role = f.role;
        if (f.mode === 'edit') {
          if (f.kind === 'api') body.enabled = f.enabled;
          return { path: Core.tokenPath(f.kind, f.id, false), body: body };
        }
        const id = Core.checkTokenId(f.id);
        if (!id) return { error: 'tk.id_invalid' };
        body.kind = f.kind;
        body.id = id;
        if (f.kind === 'api') {
          const models = Core.splitList(f.models);
          if (models === null) return { error: 'tk.list_invalid' };
          if (models.length) body.models = models;
        }
        return { path: '/admin/tokens', body: body };
      }

      /** Asks the server for the preview of the change, then confirms. */
      function preview(f) {
        const req = request(f);
        if (req.error) {
          drawForm();
          if (st.el) setMessage(st.el.formBox, t(req.error));
          return;
        }
        f.path = req.path;
        f.body = req.body;
        api.post(req.path, Object.assign({ dry_run: true }, req.body)).then(function (r) {
          f.diff = Core.diffLines(r.data);
          f.truncated = !!(r.data && r.data.diff_truncated);
          f.step = 'confirm';
          drawForm();
        }, function (err) {
          f.step = 'form';
          drawForm();
          fail(err, st.el ? st.el.formBox : null);
        });
      }

      function apply(f, box) {
        return api.post(f.path, f.body).then(function (r) {
          const data = r.data || {};
          if (f.mode === 'create' && typeof data.secret === 'string') {
            st.secret = { kind: f.kind, id: String(data.id || f.body.id), secret: data.secret };
          }
          announce(t(CHANGE_LABELS[f.mode].done, { id: Core.display(f.mode === 'create' ? f.body.id : f.id) }));
          st.form = newForm();
          drawSecret();
          drawForm();
          load();
        }, function (err) {
          if (err && err.status === 409) load();
          fail(err, box);
        });
      }

      function drawConfirm(el, f) {
        const lines = f.diff || [];
        const diff = h('pre', { class: 'raw diff' }, doc.createTextNode(Core.clean(lines.length
          ? lines.join('\n') : t('tk.no_change'), true)));
        const c = confirmPanel({
          title: t(CHANGE_LABELS[f.mode].confirm),
          warn: f.mode === 'revoke' ? t('tk.revoke_warn') : (f.truncated ? t('tk.diff_truncated') : null),
          rows: [[t('tk.kind'), text(t(KIND_LABELS[f.kind]))],
            [t('tk.id'), h('code', null, text(f.mode === 'create' ? f.body.id : f.id))],
            [t('tk.diff'), diff]],
          confirm: t(CHANGE_LABELS[f.mode].run),
          danger: f.mode === 'revoke',
          back: function () {
            if (f.mode === 'revoke') st.form = newForm();
            else f.step = 'form';
            drawForm();
          },
          run: function (box) { return apply(f, box); }
        });
        el.appendChild(c.panel);
        c.focus();
      }

      function drawForm() {
        if (!st.el || S.view !== 'tokens') return;
        const el = st.el.form;
        clear(el);
        const f = st.form;
        const can = f.mode === 'create' ? S.caps.can.tokenCreate : S.caps.can.tokenUpdate || S.caps.can.tokenRevoke;
        // Read only until the list says changes are possible.
        if (!can || st.data === null || Core.changeBlock(st.data)) {
          el.hidden = true;
          return;
        }
        el.hidden = false;
        st.el.formBox = errorBox();
        el.appendChild(h('h2', null, f.mode === 'create' ? t('tk.create') : t('tk.change'),
          f.mode === 'create' ? null : [' ', h('code', null, text(f.id))]));
        if (f.step === 'confirm') {
          drawConfirm(el, f);
          return;
        }
        if (f.mode === 'revoke') {
          // Waiting for the preview, or it failed (the box says why).
          el.appendChild(st.el.formBox);
          el.appendChild(h('div', { class: 'actions' },
            button(t('common.cancel'), 'secondary', function () { st.form = newForm(); drawForm(); })));
          return;
        }
        const controls = [];
        if (f.mode === 'create') {
          controls.push(field(t('tk.kind'), select(Core.TOKEN_KINDS.map(function (k) { return [k, t(KIND_LABELS[k])]; }),
            f.kind, t('tk.kind'), function (v) { f.kind = v; drawForm(); })));
          controls.push(field(t('tk.id'), input('text', f.id, { maxlength: '64', required: true },
            function (v) { f.id = v; }), t('tk.id_hint')));
        }
        if (f.kind === 'admin') {
          controls.push(field(t('tk.role'), select(Core.TOKEN_ROLES.map(function (r) { return [r, t(ROLE_LABELS[r])]; }),
            f.role, t('tk.role'), function (v) { f.role = v; })));
        } else if (f.mode === 'create') {
          controls.push(field(t('tk.models'), input('text', f.models, { placeholder: '*' },
            function (v) { f.models = v; }), t('tk.models_hint')));
        } else {
          const enabled = h('input', { type: 'checkbox', checked: f.enabled });
          on(enabled, 'change', function () { f.enabled = enabled.checked; });
          controls.push(h('label', { class: 'check' }, enabled, ' ', t('tk.enabled')));
        }
        const at = input('datetime-local', f.at, { step: '1' }, function (v) { f.at = v; });
        const atField = field(t('tk.exp_at'), at);
        atField.hidden = f.expiry !== 'at';
        const expiries = f.mode === 'create' ? ['never', 'at'] : ['keep', 'never', 'at'];
        controls.push(field(t('tk.expires'), select(expiries.map(function (x) { return [x, t(EXPIRY_LABELS[x])]; }),
          f.expiry, t('tk.expires'), function (v) { f.expiry = v; atField.hidden = v !== 'at'; })));
        controls.push(atField);
        controls.push(field(t('tk.networks'), input('text', f.ips, { placeholder: '10.0.0.0/8, 203.0.113.7' },
          function (v) { f.ips = v; }), t('tk.networks_hint')));
        const buttons = [h('button', { type: 'submit', class: 'primary' }, t('tk.preview'))];
        if (f.mode === 'edit') {
          buttons.push(button(t('common.cancel'), 'secondary', function () { st.form = newForm(); drawForm(); }));
        }
        const form = h('form', { class: 'filters', 'aria-label': f.mode === 'create' ? t('tk.create') : t('tk.change') },
          controls, h('div', { class: 'actions' }, buttons), st.el.formBox);
        on(form, 'submit', function (ev) {
          ev.preventDefault();
          preview(f);
        });
        el.appendChild(form);
      }

      return {
        reset: reset,
        render: render,
        enter: function () { if (st.data === null) load(); },
        leave: function () { st.el = null; }
      };
    })();

    // ----- configuration editing

    VIEWS.config = (function () {
      let st;
      function newForm() {
        return { setting: 'input', value: '', minSeverity: '', index: '', step: 'form', body: null, diff: null,
          notes: null, truncated: false };
      }
      function reset() {
        st = { data: null, error: null, form: newForm(), result: null, el: null };
      }
      reset();

      function load() {
        return api.get('/admin/config').then(function (r) {
          st.data = r.data || {};
          st.error = null;
          drawCurrent();
          drawForm();
        }, function (err) {
          st.error = err;
          drawCurrent();
        });
      }

      function render(main) {
        st.el = { current: h('section', { class: 'panel' }), form: h('section', { class: 'panel' }), box: null };
        main.appendChild(st.el.current);
        main.appendChild(st.el.form);
        drawCurrent();
        drawForm();
      }

      function current() {
        return st.data && st.data.settings && typeof st.data.settings === 'object' ? st.data.settings : {};
      }

      function drawCurrent() {
        if (!st.el || S.view !== 'config') return;
        const el = st.el.current;
        clear(el);
        el.appendChild(h('div', { class: 'toolbar' }, h('h2', null, t('nav.config')),
          button(t('common.refresh'), 'secondary', function () { load(); })));
        el.appendChild(h('p', { class: 'note' }, t('cf.note')));
        if (st.data !== null && Core.changeBlock(st.data)) {
          el.appendChild(h('p', { class: 'warn' }, t(Core.changeBlock(st.data))));
        }
        if (st.error) {
          const box = errorBox();
          el.appendChild(box);
          fail(st.error, box);
          return;
        }
        if (st.data === null) {
          el.appendChild(h('p', { class: 'muted' }, t('common.loading')));
          return;
        }
        const c = current();
        const alerts = Array.isArray(c.alerts) ? c.alerts : [];
        el.appendChild(kvTable([
          [t('cf.s_upstream'), h('code', null, text(c.upstream, 300))],
          [t('cf.s_input'), text(c.input)],
          [t('cf.s_output'), text(c.output)],
          [t('cf.s_mode'), c.mode === 'shadow' ? badge('warn', 'shadow') : text(c.mode)],
          [t('cf.allow'), Array.isArray(c.allow) && c.allow.length ? text(c.allow.join(', '), 600) : text(t('cf.allow_any'))],
          [t('cf.alerts'), alerts.length ? h('ul', { class: 'list' }, alerts.map(function (a) {
            return h('li', null, text(a.url, 200), a.min_severity ? ' (>= ' + Core.display(a.min_severity) + ')' : null);
          })) : text(t('common.none'))]
        ]));
        if (st.result) {
          el.appendChild(h('h3', null, t('cf.result')));
          el.appendChild(h('ul', { class: 'list' }, st.result.map(function (n) { return h('li', null, text(n, 600)); })));
        }
      }

      function preview(f) {
        const req = Core.configRequest(f, st.data && st.data.base);
        if (req.error) {
          setMessage(st.el.box, t(req.error));
          return;
        }
        f.body = req.body;
        api.post('/admin/config', Object.assign({ dry_run: true }, req.body)).then(function (r) {
          const d = r.data || {};
          f.diff = Core.diffLines(d);
          f.truncated = !!d.diff_truncated;
          f.notes = Array.isArray(d.notes) ? d.notes.filter(function (n) { return typeof n === 'string'; }) : [];
          f.step = 'confirm';
          drawForm();
        }, function (err) { fail(err, st.el ? st.el.box : null); });
      }

      function apply(f, box) {
        return api.post('/admin/config', f.body).then(function (r) {
          const d = r.data || {};
          st.result = Array.isArray(d.notes) ? d.notes.filter(function (n) { return typeof n === 'string'; }) : [];
          announce(t('cf.done'));
          st.form = newForm();
          load();
        }, function (err) {
          if (err && err.status === 409) load();
          fail(err, box);
        });
      }

      function drawForm() {
        if (!st.el || S.view !== 'config') return;
        const el = st.el.form;
        clear(el);
        if (!S.caps.can.configSet || st.data === null || Core.changeBlock(st.data)) {
          el.hidden = true;
          return;
        }
        el.hidden = false;
        const f = st.form;
        st.el.box = errorBox();
        el.appendChild(h('h2', null, t('cf.change')));
        if (f.step === 'confirm') {
          const diff = h('pre', { class: 'raw diff' }, doc.createTextNode(Core.clean(f.diff.length
            ? f.diff.join('\n') : t('tk.no_change'), true)));
          const warn = f.body.setting === 'mode' && f.body.value === 'shadow' ? t('cf.shadow_warn')
            : f.body.setting === 'input' && f.body.value === 'off' ? t('cf.off_warn')
              : f.body.setting === 'output' && f.body.value === 'off' ? t('cf.off_warn')
                : f.truncated ? t('tk.diff_truncated') : null;
          const c = confirmPanel({
            title: t('cf.confirm'),
            warn: warn,
            rows: [[t('cf.setting'), text(t(SETTING_LABELS[f.body.setting]))],
              [t('cf.value'), h('code', null, text(f.body.value !== undefined ? f.body.value : f.body.index, 300))],
              [t('cf.notes'), f.notes.length ? h('ul', { class: 'list' }, f.notes.map(function (n) {
                return h('li', null, text(n, 600));
              })) : text(null)],
              [t('tk.diff'), diff]],
            confirm: t('cf.run'),
            danger: !!warn && warn !== t('tk.diff_truncated'),
            back: function () { f.step = 'form'; drawForm(); },
            run: function (box) { return apply(f, box); }
          });
          el.appendChild(c.panel);
          c.focus();
          return;
        }
        const c = current();
        const settingSel = select(Core.CONFIG_SETTINGS.map(function (n) { return [n, t(SETTING_LABELS[n])]; }), f.setting,
          t('cf.setting'), function (v) { f.setting = v; f.value = ''; f.index = ''; f.minSeverity = ''; drawForm(); });
        const controls = [field(t('cf.setting'), settingSel)];
        const n = f.setting;
        if (Object.prototype.hasOwnProperty.call(Core.CONFIG_CHOICES, n)) {
          const choices = Core.CONFIG_CHOICES[n];
          if (choices.indexOf(f.value) < 0) f.value = c[n] && choices.indexOf(c[n]) >= 0 ? c[n] : choices[0];
          controls.push(field(t('cf.value'), select(choices.map(function (v) { return [v, v]; }), f.value, t('cf.value'),
            function (v) { f.value = v; })));
        } else if (n === 'allow_remove') {
          const nets = Array.isArray(c.allow) ? c.allow.map(String) : [];
          if (nets.indexOf(f.value) < 0) f.value = nets.length ? nets[0] : '';
          controls.push(field(t('cf.value'), select(nets.map(function (x) { return [x, x]; }), f.value, t('cf.value'),
            function (v) { f.value = v; })));
        } else if (n === 'alert_remove') {
          const alerts = Array.isArray(c.alerts) ? c.alerts : [];
          if (f.index === '' && alerts.length) f.index = String(alerts[0].index);
          controls.push(field(t('cf.value'), select(alerts.map(function (a) {
            return [String(a.index), Core.display(a.url)];
          }), f.index, t('cf.value'), function (v) { f.index = v; })));
        } else {
          // No example URL as a placeholder: the page holds no absolute URL.
          const attrs = { maxlength: '2048', required: true };
          if (n === 'allow_add') attrs.placeholder = '10.0.9.0/24';
          const hint = n === 'alert_add' ? t('cf.alert_hint') : n === 'upstream' ? t('cf.upstream_hint') : null;
          controls.push(field(t('cf.value'), input('text', f.value, attrs, function (v) { f.value = v; }), hint));
          if (n === 'alert_add') {
            controls.push(field(t('cf.min_severity'), select([['', t('cf.any_severity')]].concat(
              Core.SEVERITY_NAMES.map(function (x) { return [x, x]; })), f.minSeverity, t('cf.min_severity'),
            function (v) { f.minSeverity = v; })));
          }
        }
        const form = h('form', { class: 'filters', 'aria-label': t('cf.change') }, controls,
          h('div', { class: 'actions' }, h('button', { type: 'submit', class: 'primary' }, t('tk.preview'))), st.el.box);
        on(form, 'submit', function (ev) {
          ev.preventDefault();
          preview(f);
        });
        el.appendChild(form);
      }

      return {
        reset: reset,
        render: render,
        enter: function () { if (st.data === null) load(); },
        leave: function () { st.el = null; }
      };
    })();

    // ---------------------------------------------------------- start

    function boot() {
      renderAll();
      return Core.fetchConfig(env.fetch).then(function (res) {
        const c = res.data || {};
        S.lang = c.language === 'ko' ? 'ko' : 'en';
        S.version = typeof c.version === 'string' ? c.version : '';
        S.node = typeof c.node === 'string' && c.node ? c.node : null;
        S.idleMinutes = Core.idleMinutes(c.idle_minutes);
        S.notice = Core.noticeText(c.notice);
      }, function (err) {
        const d = Core.describeError(err);
        S.signin = { key: d.key, params: d.params, needOtp: false };
      }).then(function () {
        if (!S.me) renderAll();
      });
    }

    const ready = boot();
    // For the tests: no access to the token or the code.
    return {
      ready: ready,
      view: function () { return S.view; },
      signedIn: function () { return S.me !== null; },
      language: function () { return S.lang; },
      idle: function () { return S.idle === null ? 'stopped' : S.idle.state(now()).phase; }
    };
  }

  return { start: start };
});

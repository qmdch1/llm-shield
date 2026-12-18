'use strict';
// A minimal hand-written DOM for the console's smoke test: just what
// app.js uses. Every way of turning a string into markup, code or a URL
// throws, so a test fails if the page ever reaches for one.

class Node {
  constructor(doc, nodeType) {
    this.ownerDocument = doc;
    this.nodeType = nodeType;
    this.parentNode = null;
    this.childNodes = [];
  }

  get firstChild() {
    return this.childNodes[0] || null;
  }

  appendChild(child) {
    if (!(child instanceof Node)) throw new TypeError('appendChild: not a node');
    if (child.parentNode) child.parentNode.removeChild(child);
    child.parentNode = this;
    this.childNodes.push(child);
    return child;
  }

  removeChild(child) {
    const i = this.childNodes.indexOf(child);
    if (i < 0) throw new Error('removeChild: not a child');
    this.childNodes.splice(i, 1);
    child.parentNode = null;
    return child;
  }

  get textContent() {
    return this.childNodes.map((c) => c.textContent).join('');
  }

  set textContent(v) {
    for (const c of this.childNodes) c.parentNode = null;
    this.childNodes = [];
    const s = String(v);
    if (s !== '') this.appendChild(this.ownerDocument.createTextNode(s));
  }
}

class Text extends Node {
  constructor(doc, data) {
    super(doc, 3);
    this.data = data;
  }

  get textContent() {
    return this.data;
  }

  set textContent(v) {
    this.data = String(v);
  }

  appendChild() {
    throw new Error('a text node has no children');
  }
}

class Element extends Node {
  constructor(doc, tag) {
    super(doc, 1);
    this.tagName = String(tag).toUpperCase();
    this.attributes = new Map();
    this.listeners = {};
    this.hidden = false;
    this.disabled = false;
    this.value = '';
    this.checked = false;
  }

  setAttribute(name, value) {
    const n = String(name).toLowerCase();
    if (n.startsWith('on')) throw new Error('event handler attribute: ' + n);
    if (['href', 'src', 'srcdoc', 'action', 'formaction', 'style', 'xlink:href'].includes(n)) {
      throw new Error('URL or style attribute: ' + n);
    }
    this.attributes.set(n, String(value));
  }

  getAttribute(name) {
    const n = String(name).toLowerCase();
    return this.attributes.has(n) ? this.attributes.get(n) : null;
  }

  removeAttribute(name) {
    this.attributes.delete(String(name).toLowerCase());
  }

  hasAttribute(name) {
    return this.attributes.has(String(name).toLowerCase());
  }

  addEventListener(type, fn) {
    (this.listeners[type] = this.listeners[type] || []).push(fn);
  }

  dispatch(type, init) {
    const ev = Object.assign({
      type,
      target: this,
      defaultPrevented: false,
      preventDefault() { this.defaultPrevented = true; }
    }, init || {});
    for (const fn of (this.listeners[type] || []).slice()) fn.call(this, ev);
    return ev;
  }

  click() {
    if (this.disabled) throw new Error('click on a disabled element: ' + this.textContent);
    if (this.tagName === 'A' && this.blobHref) {
      this.ownerDocument.downloads.push({ name: this.download, href: this.blobHref, attached: !!this.parentNode });
    }
    return this.dispatch('click');
  }

  focus() {
    this.ownerDocument.activeElement = this;
  }

  /** Visible: neither it nor an ancestor is hidden, and it is attached. */
  get visible() {
    let n = this;
    while (n) {
      if (n.hidden) return false;
      if (n === this.ownerDocument.documentElement) return true;
      n = n.parentNode;
    }
    return false;
  }
}

/**
 * Listeners as browsers keep them: one entry per (type, function, capture
 * flag); options are remembered so tests can check them.
 */
class Listeners {
  constructor() {
    this.entries = [];
  }

  static capture(opts) {
    return typeof opts === 'boolean' ? opts : !!(opts && opts.capture);
  }

  add(type, fn, opts) {
    const capture = Listeners.capture(opts);
    if (this.entries.some((e) => e.type === type && e.fn === fn && e.capture === capture)) return;
    this.entries.push({ type, fn, capture, passive: !!(opts && typeof opts === 'object' && opts.passive) });
  }

  remove(type, fn, opts) {
    const capture = Listeners.capture(opts);
    this.entries = this.entries.filter((e) => !(e.type === type && e.fn === fn && e.capture === capture));
  }

  of(type) {
    return this.entries.filter((e) => e.type === type);
  }

  dispatch(target, type, init) {
    const ev = Object.assign({ type, target }, init || {});
    for (const e of this.of(type)) e.fn.call(target, ev);
    return ev;
  }
}

/** The page's `window` as far as app.js uses it: an event target. */
class Window {
  constructor() {
    this.listeners = new Listeners();
  }

  addEventListener(type, fn, opts) {
    this.listeners.add(type, fn, opts);
  }

  removeEventListener(type, fn, opts) {
    this.listeners.remove(type, fn, opts);
  }

  dispatch(type, init) {
    return this.listeners.dispatch(this, type, init);
  }
}

function forbid(proto, name) {
  Object.defineProperty(proto, name, {
    get() { throw new Error(name + ' read'); },
    set() { throw new Error(name + ' written'); }
  });
}
for (const name of ['innerHTML', 'outerHTML', 'src', 'srcdoc', 'style', 'onclick', 'onerror', 'onload']) {
  forbid(Element.prototype, name);
}
// The one URL the page may set: a blob: URL on a link (report export,
// saveFile() of app.js). Anything else throws; a click on such a link is
// recorded as a download of the document.
Object.defineProperty(Element.prototype, 'href', {
  get() { throw new Error('href read'); },
  set(v) {
    if (this.tagName !== 'A' || typeof v !== 'string' || !v.startsWith('blob:')) {
      throw new Error('href written: ' + String(v).slice(0, 40));
    }
    this.blobHref = v;
  }
});
Element.prototype.insertAdjacentHTML = function () { throw new Error('insertAdjacentHTML used'); };

class Document {
  constructor() {
    this.documentElement = new Element(this, 'html');
    this.body = new Element(this, 'body');
    this.documentElement.appendChild(this.body);
    this.title = '';
    this.downloads = [];
    this.hidden = false;
    this.activeElement = null;
    this.listeners = new Listeners();
    const app = this.createElement('div');
    app.setAttribute('id', 'app');
    this.body.appendChild(app);
  }

  createElement(tag) {
    return new Element(this, tag);
  }

  createTextNode(data) {
    return new Text(this, String(data));
  }

  getElementById(id) {
    let found = null;
    walk(this.documentElement, (n) => {
      if (!found && n.nodeType === 1 && n.getAttribute('id') === id) found = n;
    });
    return found;
  }

  addEventListener(type, fn, opts) {
    this.listeners.add(type, fn, opts);
  }

  removeEventListener(type, fn, opts) {
    this.listeners.remove(type, fn, opts);
  }

  dispatch(type, init) {
    return this.listeners.dispatch(this, type, init);
  }

  write() { throw new Error('document.write used'); }

  writeln() { throw new Error('document.writeln used'); }

  get cookie() { throw new Error('document.cookie read'); }

  set cookie(v) { throw new Error('document.cookie written'); }
}

function walk(node, fn) {
  fn(node);
  for (const c of node.childNodes) walk(c, fn);
}

function elements(doc, tag) {
  const out = [];
  walk(doc.documentElement, (n) => {
    if (n.nodeType === 1 && (!tag || n.tagName === tag.toUpperCase())) out.push(n);
  });
  return out;
}

function texts(doc) {
  const out = [];
  walk(doc.documentElement, (n) => { if (n.nodeType === 3) out.push(n.data); });
  return out;
}

/** The visible button whose text is `label` (exactly one). */
function button(doc, label) {
  const found = elements(doc, 'button').filter((b) => b.visible && b.textContent === label);
  if (found.length !== 1) {
    const all = elements(doc, 'button').filter((b) => b.visible).map((b) => b.textContent);
    throw new Error('button ' + JSON.stringify(label) + ': ' + found.length + ' found; visible: ' + JSON.stringify(all));
  }
  return found[0];
}

function hasButton(doc, label) {
  return elements(doc, 'button').some((b) => b.visible && b.textContent === label);
}

/** The control inside the visible label whose caption is `caption`. */
function field(doc, caption) {
  const labels = elements(doc, 'label').filter((l) => l.visible && l.childNodes[0] &&
    l.childNodes[0].textContent === caption);
  if (labels.length !== 1) throw new Error('field ' + JSON.stringify(caption) + ': ' + labels.length + ' found');
  const control = labels[0].childNodes.find((c) => c.nodeType === 1 &&
    ['INPUT', 'SELECT', 'TEXTAREA'].includes(c.tagName));
  if (!control) throw new Error('field ' + JSON.stringify(caption) + ' has no control');
  return control;
}

/** The visible text of the page. */
function pageText(doc) {
  const out = [];
  (function visit(n) {
    if (n.nodeType === 1 && n.hidden) return;
    if (n.nodeType === 3) out.push(n.data);
    for (const c of n.childNodes) visit(c);
  })(doc.documentElement);
  return out.join(' ');
}

module.exports = { Document, Element, Text, Window, walk, elements, texts, button, hasButton, field, pageText };

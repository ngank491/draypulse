'use strict';
/* DrayPulse web UI – plain JS, no build step. DOM is built with h()/s(),
   never innerHTML, so router-supplied names can't inject markup. */

// ---------- DOM helpers ----------
function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  setAttrs(el, attrs);
  append(el, kids);
  return el;
}
const SVGNS = 'http://www.w3.org/2000/svg';
function s(tag, attrs, ...kids) {
  const el = document.createElementNS(SVGNS, tag);
  setAttrs(el, attrs);
  append(el, kids);
  return el;
}
function setAttrs(el, attrs) {
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') el.setAttribute('class', v);
    else if (k === 'key') el._key = String(v);
    else if (k.startsWith('on') && typeof v === 'function') listen(el, k.slice(2), v);
    else if (k === 'value' || k === 'checked' || k === 'selected') { el[k] = k === 'value' ? v : !!v; (el._set = el._set || {})[k] = el[k]; }
    else el.setAttribute(k, v === true ? '' : v);
  }
}
function listen(el, type, fn) {
  const on = el._on || (el._on = {});
  if (!(type in on)) el.addEventListener(type, e => on[type] && on[type].call(el, e));
  on[type] = fn;
}
function append(el, kids) {
  for (const c of kids.flat(Infinity)) {
    if (c == null || c === false) continue;
    el.append(c instanceof Node ? c : String(c));
  }
}
const $ = (sel, el = document) => el.querySelector(sel);
const clear = el => { while (el.firstChild) el.removeChild(el.firstChild); return el; };
const fill = (el, ...kids) => { clear(el); append(el, kids); return el; };

// patch() shows new content like fill(), but changes only what differs, so the
// periodic refresh keeps the selected text, the focus and a click in progress.
// Rows and cards carry a key: an element never turns into another item's.
// Content built by code that keeps references to its elements must use fill().
function patch(el, ...kids) {
  const next = document.createDocumentFragment(), focus = document.activeElement;
  append(next, kids);
  patchKids(el, next);
  if (focus && focus !== document.activeElement && el.contains(focus)) focus.focus({ preventScroll: true }); // its row moved
  return el;
}
function patchKids(el, next) {
  const keyed = new Map(), plain = [], keep = new Set();
  for (const o of el.childNodes) o._key != null ? keyed.set(o._key, o) : plain.push(o);
  let i = 0;
  const list = [...next.childNodes].map(n => {
    const o = n._key != null ? keyed.get(n._key) : plain[i++];
    if (!o || keep.has(o) || o.nodeName !== n.nodeName || o.type !== n.type) return n;
    keep.add(o); patchNode(o, n);
    return o;
  });
  for (const o of [...el.childNodes]) if (!keep.has(o)) o.remove();
  let at = el.firstChild;
  for (const n of list) {
    if (at && n !== at && at.nextSibling === n) { const x = at; at = n; el.append(x); } // one item went down: move it, not all the others
    if (n === at) at = at.nextSibling; else el.insertBefore(n, at);
  }
}
function patchNode(o, n) {
  if (o.nodeType !== 1) { if (o.data !== n.data) o.data = n.data; return; }
  const own = a => a === 'style' || (a === 'open' && o.nodeName === 'DETAILS') || (a === 'disabled' && o._busy); // not the refresh's business
  for (const { name, value } of [...n.attributes]) if (!own(name) && o.getAttribute(name) !== value) o.setAttribute(name, value);
  for (const { name } of [...o.attributes]) if (!own(name) && !n.hasAttribute(name)) o.removeAttribute(name);
  if (o.style.cssText !== n.style.cssText) o.style.cssText = n.style.cssText;
  for (const t of Object.keys({ ...o._on, ...n._on })) listen(o, t, (n._on || {})[t]);
  patchKids(o, n);
  const was = o._set || {}, now = n._set || {};
  for (const k in now) if (was[k] !== now[k]) o[k] = now[k]; // what the user chose stays while the data is the same
  o._set = n._set;
}

// ---------- API ----------
async function api(method, path, body) {
  const opt = { method, headers: { 'X-Requested-With': 'draypulse' }, credentials: 'same-origin' };
  if (body !== undefined) { opt.headers['Content-Type'] = 'application/json'; opt.body = JSON.stringify(body); }
  let r;
  try { r = await fetch(path, opt); } catch { throw new Error('Không kết nối được máy chủ DrayPulse'); }
  const ct = r.headers.get('content-type') || '';
  const data = ct.includes('json') ? await r.json().catch(() => ({})) : await r.blob();
  if (!r.ok) {
    const e = new Error((data && data.error) || ('Lỗi ' + r.status));
    e.status = r.status;
    if (r.status === 401 && me && !path.startsWith('/api/me/password')) { me = null; showAuth(); }
    throw e;
  }
  return data;
}

function toast(msg, kind = '') {
  for (const x of $('#toasts').children) if (x.textContent === String(msg)) x.remove(); // repeated polling errors show once
  const t = h('div', { class: 'toast ' + kind }, msg);
  $('#toasts').append(t);
  setTimeout(() => t.remove(), kind === 'bad' ? 7000 : 3500);
}

// ---------- formatting ----------
const fmtBps = v => v == null ? '–' : v >= 1e9 ? (v / 1e9).toFixed(2) + ' Gbps' : v >= 1e6 ? (v / 1e6).toFixed(1) + ' Mbps' : v >= 1e3 ? (v / 1e3).toFixed(0) + ' kbps' : Math.round(v) + ' bps';
function fmtBytes(v) {
  v = Number(v); if (!isFinite(v)) return '–';
  const u = ['B', 'KB', 'MB', 'GB', 'TB', 'PB']; let i = 0;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return (i ? v.toFixed(1) : v) + ' ' + u[i];
}
function rosSec(s) {
  if (!s) return null; if (/^\d+(\.\d+)?$/.test(String(s))) return +s; let t = 0; const c = /(\d+):(\d+):(\d+)/.exec(s);
  if (c) { t += +c[1] * 3600 + +c[2] * 60 + +c[3]; s = s.replace(c[0], ''); }
  for (const m of s.matchAll(/(\d+)(ms|us|w|d|h|m|s)/g)) t += +m[1] * ({ w: 604800, d: 86400, h: 3600, m: 60, s: 1, ms: .001, us: 0 })[m[2]];
  return t;
}
function fmtDur(sec) {
  if (sec == null || !isFinite(sec)) return '–';
  sec = Math.max(0, Math.floor(sec));
  const d = Math.floor(sec / 86400), hr = Math.floor(sec % 86400 / 3600), m = Math.floor(sec % 3600 / 60);
  if (d) return `${d} ngày ${hr} giờ`;
  if (hr) return `${hr} giờ ${m} phút`;
  if (m) return `${m} phút`;
  return `${sec} giây`;
}
const since = ms => ms ? fmtDur((Date.now() - ms) / 1000) : '–';
function ago(ms) { if (!ms) return 'chưa có'; const s = (Date.now() - ms) / 1000; return s < 5 ? 'vừa xong' : fmtDur(s) + ' trước'; }
function fmtTime(ms) {
  if (!ms) return '–';
  const d = new Date(ms), today = new Date();
  const t = d.toLocaleTimeString('vi-VN', { hour: '2-digit', minute: '2-digit', second: '2-digit' });
  return d.toDateString() === today.toDateString() ? t : t + ' ' + d.toLocaleDateString('vi-VN', { day: '2-digit', month: '2-digit' });
}
const pct = v => v == null ? '–' : Math.round(v) + '%';
function ipKey(ip) { const p = String(ip).split('.'); return p.length === 4 ? p.reduce((a, x) => a * 256 + (+x || 0), 0) : Number.MAX_SAFE_INTEGER; }
const truthy = v => v === 'true' || v === 'yes';

const ST_TEXT = { up: 'Hoạt động', down: 'Mất kết nối', waiting: 'Chờ dữ liệu', disabled: 'Đã tắt', unknown: 'Chưa rõ', error: 'Lỗi kiểm tra' };
const badge = (st, text) => h('span', { class: 'st ' + (st || 'unknown') }, text || ST_TEXT[st] || st || '–');
const KIND = { device: ['PC', 'Máy tính / thiết bị'], switch: ['SW', 'Switch'], ap: ['AP', 'Wi-Fi AP'], camera: ['CAM', 'Camera'], server: ['SRV', 'Máy chủ / NAS'], printer: ['PRN', 'Máy in'], phone: ['TEL', 'Điện thoại IP'], virtual: ['—', 'Nút ảo (không ping)'] };

function meterRow(label, v) {
  const val = v == null ? 0 : Math.min(100, Math.max(0, v));
  const cls = val >= 90 ? 'crit' : val >= 75 ? 'hi' : '';
  const bar = h('i', { class: cls }); bar.style.width = val + '%';
  return h('div', { class: 'meter' }, h('span', { class: 'muted' }, label), h('div', { class: 'bar' }, bar), h('span', { class: 'right' }, pct(v)));
}

// ---------- sortable / filterable table ----------
// cols: [{t:'Title', v: row => sortValue, r: row => cell content, num:bool}]
// Enter or Space on a focused header or row does what a click does
const onEnter = e => { if (e.target === e.currentTarget && (e.key === 'Enter' || e.key === ' ')) { e.preventDefault(); e.currentTarget.click(); } };
function table(cols, rows, opts = {}) {
  const st = opts.state || {};
  let list = rows;
  if (st.q) {
    const q = st.q.toLowerCase();
    list = list.filter(r => cols.some(c => String(c.v ? c.v(r) ?? '' : '').toLowerCase().includes(q)));
  }
  if (st.sort != null && cols[st.sort] && cols[st.sort].v) {
    const c = cols[st.sort], dir = st.desc ? -1 : 1;
    list = [...list].sort((a, b) => {
      const x = c.v(a), y = c.v(b);
      if (typeof x === 'number' || typeof y === 'number') return ((x ?? -Infinity) - (y ?? -Infinity)) * dir;
      return String(x ?? '').localeCompare(String(y ?? ''), 'vi', { numeric: true }) * dir;
    });
  }
  const head = h('tr', null, cols.map((c, i) => h('th', {
    class: (c.num ? 'num ' : '') + (c.v ? 'sort' : ''),
    onclick: c.v ? () => { if (st.sort === i) st.desc = !st.desc; else { st.sort = i; st.desc = !!c.num; } opts.rerender && opts.rerender(); } : null,
    tabindex: c.v ? '0' : null, onkeydown: c.v ? onEnter : null, 'aria-sort': c.v && st.sort === i ? (st.desc ? 'descending' : 'ascending') : null,
  }, c.t, st.sort === i ? (st.desc ? ' ▾' : ' ▴') : '')));
  const seen = {}, key = (r, i) => {
    const k = String((opts.key ? opts.key(r) : r.id || r.mac || r.ip || r.name || r.iface) || '#' + i);
    seen[k] = (seen[k] || 0) + 1;
    return seen[k] > 1 ? k + ' #' + seen[k] : k;
  };
  const body = list.length ? list.map((r, i) => h('tr', {
    key: key(r, i),
    class: [opts.rowClass ? opts.rowClass(r) : null, opts.onRow ? 'click' : null, opts.selected && opts.selected(r) ? 'sel' : null].filter(Boolean).join(' ') || null,
    onclick: opts.onRow ? e => { if (!e.target.closest('button,a,input,select')) opts.onRow(r); } : null,
    tabindex: opts.onRow ? '0' : null, onkeydown: opts.onRow ? onEnter : null,
  },
    cols.map(c => h('td', { class: c.num ? 'num' : null }, c.r ? c.r(r) : (c.v(r) ?? '–'))))) :
    h('tr', null, h('td', { colspan: cols.length, class: 'empty' }, opts.empty || 'Không có dữ liệu'));
  return h('div', { class: 'tw' }, h('table', null, h('thead', null, head), h('tbody', null, body)));
}

// A panel with title, optional search box and a body re-rendered on refresh.
function tablePanel(title, key, extra) {
  const state = ui.tables[key] || (ui.tables[key] = { q: '' });
  const body = h('div');
  const count = h('span', { class: 'muted small' });
  const search = h('input', { class: 'search', type: 'search', placeholder: 'Tìm…', 'aria-label': 'Tìm trong bảng ' + title, value: state.q, oninput: e => { state.q = e.target.value; panel.redraw(); } });
  const el = h('div', { class: 'panel' }, h('div', { class: 'panel-h' }, h('h2', null, title), count, h('div', { class: 'grow' }), extra || null, search), body);
  const panel = {
    el, state,
    last: null,
    draw(cols, rows, opts = {}) {
      this.last = [cols, rows, opts];
      patch(body, table(cols, rows, { ...opts, state, rerender: () => this.redraw() }));
      count.textContent = rows.length ? `(${rows.length})` : '';
    },
    redraw() { if (this.last) this.draw(...this.last); },
  };
  return panel;
}

// ---------- modal ----------
// Escape, ✕ and a click outside close it, after a question when something was
// typed. opts: small, onclose.
function modal(title, content, actions, opts = {}) {
  const bg = h('div', { class: 'modal-bg' }), opener = document.activeElement, id = 'dlg' + (++modal.n);
  let dirty = false;
  const close = () => {
    if (!bg.isConnected) return;
    bg.remove(); syncModals();
    if (opener && opener.isConnected) opener.focus({ preventScroll: true });
    if (opts.onclose) opts.onclose();
  };
  const leave = async () => {
    if (dirty && !await ask('Bỏ những gì bạn vừa nhập?', 'Bỏ thay đổi', 'danger')) return;
    close();
  };
  bg._close = close;
  bg._leave = () => { if (!running) leave(); };
  const foot = h('div', { class: 'modal-foot' });
  for (const a of actions || []) foot.append(h('button', { class: a.cls || '', type: a.submit ? 'submit' : 'button', onclick: a.submit ? null : () => a.fn(close) }, a.t));
  // the main action may wait on the router for a while: show it and ignore repeated clicks
  let running = false;
  const submit = async a => {
    if (running) return;
    running = true;
    const btn = foot.querySelector('button[type=submit]'), label = btn && btn.textContent;
    const others = [...foot.querySelectorAll('button')];
    others.forEach(b => b.disabled = true);
    if (btn) btn.textContent = 'Đang xử lý…';
    try { await a.fn(close); } finally {
      running = false;
      others.forEach(b => b.disabled = false);
      if (btn) btn.textContent = label;
    }
  };
  const form = h('form', { class: 'panel modal' + (opts.small ? ' small-dlg' : ''), role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': id, tabindex: '-1',
    oninput: () => { dirty = !opts.small; }, onchange: () => { dirty = !opts.small; }, onsubmit: e => { e.preventDefault(); const a = (actions || []).find(x => x.submit); if (a) submit(a); } },
    h('div', { class: 'panel-h' }, h('h2', { class: 'grow', id }, title), h('button', { type: 'button', class: 'link close', onclick: leave, 'aria-label': 'Đóng' }, '✕')),
    h('div', { class: 'panel-b' }, content), foot);
  bg.addEventListener('mousedown', e => { if (e.target === bg) { e.preventDefault(); bg._leave(); } });
  bg.append(form);
  document.body.append(bg);
  syncModals();
  // a question about something destructive starts on "Huỷ", so Enter does not confirm it
  const first = opts.small ? foot.querySelector((actions || []).some(a => a.cls === 'danger') ? 'button:not(.danger)' : 'button[type=submit]') : form.querySelector('input:not([type=checkbox]):not(:disabled),select');
  (first || form).focus();
  return close;
}
modal.n = 0;
// only the top dialog can be reached by mouse or keyboard
function syncModals() {
  const all = [...document.querySelectorAll('.modal-bg')];
  all.forEach((el, i) => { el.inert = i < all.length - 1; });
  $('#app').inert = ui.modal = all.length > 0;
}
document.addEventListener('keydown', e => {
  if (e.key !== 'Escape' || e.isComposing || e.defaultPrevented) return;
  const top = [...document.querySelectorAll('.modal-bg')].pop();
  if (top) { e.preventDefault(); top._leave(); }
});
// a dialog belongs to the page that opened it: leaving the page or signing out closes it
function closeModals() {
  for (const el of [...document.querySelectorAll('.modal-bg')].reverse()) el._close();
}
// ask() replaces confirm(): resolves to true only when the main button is pressed
function ask(text, ok = 'Đồng ý', cls = 'primary') {
  return new Promise(done => {
    let yes = false;
    modal('Xác nhận', h('p', { class: 'ask' }, text), [{ t: 'Huỷ', fn: c => c() }, { t: ok, cls, submit: true, fn: c => { yes = true; c(); } }],
      { small: true, onclose: () => done(yes) });
  });
}
const field = (label, input, cls) => h('label', { class: 'f ' + (cls || '') }, label, input);
const check = (label, input) => h('label', { class: 'cb' }, input, label);

async function busy(btn, fn) {
  btn.disabled = btn._busy = true; // a refresh in the meantime must not enable it again
  try { return await fn(); } catch (e) { toast(e.message, 'bad'); } finally { btn.disabled = btn._busy = false; }
}

// ---------- state & routing ----------
let me = null;
const ui = { tables: {}, modal: false, drag: false, hist: { hours: 6, iface: '' } };
let page = null, timer = null;

async function boot() {
  try { me = await api('GET', '/api/me'); } catch { return showAuth(); }
  if (!boot.bound) {
    boot.bound = true;
    window.addEventListener('hashchange', route);
    document.addEventListener('visibilitychange', () => { if (!document.hidden && me) refresh(); });
  }
  route();
}

function themeButton() {
  const b = h('button', { type: 'button', class: 'sm theme-btn', onclick: () => theme.set(theme.now() === 'dark' ? 'light' : 'dark') });
  const draw = () => { const dark = theme.now() === 'dark', t = dark ? 'Chuyển sang giao diện sáng' : 'Chuyển sang giao diện tối'; b.textContent = dark ? '☀' : '☾'; b.title = t; b.setAttribute('aria-label', t); };
  themeButton.draw = draw; draw();
  return b;
}
document.addEventListener('themechange', () => themeButton.draw && themeButton.draw());

function shell() {
  const navItems = [['#/', 'Tổng quan'], ['#/events', 'Sự kiện']];
  const helpItem = ['#/help', 'Hướng dẫn'];
  if (me.role === 'admin') navItems.push(['#/admin/routers', 'Router'], ['#/admin/users', 'Người dùng'], ['#/admin/settings', 'Cài đặt']);
  navItems.push(helpItem, ['#/about', 'Giới thiệu']);
  const hash = location.hash || '#/';
  const nav = h('nav', { class: 'nav' }, navItems.map(([href, t]) => h('a', {
    href, class: (href === '#/' ? hash === '#/' || hash.startsWith('#/r/') : hash.startsWith(href)) ? 'on' : null,
  }, t)));
  const top = h('header', { class: 'top' }, h('div', { class: 'top-in' },
    h('a', { class: 'logo', href: '#/' }, h('img', { src: 'favicon.svg', alt: '' }), 'DrayPulse'), nav,
    h('div', { class: 'user' }, themeButton(),
      h('a', { href: '#/account', class: 'name', title: 'Tài khoản và giao diện' }, h('span', { class: 'long' }, me.username + (me.role === 'admin' ? ' (admin)' : '')), h('span', { class: 'short', 'aria-hidden': 'true' }, me.username.slice(0, 1).toUpperCase())),
      h('button', { class: 'sm', onclick: async () => { await api('POST', '/api/logout').catch(() => { }); me = null; showAuth(); } }, 'Đăng xuất'))));
  const main = h('main');
  fill($('#app'), top, main);
  const on = nav.querySelector('.on');
  if (on) nav.scrollLeft = on.offsetLeft - (nav.clientWidth - on.offsetWidth) / 2; // narrow screens
  return main;
}

function route() {
  if (!me) return;
  clearInterval(timer);
  closeModals();
  const parts = (location.hash || '#/').slice(2).split('?')[0].split('/');
  const main = shell();
  let p;
  if (parts[0] === 'r' && parts[1]) p = routerPage(+parts[1], parts[2] || 'overview');
  else if (parts[0] === 'events') p = eventsPage();
  else if (parts[0] === 'account') p = accountPage();
  else if (parts[0] === 'about') p = aboutPage();
  else if (parts[0] === 'help') p = helpPage(parts[1] ? decodeURIComponent(parts[1]) : '');
  else if (parts[0] === 'admin' && me.role === 'admin') p = ({ routers: adminRoutersPage, users: usersPage, settings: settingsPage })[parts[1]]?.();
  p = p || overviewPage();
  page = p;
  p.mount(main);
  refresh();
  if (p.every) timer = setInterval(() => { if (!document.hidden && !ui.modal && !ui.drag) refresh(); }, p.every);
}

async function refresh() {
  const p = page;
  if (!p || !p.load || p.loading) return;
  p.loading = true;
  try { const d = await p.load(); if (page === p) p.update(d); }
  catch (e) { if (e.status !== 401 && page === p) toast(e.message, 'bad'); }
  finally { p.loading = false; }
}

// ---------- auth screens ----------
async function showAuth() {
  clearInterval(timer);
  closeModals();
  let needed = false;
  try { needed = (await api('GET', '/api/setup')).needed; } catch { }
  needed ? showSetup() : showLogin();
}

function authForm(title, sub, fields, btnText, submit) {
  const err = h('div', { class: 'err-line' });
  const btn = h('button', { class: 'primary', type: 'submit' }, btnText);
  const form = h('form', { class: 'panel stack', onsubmit: async e => {
    e.preventDefault(); err.textContent = ''; btn.disabled = true;
    try { await submit(); } catch (x) { err.textContent = x.message; } finally { btn.disabled = false; }
  } }, h('h1', null, h('img', { src: 'favicon.svg', alt: '' }), title), h('p', { class: 'muted' }, sub), fields, err, btn);
  fill($('#app'), h('div', { class: 'auth' }, h('div', { class: 'auth-theme' }, themeButton()), form));
  form.querySelector('input').focus();
}

function showLogin() {
  const u = h('input', { autocomplete: 'username', required: true, maxlength: 64 });
  const p = h('input', { type: 'password', autocomplete: 'current-password', required: true, maxlength: 256 });
  authForm('DrayPulse', 'Giám sát router DrayTek', [field('Tên đăng nhập', u), field('Mật khẩu', p)], 'Đăng nhập', async () => {
    me = await api('POST', '/api/login', { username: u.value, password: p.value });
    boot();
  });
}

function showSetup() {
  const c = h('input', { required: true, placeholder: 'XXXX-XXXX', autocomplete: 'off' });
  const u = h('input', { value: 'admin', required: true, autocomplete: 'username' });
  const p = h('input', { type: 'password', required: true, minlength: 10, autocomplete: 'new-password' });
  const p2 = h('input', { type: 'password', required: true, autocomplete: 'new-password' });
  authForm('Khởi tạo DrayPulse', 'Nhập mã khởi tạo hiển thị trong cửa sổ/log của DrayPulse, rồi tạo tài khoản quản trị.',
    [field('Mã khởi tạo', c), field('Tên quản trị', u), field('Mật khẩu (≥ 10 ký tự)', p), field('Nhập lại mật khẩu', p2)], 'Tạo tài khoản', async () => {
      if (p.value !== p2.value) throw new Error('Hai mật khẩu không khớp');
      me = await api('POST', '/api/setup', { code: c.value, username: u.value, password: p.value });
      location.hash = me.role === 'admin' ? '#/admin/routers' : '#/';
      boot();
    });
}

// ---------- overview ----------
function overviewPage() {
  let grid, evBox;
  return {
    every: 5000,
    mount(main) {
      grid = h('div', { class: 'grid cards' });
      evBox = h('div');
      main.append(h('div', { class: 'stack' }, grid, h('div', { class: 'panel' }, h('div', { class: 'panel-h' }, h('h2', null, 'Sự kiện gần đây'), h('div', { class: 'grow' }), h('a', { href: '#/events' }, 'Xem tất cả')), evBox)));
    },
    load: () => api('GET', '/api/overview'),
    update(d) {
      patch(grid, d.routers.length ? d.routers.map(routerCard) : h('div', { class: 'panel panel-b' }, me.role === 'admin' ? ['Chưa có router nào. ', h('a', { href: '#/admin/routers' }, 'Thêm router đầu tiên →')] : 'Bạn chưa được cấp quyền xem router nào.'));
      patch(evBox, eventList(d.events, Object.fromEntries(d.routers.map(r => [r.id, r.name]))));
    },
  };
}

function routerCard(r) {
  const res = r.resource || {};
  r.wans = r.wans || []; r.downList = r.downList || [];
  const chips = r.wans.filter(w => w.configured || r.wans.every(x => !x.configured)).map(w => {
    const st = !w.configured ? (w.running ? 'up' : w.running === false ? 'down' : '') : (w.link.status === 'down' || w.inet.status === 'down') ? 'down' : w.inet.status === 'up' || (w.link.status === 'up' && w.inet.status === 'unknown') ? 'up' : '';
    return h('span', { class: 'chip ' + st, title: w.iface }, (st === 'down' ? '✕ ' : st === 'up' ? '✓ ' : '') + (w.label || w.iface));
  });
  return h('a', { key: r.id, class: 'panel rcard ' + (r.status === 'down' ? 'down' : ''), href: `#/r/${r.id}/overview` },
    h('div', { class: 'rc-head' }, h('span', { class: 'dot ' + r.status }), h('b', { class: 'grow' }, r.name), badge(r.status)),
    h('div', { class: 'rc-sub' }, [r.identity, res['board-name'], res.version && 'DrayOS ' + res.version.split(' ')[0]].filter(Boolean).join(' · ') || (r.mode === 'demo' ? 'Router mô phỏng' : '')),
    r.status === 'down' || r.status === 'waiting' ? h('div', { class: 'err-line' }, r.lastErr || (r.status === 'waiting' ? 'Đang chờ dữ liệu đầu tiên…' : 'Không nhận được dữ liệu')) : null,
    meterRow('CPU', r.cpu), meterRow('RAM', r.mem),
    chips.length ? h('div', { class: 'chips' }, chips) : null,
    r.downList.length ? h('ul', { class: 'downlist' }, r.downList.slice(0, 4).map(x => h('li', null, '● ' + x))) : null,
    h('div', { class: 'rc-foot' },
      h('span', null, (r.monitorsTotal ? `Thiết bị: ${r.monitorsTotal - r.monitorsDown}/${r.monitorsTotal}` : 'Chưa theo dõi thiết bị') + (r.clientsTotal ? ` · Client: ${r.clientsOnline}/${r.clientsTotal}` : '')),
      h('span', null, res.uptime ? 'Uptime ' + fmtDur(rosSec(res.uptime)) : ago(r.lastSeen))));
}

function eventList(events, names) {
  if (!events.length) return h('div', { class: 'empty' }, EV_EMPTY);
  return h('div', { class: 'tw' }, h('table', null, h('tbody', null, events.map(e => h('tr', { key: e.id },
    h('td', { class: 'nowrap muted small' }, fmtTime(e.at)),
    names ? h('td', { class: 'nowrap' }, h('a', { href: `#/r/${e.routerId}/events` }, names[e.routerId] || '#' + e.routerId)) : null,
    h('td', null, h('span', { class: 'dot ' + (e.level === 'warning' ? 'down' : 'up') }), ' ', e.msg))))));
}

// ---------- events page ----------
const EV_EMPTY = 'Chưa có sự kiện. Sự kiện được ghi khi router mất/có kết nối, WAN hoặc cổng đổi trạng thái, thiết bị theo dõi lỗi, router khởi động lại, IP WAN đổi hoặc có thiết bị mới vào mạng.';
function eventsPanel(title, key, withRouter) {
  const levelSel = h('select', { class: 'search', 'aria-label': 'Lọc theo mức' }, h('option', { value: '' }, 'Mọi mức'), h('option', { value: 'warning' }, 'Cảnh báo'), h('option', { value: 'info' }, 'Thông tin'));
  const p = tablePanel(title, key, levelSel);
  let last = null;
  levelSel.addEventListener('change', () => last && p.draw(...last));
  const draw = (events, names) => {
    const rows = levelSel.value ? events.filter(e => e.level === levelSel.value) : events;
    const cols = [
      { t: 'Thời gian', v: e => e.at, r: e => h('span', { class: 'nowrap small' }, fmtTime(e.at)) },
      withRouter ? { t: 'Router', v: e => names[e.routerId] || '', r: e => h('a', { href: `#/r/${e.routerId}/events` }, names[e.routerId] || '#' + e.routerId) } : null,
      { t: 'Mức', v: e => e.level, r: e => badge(e.level === 'warning' ? 'down' : 'up', e.level === 'warning' ? 'Cảnh báo' : 'Thông tin') },
      { t: 'Nội dung', v: e => e.msg },
    ].filter(Boolean);
    last = [cols, rows, { empty: EV_EMPTY }];
    if (p.state.sort == null) { p.state.sort = 0; p.state.desc = true; }
    p.draw(...last);
  };
  return { el: p.el, draw };
}

function eventsPage() {
  let panel, names = {};
  return {
    every: 10000,
    mount(main) { panel = eventsPanel('Nhật ký sự kiện', 'events-all', true); main.append(panel.el); },
    async load() {
      const [ov, ev] = await Promise.all([api('GET', '/api/overview'), api('GET', '/api/events?limit=1000')]);
      names = Object.fromEntries(ov.routers.map(r => [r.id, r.name]));
      return ev;
    },
    update(ev) { panel.draw(ev, names); },
  };
}

// ---------- router page ----------
const TABS = [['overview', 'Tổng quan'], ['wan', 'WAN'], ['devices', 'Thiết bị'], ['map', 'Sơ đồ'], ['ports', 'Cổng'], ['clients', 'Client'], ['vlan', 'VLAN'], ['ppp', 'VPN'], ['ip', 'IP & định tuyến'], ['syslog', 'Syslog'], ['audit', 'Kiểm tra AI'], ['events', 'Sự kiện']];

function routerPage(id, tab) {
  if (!TABS.some(t => t[0] === tab)) tab = 'overview';
  let head, tabsEl, body, view, shownTab = false;
  const t = ({ overview: tabOverview, wan: tabWan, devices: tabDevices, map: tabMap, ports: tabPorts, clients: tabClients, vlan: tabVlan, ppp: tabPpp, ip: tabIp, syslog: tabSyslog, audit: tabAudit, events: tabEvents })[tab](id);
  return {
    every: 5000,
    mount(main) {
      head = h('div'); tabsEl = h('nav', { class: 'tabs' }); body = h('div');
      main.append(head, tabsEl, body);
      t.mount(body);
    },
    load: () => api('GET', `/api/routers/${id}`),
    update(d) {
      view = d.router;
      // tolerate missing collections (new router, no devices yet, no data yet)
      view.ifaces = view.ifaces || []; view.monitors = view.monitors || []; view.sections = view.sections || {};
      view.wans = view.wans || []; view.detectedWans = view.detectedWans || []; view.downList = view.downList || []; view.clients = view.clients || [];
      const res = view.resource || {};
      patch(head, h('div', { class: 'rhead' },
        h('span', { class: 'dot ' + view.status }), h('h1', null, view.name), badge(view.status),
        h('span', { class: 'muted small' }, [view.identity, res['board-name'], res.version && 'DrayOS ' + res.version, view.conn].filter(Boolean).join(' · ')),
        h('div', { class: 'grow' }),
        h('span', { class: 'muted small' }, 'Cập nhật ' + ago(view.lastSeen)),
        me.role === 'admin' ? h('a', { class: 'btn', href: `#/admin/routers?edit=${id}` }, 'Cấu hình') : null),
        view.lastErr && view.status !== 'up' ? h('div', { class: 'err-line' }, view.lastErr) : null);
      const down = view.monitorsDown, wanDown = view.wans.filter(w => w.configured && (w.inet.status === 'down' || w.link.status === 'down')).length;
      const counts = { devices: [view.monitorsTotal, down], wan: [view.wans.length, wanDown], clients: [view.clientsTotal, 0], ppp: [(view.sections.ppp_active || []).length, 0],
        vlan: [(view.vlans || []).filter(x => x.enabled).length, 0] };
      patch(tabsEl, TABS.map(([k, label]) => h('a', { key: k, href: `#/r/${id}/${k}`, class: k === tab ? 'on' : null }, label,
        k === 'clients' && view.clientsTotal ? h('span', { class: 'n', title: 'đang hoạt động / tổng' }, view.clientsOnline + '/' + view.clientsTotal) :
        counts[k] && counts[k][0] ? h('span', { class: 'n ' + (counts[k][1] ? 'bad' : '') }, counts[k][1] ? counts[k][1] + '/' + counts[k][0] : counts[k][0]) : null)));
      const on = tabsEl.querySelector('.on');
      if (!shownTab) { shownTab = true; tabsEl.scrollLeft = on.offsetLeft - (tabsEl.clientWidth - on.offsetWidth) / 2; } // narrow screens
      t.update(view);
    },
  };
}

// --- overview tab: problems, gauges, ports, WANs, history, devices, subnets
// ring gauge with green/amber/red zones like Grafana's
function gauge(label, value, { warn = 75, crit = 90, text, sub, href, title } = {}) {
  const A0 = 135, SWEEP = 270, C = 60;
  const pt = (r, a) => { const x = a * Math.PI / 180; return (C + r * Math.cos(x)).toFixed(2) + ',' + (C + r * Math.sin(x)).toFixed(2); };
  const arc = (r, p0, p1) => { const a0 = A0 + SWEEP * p0 / 100, a1 = A0 + SWEEP * p1 / 100; return `M${pt(r, a0)}A${r},${r} 0 ${a1 - a0 > 180 ? 1 : 0} 1 ${pt(r, a1)}`; };
  const v = value == null ? null : Math.min(100, Math.max(0, value));
  const lvl = v == null ? '' : v >= crit ? 'bad' : v >= warn ? 'warn' : 'ok';
  return h(href ? 'a' : 'div', { class: 'gauge ' + lvl, href, title },
    s('svg', { viewBox: '0 0 120 104', role: 'img', 'aria-label': `${label}: ${v == null ? 'chưa có số liệu' : Math.round(v) + '%'}` },
      s('path', { class: 'zone ok', d: arc(56, 0, warn) }), s('path', { class: 'zone warn', d: arc(56, warn, crit) }), s('path', { class: 'zone bad', d: arc(56, crit, 100) }),
      s('path', { class: 'track', d: arc(46, 0, 100) }),
      v > 0 ? s('path', { class: 'val', d: arc(46, 0, Math.max(v, 1)) }) : null,
      s('text', { x: C, y: 67, 'text-anchor': 'middle' }, text || pct(value))),
    h('div', { class: 'g-label' }, label), sub ? h('div', { class: 'muted small' }, sub) : null);
}

const natSession = v => {
  const se = (v.sections.session || [])[0];
  if (!se || !+se.max) return null;
  const cur = +(se.current || se.used || 0);
  return { cur, max: +se.max, peak: +se.peak || 0, pct: cur * 100 / +se.max };
};
const wanState = w => !w.configured ? (w.running ? 'up' : w.running === false ? 'down' : 'unknown') : w.link.status === 'down' ? 'down' : w.inet.status === 'unknown' ? (w.link.status || 'unknown') : w.inet.status;

// everything on this router that needs attention, most serious first
function routerIssues(v) {
  const out = [], add = (lvl, tab, text) => out.push({ lvl, tab, text });
  if (v.status === 'down') add('down', 'events', `Router mất kết nối${v.since ? ' từ ' + fmtTime(v.since) : ''}. Số liệu bên dưới là lần cuối nhận được.`);
  for (const w of v.wans) {
    if (!w.configured) continue;
    const n = w.label ? `${w.label} (${w.iface})` : w.iface;
    if (w.link.status === 'down') add('down', 'wan', `${n} mất link${w.link.since ? ' đã ' + since(w.link.since) : ''}`);
    else if (w.inet.status === 'down') add('down', 'wan', `${n} mất Internet${w.inet.since ? ' đã ' + since(w.inet.since) : ''}`);
  }
  v.downList.forEach(x => add('down', 'devices', x.replace(/ từ (\S+)$/, ' mất kết nối từ $1')));
  if (v.cpu >= 90) add('warn', null, `CPU đang ở ${pct(v.cpu)}`);
  if (v.mem >= 90) add('warn', null, `RAM đang ở ${pct(v.mem)}`);
  const se = natSession(v);
  if (se && se.pct >= 85) add('warn', 'wan', `Session NAT đã dùng ${pct(se.pct)}`);
  for (const l of v.lans || []) if (l.enabled && l.dhcp && l.poolSize && l.leases / l.poolSize >= .9) add('warn', 'vlan', `${l.name} sắp hết IP: DHCP đã cấp ${l.leases}/${l.poolSize}`);
  if (v.blocking && v.blocking.autoPaused) add('warn', 'clients', 'Tự động chặn client đang tạm dừng');
  return out;
}

const RANGES = [[1, '1 giờ'], [6, '6 giờ'], [24, '24 giờ'], [168, '7 ngày'], [720, '30 ngày']];

function tabOverview(id) {
  let issues, sys, ports, wanGrid, devs, nets, evBox, ifSel, view, lastHist = 0, lastEv = 0, histSeq = 0, histKey = '';
  const group = [];
  const traffic = timeChart({ fmt: fmtBps, height: 300, mirror: ['▲ Vào (tải xuống)', '▼ Ra (tải lên)'], group, label: 'Biểu đồ lưu lượng', empty: 'Chưa có lịch sử lưu lượng (dữ liệu được ghi mỗi phút).' });
  const load = timeChart({ fmt: v => (Math.round(v * 10) / 10).toLocaleString('vi') + '%', height: 220, max: 100, group, label: 'Biểu đồ CPU và RAM', empty: 'Chưa có lịch sử CPU và RAM.' });
  const wanIfs = () => {
    const have = new Set(view.ifaces.filter(i => !i.disabled).map(i => i.name)), all = view.wans.filter(w => have.has(w.iface)), conf = all.filter(w => w.configured);
    return conf.length ? conf : all;
  };

  // each WAN keeps its colour in the cards and the chart, whatever is selected
  const colorOf = iface => (Math.max(0, wanIfs().findIndex(w => w.iface === iface)) % 4) + 1;

  const loadHist = async () => {
    lastHist = Date.now();
    const seq = ++histSeq, one = ui.hist.iface, hours = ui.hist.hours;
    const list = one ? [{ iface: one }] : wanIfs();
    const q = list.map(w => '&iface=' + encodeURIComponent(w.iface)).join('');
    let d;
    try { d = await api('GET', `/api/routers/${id}/history?hours=${hours}${q}`); } catch (e) { if (e.status !== 401) toast(e.message, 'bad'); return; }
    if (seq !== histSeq) return; // a newer request (other range or interface) is on its way
    const now = Date.now(), key = hours + '|' + q;
    const base = { from: now - hours * 3600000, to: now, gap: d.bucket * 3, times: d.points.map(p => p.t), keepZoom: key === histKey };
    histKey = key;
    traffic.set({ ...base, series: list.flatMap(w => {
      const x = (d.ifaces || {})[w.iface] || { rx: [], tx: [] }, n = one ? '' : (w.label || w.iface) + ' · ', c = colorOf(w.iface);
      return [{ name: n + 'vào', c, vals: x.rx }, { name: n + 'ra', c, vals: x.tx, neg: true }];
    }) });
    load.set({ ...base, series: [{ name: 'CPU', c: 5, vals: d.points.map(p => p.cpu) }, { name: 'RAM', c: 3, vals: d.points.map(p => p.mem) }] });
  };
  const loadEvents = async () => {
    lastEv = Date.now();
    try { patch(evBox, eventList((await api('GET', `/api/events?router=${id}&limit=8`)) || [])); } catch { /* shown again on the next round */ }
  };

  const drawSys = v => {
    const r = v.resource || {}, se = natSession(v);
    const health = (v.sections.health || []).filter(x => /temperature|voltage/.test(x.name)).slice(0, 3);
    const kv = (k, val) => val ? [h('dt', null, k), h('dd', null, val)] : null;
    patch(sys,
      h('div', { class: 'gauges' }, gauge('CPU', v.cpu), gauge('RAM', v.mem),
        se ? gauge('Session NAT', se.pct, { crit: 85, warn: 70, sub: `${se.cur.toLocaleString('vi')} / ${se.max.toLocaleString('vi')}`, title: se.peak ? 'Cao nhất: ' + se.peak.toLocaleString('vi') : null }) : null),
      h('dl', { class: 'kv' },
        kv('Model', r['board-name']), kv('Firmware', r.version && 'DrayOS ' + r.version), kv('Ngày build', r.build),
        kv('Chạy liên tục', r.uptime && fmtDur(rosSec(r.uptime))),
        health.map(x => kv(x.name === 'temperature' ? 'Nhiệt độ' : x.name === 'voltage' ? 'Điện áp' : x.name, x.value + (x.type === 'C' ? ' °C' : x.type === 'V' ? ' V' : '')))));
  };

  const drawPorts = v => {
    const lp = lanPorts(v);
    const list = [...wanPorts(v).filter(i => i.st !== 'off'), ...lp.list, ...v.ifaces.filter(i => i.type === 'wlan')
      .map(i => ({ ...i, st: i.disabled ? 'off' : i.running ? 'up' : 'idle', text: i.disabled ? 'Tắt' : i.running ? 'Có link' : 'Không link' }))];
    const tile = i => {
      const lan = !!i.short, down = lan ? i.txBps : i.rxBps, up = lan ? i.rxBps : i.txBps, sum = (down || 0) + (up || 0), rated = !lan || lp.counted;
      const sub = i.st !== 'up' ? i.text.toLowerCase() : rated && sum >= 1000 ? fmtBps(sum).replace(/bps$/, 'b/s') : i.clients ? i.clients + ' client' : i.text.toLowerCase();
      return h('a', { key: i.name, class: `port ${i.st} ${lan ? '' : 'wan'}`, href: `#/r/${id}/ports`,
        title: [i.name + (i.comment ? ' – ' + i.comment : ''), i.text, i.clients ? i.clients + ' client hoạt động' : '', rated ? `Tải xuống ${fmtBps(down)} · Tải lên ${fmtBps(up)}` : 'Router không đếm lưu lượng từng cổng LAN'].filter(Boolean).join('\n') },
        s('svg', { viewBox: '0 0 40 32', 'aria-hidden': 'true' }, s('path', { class: 'jack', d: 'M4,4H36V28H27V24H13V28H4Z' }), s('path', { class: 'pins', d: 'M11,4V10M15,4V10M19,4V10M23,4V10M27,4V10' })),
        h('b', null, i.short || i.name), h('span', { class: 'small' }, i.st === 'idle' ? 'trống' : sub));
    };
    patch(ports, list.length ? h('div', { class: 'ports' }, list.map(tile)) : h('div', { class: 'empty' }, 'Chưa đọc được danh sách cổng (cần SNMP).'));
  };

  const drawWans = v => {
    const det = new Map((v.sections.wan_status || []).map(x => [x.name, x])), ses = new Map((v.sections.session || []).map(x => [x.name, +x.current]));
    const list = v.wans.some(w => w.configured) ? v.wans.filter(w => w.configured) : v.wans;
    const top = Math.max(1, ...list.map(w => Math.max(w.rxBps || 0, w.txBps || 0)));
    const rate = (sym, t, val) => { const bar = h('i'); bar.style.width = Math.max(0, (val || 0) * 100 / top) + '%';
      return h('div', { class: 'rate' }, h('div', { class: 'small muted' }, h('i', { class: 'arrow' }, sym), ' ', t), h('div', { class: 'num' }, fmtBps(val)), h('div', { class: 'bar' }, bar)); };
    patch(wanGrid, list.length ? list.map(w => {
      const x = det.get(w.iface) || {}, st = wanState(w), n = ses.get(w.iface);
      const text = st === 'up' ? (w.configured && w.inet.status === 'up' ? 'Internet thông' : 'Có link') : st === 'down' ? (w.configured && w.link.status !== 'down' ? 'Mất Internet' : 'Mất link') : 'Chưa rõ';
      const kv = (k, val, cls) => val ? h('div', null, h('span', { class: 'muted' }, k), h('span', { class: cls }, val)) : null;
      return h('a', { key: w.iface, class: `panel wan-card ${st} c${colorOf(w.iface)}`, href: `#/r/${id}/wan` },
        h('div', { class: 'rc-head' }, h('span', { class: 'dot ' + st }), h('b', { class: 'grow' }, w.label || w.iface, w.label ? h('span', { class: 'muted small' }, ' ' + w.iface) : null), badge(st, text)),
        h('div', { class: 'rates' }, rate('▼', 'Tải xuống', w.rxBps), rate('▲', 'Tải lên', w.txBps)),
        h('div', { class: 'wan-kv' }, kv('Ping', w.inet.rtt > 0 ? w.inet.rtt.toFixed(1) + ' ms' : null), kv('IP', w.publicIp || x.address, 'mono'), kv('Kiểu', x.mode),
          kv('Session', n >= 0 ? n.toLocaleString('vi') : null), kv('Đã nối', +x.uptime ? fmtDur(+x.uptime) : null)));
    }) : h('div', { class: 'panel empty' }, 'Chưa phát hiện đường WAN nào.'));
  };

  const drawDevs = v => {
    const list = v.monitors.filter(m => m.kind !== 'virtual' && m.enabled), rank = m => m.state?.status === 'down' ? 0 : m.state?.status === 'up' ? 2 : 1;
    const up = list.filter(m => m.state?.status === 'up').length;
    patch(devs, h('div', { class: 'panel-h' }, h('h2', null, 'Thiết bị theo dõi'), list.length ? badge(up === list.length ? 'up' : list.some(m => !rank(m)) ? 'down' : 'waiting', `${up}/${list.length} hoạt động`) : null, h('div', { class: 'grow' }), h('a', { href: `#/r/${id}/devices` }, 'Chi tiết')),
      list.length ? h('div', { class: 'panel-b dev-grid' }, [...list].sort((a, b) => rank(a) - rank(b) || a.name.localeCompare(b.name, 'vi', { numeric: true })).slice(0, 24).map(m => {
        const st = m.state?.status || 'unknown';
        return h('div', { key: m.id, class: 'dev ' + st, title: `${m.name} – ${m.ip}\n${ST_TEXT[st] || ''}${m.avail24 != null ? `\nSẵn sàng 24h: ${m.avail24.toFixed(1)}%` : ''}` }, h('span', { class: 'dot ' + st }), h('span', { class: 'dev-n' }, m.name),
          h('span', { class: 'muted small nowrap' }, st === 'down' ? since(m.state.since) : m.state?.rtt > 0 ? m.state.rtt.toFixed(0) + ' ms' : ''));
      })) : h('div', { class: 'empty' }, 'Chưa theo dõi thiết bị nào.'),
      list.length > 24 ? h('div', { class: 'hint panel-b' }, `và ${list.length - 24} thiết bị khác`) : null);
  };

  const drawNets = v => {
    const lans = (v.lans || []).filter(l => l.enabled), vpn = v.sections.ppp_active;
    patch(nets, h('div', { class: 'panel-h' }, h('h2', null, 'Mạng nội bộ & VPN')),
      h('div', { class: 'counts' },
        h('a', { href: `#/r/${id}/clients` }, h('b', null, v.clientsTotal ? v.clientsOnline : '–'), h('span', null, v.clientsTotal ? `client hoạt động / ${v.clientsTotal}` : 'client')),
        h('a', { href: `#/r/${id}/ppp` }, h('b', null, vpn ? vpn.length : '–'), h('span', null, 'VPN đang kết nối')),
        v.blocking ? h('a', { href: `#/r/${id}/clients` }, h('b', null, (v.blocking.devices || []).length + (v.blocking.ips || []).filter(b => !b.mac).length), h('span', null, 'client bị chặn')) : null),
      lans.length ? h('div', { class: 'tw' }, h('table', null, h('thead', null, h('tr', null, ['Subnet', 'Client', 'DHCP đã cấp'].map(x => h('th', null, x)))), h('tbody', null, lans.map(l => h('tr', { key: l.name },
        h('td', null, h('a', { href: `#/r/${id}/vlan` }, h('b', null, l.name)), h('div', { class: 'mono small muted' }, l.network)), h('td', { class: 'nowrap' }, `${l.online}/${l.clients}`), h('td', null, l.dhcp ? poolBar(l.leases, l.poolSize) : h('span', { class: 'muted small' }, 'DHCP tắt'))))))) : null);
  };

  return {
    mount(el) {
      issues = h('div'); sys = h('div', { class: 'panel-b sys' }); ports = h('div', { class: 'panel-b' }); wanGrid = h('div', { class: 'grid wans' });
      devs = h('div', { class: 'panel' }); nets = h('div', { class: 'panel' }); evBox = h('div');
      ifSel = h('select', { class: 'inline', 'aria-label': 'Interface của biểu đồ', onchange: e => { ui.hist.iface = e.target.value; loadHist(); } });
      const seg = h('div', { class: 'seg' }, RANGES.map(([n, t]) => h('button', { type: 'button', class: ui.hist.hours === n ? 'on' : null, onclick: e => {
        ui.hist.hours = n; [...seg.children].forEach(b => b.classList.remove('on')); e.target.classList.add('on'); loadHist();
      } }, t)));
      const head = (t, ...more) => h('div', { class: 'panel-h' }, h('h2', null, t), more);
      el.append(h('div', { class: 'stack' }, issues,
        h('div', { class: 'grid ov-top' }, h('div', { class: 'panel' }, head('Tình trạng router'), sys), h('div', { class: 'panel' }, head('Cổng', h('div', { class: 'grow' }), h('a', { href: `#/r/${id}/ports` }, 'Chi tiết')), ports)),
        wanGrid,
        h('div', { class: 'panel' }, head('Lưu lượng', ifSel, h('div', { class: 'grow' }), seg), h('div', { class: 'panel-b' }, traffic.el)),
        h('div', { class: 'panel' }, head('CPU & RAM'), h('div', { class: 'panel-b' }, load.el)),
        h('div', { class: 'grid two' }, devs, nets),
        h('div', { class: 'panel' }, head('Sự kiện gần đây', h('div', { class: 'grow' }), h('a', { href: `#/r/${id}/events` }, 'Xem tất cả')), evBox)));
    },
    update(v) {
      view = v;
      const iss = routerIssues(v);
      patch(issues, v.status === 'waiting' ? h('div', { class: 'status-line warn' }, h('b', null, 'Đang chờ dữ liệu đầu tiên từ router…')) :
        v.status === 'disabled' ? h('div', { class: 'status-line' }, h('b', null, 'Router đang tạm dừng giám sát.')) :
        iss.length ? h('div', { class: 'status-line ' + (iss.some(x => x.lvl === 'down') ? 'down' : 'warn') }, h('b', null, `⚠ ${iss.length} vấn đề cần xem`),
          h('ul', null, iss.slice(0, 8).map(x => h('li', null, x.tab ? h('a', { href: `#/r/${id}/${x.tab}` }, x.text) : x.text)), iss.length > 8 ? h('li', null, `và ${iss.length - 8} vấn đề khác`) : null)) :
        h('div', { class: 'status-line up' }, h('b', null, '✓ Mọi thứ đang hoạt động bình thường')));
      drawSys(v); drawPorts(v); drawWans(v); drawDevs(v); drawNets(v);
      const wans = wanIfs(), names = v.ifaces.filter(i => !i.disabled && ((i.rxBytes || 0) + (i.txBytes || 0) > 0 || wans.some(w => w.iface === i.name))).map(i => i.name); // nothing to draw for unused ports
      if (ui.hist.iface && !names.includes(ui.hist.iface)) ui.hist.iface = '';
      if (!ui.hist.iface && !wans.length) ui.hist.iface = names[0] || '';
      const opts = [...(wans.length ? [['', wans.length > 1 ? 'Tất cả WAN' : 'WAN']] : []), ...names.map(n => { const w = v.wans.find(x => x.iface === n); return [n, w && w.label ? `${n} (${w.label})` : n]; })];
      const key = JSON.stringify(opts);
      if (ifSel.dataset.key !== key) { ifSel.dataset.key = key; fill(ifSel, opts.map(([k, t]) => h('option', { value: k }, t))); }
      ifSel.value = ui.hist.iface;
      if (Date.now() - lastHist > 60000) loadHist();
      if (Date.now() - lastEv > 15000) loadEvents();
    },
  };
}

// --- WAN tab
function tabWan(id) {
  let p, note, ws;
  return {
    mount(el) {
      p = tablePanel('Đường truyền WAN', 'wan');
      ws = tablePanel('Trạng thái WAN trên router (wan status)', 'wanst');
      note = h('div', { class: 'hint' });
      el.append(h('div', { class: 'stack' }, p.el, note, ws.el));
    },
    update(v) {
      const st = w => w.configured ? (w.link.status === 'down' ? 'down' : w.inet.status) : (w.running ? 'up' : w.running === false ? 'down' : 'unknown');
      p.draw([
        { t: 'WAN', v: w => w.label || w.iface, r: w => h('div', null, h('b', null, w.label || w.iface), w.label ? h('div', { class: 'muted small' }, w.iface) : null) },
        { t: 'Link', v: w => w.running ? 1 : 0, r: w => w.running == null ? badge('error', 'Không thấy') : badge(w.running ? 'up' : 'down', w.running ? 'Có link' : 'Mất link') },
        { t: 'Internet', v: w => st(w), r: w => w.configured ? badge(w.inet.status, w.inet.status === 'up' ? 'Thông' : w.inet.status === 'down' ? 'Mất Internet' : null) : h('span', { class: 'muted small' }, 'chưa theo dõi') },
        { t: 'Ping', num: true, v: w => w.inet.rtt, r: w => w.inet.rtt > 0 ? w.inet.rtt.toFixed(1) + ' ms' : '–' },
        { t: 'Vào', num: true, v: w => w.rxBps, r: w => fmtBps(w.rxBps) },
        { t: 'Ra', num: true, v: w => w.txBps, r: w => fmtBps(w.txBps) },
        { t: 'IP public', v: w => w.publicIp, r: w => h('span', { class: 'mono small' }, w.publicIp || '–') },
        { t: 'Từ lúc', v: w => w.inet.since, r: w => w.configured && w.inet.since ? since(w.inet.since) : '–' },
      ], v.wans, { empty: 'Không phát hiện WAN nào', rowClass: w => w.configured ? null : 'off' });
      patch(note, v.wans.some(w => !w.configured) ?
        ['WAN mờ là gợi ý tự phát hiện, chưa được kiểm tra Internet. ', me.role === 'admin' ? h('a', { href: `#/admin/routers?edit=${id}` }, 'Chọn WAN cần theo dõi →') : 'Liên hệ quản trị để bật theo dõi.'] :
        `Internet được kiểm tra bằng ping ${v.wanTarget} qua từng WAN mỗi 30 giây (lệnh “ip ping” trên router khi có Telnet/SSH; nếu không, ping từ máy DrayPulse); báo mất sau 2 lần liên tiếp thất bại.`);
      const sessOf = n => { const r = (v.sections.session || []).find(x => x.name === n); return r ? +r.current : null; };
      ws.draw([
        { t: 'WAN', v: x => x.name, r: x => h('div', null, h('b', null, x.name), x.label && x.label !== x.name ? h('div', { class: 'muted small' }, x.label) : null) },
        { t: 'Trạng thái', v: x => x.status, r: x => x.enabled === 'false' ? badge('disabled', 'Tắt') : badge(x.status === 'up' ? 'up' : 'down', x.state || x.status) },
        { t: 'Kiểu', v: x => x.mode, r: x => x.mode || '–' },
        { t: 'IP', v: x => ipKey(x.address || ''), r: x => h('span', { class: 'mono' }, x.address || '–') },
        { t: 'Gateway', v: x => x.gateway, r: x => h('span', { class: 'mono' }, x.gateway || '–') },
        { t: 'DNS', v: x => x.dns, r: x => h('span', { class: 'mono small' }, x.dns || '') },
        { t: 'Session', num: true, v: x => sessOf(x.name), r: x => sessOf(x.name) == null ? '–' : sessOf(x.name).toLocaleString('vi') },
        { t: 'Đã kết nối', num: true, v: x => +x.uptime || 0, r: x => +x.uptime ? fmtDur(+x.uptime) : '–' },
      ], v.sections.wan_status || [], { empty: 'Cần bật Telnet/SSH để đọc trạng thái WAN chi tiết.', rowClass: x => x.enabled === 'false' ? 'off' : null });
    },
  };
}

// --- devices tab
function tabDevices(id) {
  let p, view;
  return {
    mount(el) {
      const extra = me.role === 'admin' ? h('div', { class: 'row' },
        h('button', { class: 'primary', onclick: () => monitorForm(id, view, {}) }, '+ Thêm thiết bị'),
        h('button', { onclick: () => suggestForm(id, view) }, 'Thêm từ DHCP/ARP')) : null;
      p = tablePanel('Thiết bị theo dõi (ping định kỳ)', 'dev-' + id, extra);
      el.append(p.el);
    },
    update(v) {
      view = v;
      const parentName = m => m.parentId ? (v.monitors.find(x => x.id === m.parentId) || {}).name || '?' : v.name;
      const cols = [
        { t: 'Trạng thái', v: m => m.kind === 'virtual' ? 'z' : m.state?.status || 'unknown', r: m => m.kind === 'virtual' ? h('span', { class: 'muted small' }, 'nút ảo') : !m.enabled ? badge('disabled', 'Tạm dừng') : badge(m.state?.status || 'unknown') },
        { t: 'Tên', v: m => m.name, r: m => h('div', null, h('b', null, m.name), h('div', { class: 'muted small' }, KIND[m.kind]?.[1] || m.kind)) },
        { t: 'IP', v: m => ipKey(m.ip), r: m => h('span', { class: 'mono' }, m.ip || '–') },
        { t: 'Ping', num: true, v: m => m.state?.rtt, r: m => m.state?.rtt > 0 ? m.state.rtt.toFixed(1) + ' ms' : '–' },
        { t: 'Sẵn sàng 24h', num: true, v: m => m.avail24, r: m => m.avail24 == null ? '–' : m.avail24.toFixed(m.avail24 === 100 ? 0 : 2) + '%' },
        { t: 'Từ lúc', v: m => m.state?.since, r: m => m.state?.since ? since(m.state.since) : '–' },
        { t: 'Nối với', v: parentName },
        { t: 'Cảnh báo', v: m => m.notify ? 1 : 0, r: m => m.kind === 'virtual' ? '–' : m.notify ? (m.repeatMin ? `Có, nhắc ${m.repeatMin}′` : 'Có') : 'Không' },
      ];
      if (me.role === 'admin') cols.push({ t: '', r: m => h('div', { class: 'row' }, h('button', { class: 'sm', onclick: () => monitorForm(id, view, m) }, 'Sửa')) });
      p.draw(cols, v.monitors, { empty: me.role === 'admin' ? 'Chưa có thiết bị. Bấm “Thêm thiết bị” hoặc chọn từ danh sách DHCP.' : 'Chưa có thiết bị', rowClass: m => m.enabled ? null : 'off' });
    },
  };
}

function descendants(monitors, id) {
  const out = new Set([id]); let grew = true;
  while (grew) { grew = false; for (const m of monitors) if (m.parentId && out.has(m.parentId) && !out.has(m.id)) { out.add(m.id); grew = true; } }
  return out;
}

function monitorForm(routerId, view, m) {
  const isNew = !m.id;
  const name = h('input', { value: m.name || '', required: true, maxlength: 64 });
  const ip = h('input', { value: m.ip || '', placeholder: '192.168.88.10', class: 'mono' });
  const kind = h('select', null, Object.entries(KIND).map(([k, [, t]]) => h('option', { value: k, selected: (m.kind || 'device') === k }, t)));
  const blocked = isNew ? new Set() : descendants(view.monitors, m.id);
  const parent = h('select', null, h('option', { value: '' }, view.name + ' (router)'),
    view.monitors.filter(x => !blocked.has(x.id)).map(x => h('option', { value: x.id, selected: m.parentId === x.id }, x.name + (x.ip ? ` (${x.ip})` : ''))));
  const enabled = h('input', { type: 'checkbox', checked: isNew ? true : m.enabled });
  const notify = h('input', { type: 'checkbox', checked: isNew ? true : m.notify });
  const repeat = h('select', null, [[0, 'Chỉ báo một lần'], [15, 'Nhắc lại mỗi 15 phút'], [30, 'Nhắc lại mỗi 30 phút'], [60, 'Nhắc lại mỗi giờ'], [120, 'Nhắc lại mỗi 2 giờ']].map(([v, t]) => h('option', { value: v, selected: (m.repeatMin || 0) === v }, t)));
  const syncKind = () => { const virt = kind.value === 'virtual'; ip.disabled = virt; ip.required = !virt; };
  kind.addEventListener('change', syncKind); syncKind();
  const actions = [{ t: 'Huỷ', fn: c => c() }, { t: isNew ? 'Thêm' : 'Lưu', cls: 'primary', submit: true, fn: async close => {
    const body = { name: name.value, ip: ip.value, kind: kind.value, parentId: parent.value ? +parent.value : null, enabled: enabled.checked, notify: notify.checked, repeatMin: +repeat.value };
    try {
      await api(isNew ? 'POST' : 'PUT', isNew ? `/api/admin/routers/${routerId}/monitors` : `/api/admin/monitors/${m.id}`, body);
      close(); toast('Đã lưu thiết bị', 'ok'); refresh();
    } catch (e) { toast(e.message, 'bad'); }
  } }];
  if (!isNew) actions.unshift({ t: 'Xoá', cls: 'danger', fn: async close => {
    if (!await ask(`Xoá “${m.name}”? Các thiết bị nối với nó sẽ chuyển lên nút cha.`, 'Xoá', 'danger')) return;
    try { await api('DELETE', `/api/admin/monitors/${m.id}`); close(); refresh(); } catch (e) { toast(e.message, 'bad'); }
  } });
  modal(isNew ? 'Thêm thiết bị' : 'Sửa thiết bị', h('div', { class: 'form' },
    field('Tên hiển thị', name), field('Địa chỉ IP', ip), field('Loại', kind), field('Nối với (trên sơ đồ)', parent),
    h('div', { class: 'full row' }, check('Ping định kỳ', enabled), check('Báo khi mất kết nối (Telegram/Zalo)', notify)), field('Khi vẫn chưa khắc phục', repeat),
    h('p', { class: 'hint full' }, 'Router ping 2 gói mỗi 30 giây. Thiết bị chỉ bị báo mất kết nối sau 2 lần liên tiếp không phản hồi; lỗi chạy lệnh ping không được tính.')), actions);
}

function suggestForm(routerId, view) {
  const have = new Set(view.monitors.map(m => m.ip));
  const items = [];
  for (const c of view.clients) if (c.ip && !have.has(c.ip) && !items.some(i => i.ip === c.ip)) items.push({ name: c.name || (c.vendor ? c.vendor + ' ' + c.ip : c.ip), ip: c.ip, kind: 'device', src: (c.online ? 'đang hoạt động · ' : '') + (c.vendor || NAME_SRC[c.nameSrc] || '') });
  const boxes = items.map(i => ({ i, cb: h('input', { type: 'checkbox' }) }));
  modal('Thêm thiết bị từ dữ liệu router', boxes.length ? h('div', { class: 'tw' }, h('table', null, h('tbody', null, boxes.map(({ i, cb }) => h('tr', null,
    h('td', null, cb), h('td', null, i.name), h('td', { class: 'mono' }, i.ip), h('td', { class: 'muted small' }, i.src)))))) :
    h('div', { class: 'empty' }, 'Không còn địa chỉ nào chưa theo dõi.'), [{ t: 'Đóng', fn: c => c() }, { t: 'Thêm mục đã chọn', cls: 'primary', submit: true, fn: async close => {
      const chosen = boxes.filter(b => b.cb.checked);
      for (const { i } of chosen) {
        try { await api('POST', `/api/admin/routers/${routerId}/monitors`, { name: i.name, ip: i.ip, kind: i.kind, enabled: true, notify: true, repeatMin: 0, parentId: null }); }
        catch (e) { toast(i.ip + ': ' + e.message, 'bad'); }
      }
      close(); if (chosen.length) toast(`Đã thêm ${chosen.length} thiết bị`, 'ok'); refresh();
    } }]);
}

// --- topology tab
function tabMap(id) {
  let wrap, svg, saveBtn, view, pos = {}, dirty = false, centred = false;
  const NW = 170, NH = 50;
  const key = n => n.id === 0 ? 'r' : 'm' + n.id;

  function autoLayout(nodes) {
    // simple top-down tree: router on top, children spread by subtree width
    const kids = {};
    for (const n of nodes) if (n.id !== 0) { const p = n.parentId && nodes.some(x => x.id === n.parentId) ? n.parentId : 0; (kids[p] = kids[p] || []).push(n); }
    const out = {}; let cursor = 0;
    const place = (n, depth) => {
      const ch = kids[n.id] || [];
      if (!ch.length) { out[key(n)] = { x: cursor * (NW + 30), y: depth * 110 }; cursor++; return; }
      const start = cursor;
      ch.forEach(c => place(c, depth + 1));
      out[key(n)] = { x: (start + cursor - 1) / 2 * (NW + 30), y: depth * 110 };
    };
    place(nodes[0], 0);
    return out;
  }

  function draw() {
    const nodes = [{ id: 0, name: view.name, ip: view.identity || '', kind: 'router', status: view.status, x: view.mapX, y: view.mapY },
      ...view.monitors.map(m => ({ ...m, status: m.kind === 'virtual' ? 'virtual' : !m.enabled ? 'unknown' : m.state?.status || 'unknown' }))];
    const auto = autoLayout(nodes);
    for (const n of nodes) if (!pos[key(n)]) pos[key(n)] = n.x != null && n.y != null ? { x: n.x, y: n.y } : auto[key(n)];
    const xs = nodes.map(n => pos[key(n)].x), ys = nodes.map(n => pos[key(n)].y);
    const minX = Math.min(...xs) - 30, minY = Math.min(...ys) - 30, maxX = Math.max(...xs) + NW + 30, maxY = Math.max(...ys) + NH + 30;
    svg = s('svg', { class: 'map', viewBox: `${minX} ${minY} ${maxX - minX} ${maxY - minY}` });
    svg.style.maxWidth = Math.max(640, (maxX - minX) * 1.1) + 'px';
    const edges = s('g'), layer = s('g');
    svg.append(edges, layer);
    const edgeEls = [];
    for (const n of nodes) {
      if (n.id === 0) continue;
      const p = n.parentId && nodes.some(x => x.id === n.parentId) ? nodes.find(x => x.id === n.parentId) : nodes[0];
      const line = s('path', { class: 'edge' + (n.status === 'down' ? ' down' : '') });
      edgeEls.push({ line, a: key(p), b: key(n) });
      edges.append(line);
    }
    const layoutEdges = () => {
      for (const e of edgeEls) {
        const a = pos[e.a], b = pos[e.b];
        const x1 = a.x + NW / 2, y1 = a.y + NH, x2 = b.x + NW / 2, y2 = b.y, my = (y1 + y2) / 2;
        e.line.setAttribute('d', `M${x1},${y1} C${x1},${my} ${x2},${my} ${x2},${y2}`);
      }
    };
    for (const n of nodes) {
      const k = key(n), [abbr] = n.id === 0 ? ['RT'] : KIND[n.kind] || ['?'];
      const g = s('g', { class: `node ${n.status} ${n.kind === 'virtual' ? 'virtual' : ''} ${n.id === 0 ? 'router' : ''} ${me.role === 'admin' ? 'drag' : ''}`, transform: `translate(${pos[k].x},${pos[k].y})` },
        s('title', null, `${n.name}${n.ip ? ' – ' + n.ip : ''}\n${ST_TEXT[n.status] || ''}`),
        s('rect', { class: 'bg', width: NW, height: NH, rx: 9 }),
        s('rect', { class: 'kind', x: 8, y: 12, width: 30, height: 26, rx: 6 }),
        s('text', { class: 'kind', x: 23, y: 29, 'text-anchor': 'middle' }, abbr),
        s('text', { x: 46, y: 22 }, n.name.length > 17 ? n.name.slice(0, 16) + '…' : n.name),
        s('text', { class: 'ip', x: 46, y: 38 }, n.ip || (n.kind === 'virtual' ? 'không ping' : '')));
      if (me.role === 'admin') {
        g.addEventListener('touchstart', e => e.preventDefault(), { passive: false }); // a finger on a node moves it, elsewhere it pans the map
        g.addEventListener('pointerdown', e => {
          e.preventDefault(); g.setPointerCapture(e.pointerId); ui.drag = true;
          const m = svg.getScreenCTM().inverse();
          const pt = (ev) => { const p = new DOMPoint(ev.clientX, ev.clientY).matrixTransform(m); return p; };
          const start = pt(e), origin = { ...pos[k] };
          const move = ev => {
            const p = pt(ev);
            pos[k] = { x: Math.round((origin.x + p.x - start.x) / 10) * 10, y: Math.round((origin.y + p.y - start.y) / 10) * 10 };
            g.setAttribute('transform', `translate(${pos[k].x},${pos[k].y})`); layoutEdges();
            if (!dirty) { dirty = true; saveBtn.classList.remove('hidden'); }
          };
          const up = () => { g.removeEventListener('pointermove', move); g.removeEventListener('pointerup', up); g.removeEventListener('pointercancel', up); ui.drag = false; };
          g.addEventListener('pointermove', move); g.addEventListener('pointerup', up); g.addEventListener('pointercancel', up);
        });
      }
      layer.append(g);
    }
    layoutEdges();
    fill(wrap, svg);
    if (!centred && wrap.clientWidth) { centred = true; wrap.scrollLeft = (wrap.scrollWidth - wrap.clientWidth) / 2; } // narrow screens: start at the router
  }

  return {
    mount(el) {
      wrap = h('div', { class: 'map-wrap' });
      saveBtn = h('button', { class: 'primary hidden', onclick: e => busy(e.target, async () => {
        const nodes = Object.entries(pos).map(([k, p]) => ({ id: k === 'r' ? 0 : +k.slice(1), x: p.x, y: p.y }));
        await api('PUT', `/api/admin/routers/${id}/layout`, { nodes });
        dirty = false; saveBtn.classList.add('hidden'); toast('Đã lưu sơ đồ', 'ok');
      }) }, 'Lưu bố cục');
      const tools = me.role === 'admin' ? h('div', { class: 'row' }, saveBtn,
        h('button', { onclick: () => { if (!view) return; pos = autoLayout([{ id: 0 }, ...view.monitors].map(n => n)); dirty = true; saveBtn.classList.remove('hidden'); draw(); } }, 'Tự sắp xếp'),
        h('button', { onclick: () => view && monitorForm(id, view, {}) }, '+ Thêm nút')) : null;
      el.append(h('div', { class: 'panel' }, h('div', { class: 'panel-h' }, h('h2', null, 'Sơ đồ mạng'), h('span', { class: 'muted small' }, me.role === 'admin' ? 'Kéo thả để sắp xếp. Đường nối theo mục “Nối với” của thiết bị.' : ''), h('div', { class: 'grow' }), tools), wrap));
    },
    update(v) {
      view = v;
      if (dirty || ui.drag) return; // don't move nodes under the user's hands
      pos = {};
      draw();
    },
  };
}

// --- ports tab
// LAN ports as far as the router can tell. Vigor 2926/3912 report every LAN port
// as "up", plugged in or not, and the 2926 counts no traffic per port. The link
// state is believed only when some port is down (same rule as lanLinkTrusted in
// vlan.go); otherwise traffic and the clients seen on the port decide.
function lanPorts(v) {
  const list = v.ifaces.filter(i => /^LAN_PORT\d+$/.test(i.name)), used = i => (i.rxBytes || 0) + (i.txBytes || 0) > 0;
  const trusted = list.some(i => !i.running), counted = list.some(used), online = {};
  for (const c of v.clients || []) if (c.online && /^P\d+$/i.test(c.port || '')) { const k = c.port.toUpperCase(); online[k] = (online[k] || 0) + 1; }
  // Vigor 3912 ports can serve as WAN: such a port is in no VLAN while the WAN of
  // the same number is on. Other models have WAN jacks of their own.
  const member = new Set((v.sections.vlan || []).flatMap(r => (r.ports || '').toUpperCase().split(',')).filter(Boolean));
  const shared = /3912/.test((v.resource || {})['board-name'] || '') && member.size > 0;
  const wanOf = i => shared && !member.has(i.name.replace('LAN_PORT', 'P')) && !online[i.name.replace('LAN_PORT', 'P')] &&
    v.ifaces.find(w => w.name === i.name.replace('LAN_PORT', 'WAN') && !w.disabled);
  return { trusted, counted, list: list.map(i => {
    const wan = wanOf(i);
    if (wan) return { ...i, short: i.name.replace('LAN_PORT', 'P'), clients: 0, st: wan.running ? 'up' : 'idle', text: 'Dùng cho ' + wan.name, rxBps: i.txBps, txBps: i.rxBps, rxBytes: i.txBytes, txBytes: i.rxBytes }; // rx is the download here
    const short = i.name.replace('LAN_PORT', 'P'), clients = online[short] || 0, active = used(i) || clients > 0;
    const st = i.disabled ? 'off' : trusted ? (i.running ? 'up' : 'idle') : active ? 'up' : 'idle';
    return { ...i, short, clients, st, text: st === 'off' ? 'Tắt' : trusted ? (i.running ? 'Có link' : 'Không cắm') : active ? 'Đang dùng' : 'Không thấy dùng' };
  }) };
}
// A WAN can be off in the router's own list while SNMP calls it enabled.
function wanPorts(v) {
  const det = new Map((v.sections.wan_status || []).map(x => [x.name, x])), wans = new Map(v.wans.map(w => [w.iface, w]));
  return v.ifaces.filter(i => i.type === 'wan' || i.type === 'dsl').map(i => {
    const x = det.get(i.name) || {}, w = wans.get(i.name) || {}, off = i.disabled || (x.enabled === 'false' && !i.running);
    const st = off ? 'off' : i.running ? 'up' : w.configured ? 'down' : 'idle';
    return { ...i, st, label: w.label || '', mode: x.mode || '', ip: w.publicIp || x.address || '', text: off ? 'Tắt' : i.running ? 'Có link' : w.configured ? 'Mất link' : 'Không link' };
  });
}

function tabPorts(id) {
  let wan, lan, other, wanOff, lanHint;
  const state = i => badge({ up: 'up', down: 'down' }[i.st] || 'disabled', i.text);
  const rowClass = i => i.st === 'off' || i.st === 'idle' ? 'off' : null;
  const num = (t, k, fmt, has = () => true) => ({ t, num: true, v: i => has(i) ? i[k] || 0 : -1, r: i => has(i) ? fmt(i[k]) : h('span', { class: 'muted' }, '–') });
  return {
    mount(el) {
      wan = tablePanel('Đường WAN (Internet)', 'ports-wan'); lan = tablePanel('Mạng LAN', 'ports-lan'); other = tablePanel('Interface khác', 'ports-other');
      wanOff = h('p', { class: 'hint' }); lanHint = h('p', { class: 'hint' });
      el.append(h('div', { class: 'stack' }, wan.el, wanOff, lan.el, lanHint, other.el));
    },
    update(v) {
      const ws = wanPorts(v), off = ws.filter(i => i.st === 'off'), lp = lanPorts(v), whole = v.ifaces.filter(i => i.name === 'LAN');
      wan.draw([
        { t: 'WAN', v: i => i.name, r: i => h('div', null, h('b', null, i.label || i.name), i.label ? h('div', { class: 'muted small' }, i.name) : null) },
        { t: 'Trạng thái', v: i => i.text, r: state },
        { t: 'Kiểu', v: i => i.mode, r: i => i.mode || '–' },
        { t: 'IP public', v: i => ipKey(i.ip), r: i => h('span', { class: 'mono' }, i.ip || '–') },
        num('Tải xuống', 'rxBps', fmtBps), num('Tải lên', 'txBps', fmtBps), num('Tổng tải xuống', 'rxBytes', fmtBytes), num('Tổng tải lên', 'txBytes', fmtBytes),
      ], ws.filter(i => i.st !== 'off'), { rowClass, empty: 'Không có WAN nào đang bật.' });
      wanOff.classList.toggle('hidden', !off.length);
      wanOff.textContent = `Đang tắt trên router: ${off.map(i => i.name).join(', ')}.`;
      const has = i => i.name === 'LAN' || lp.counted;
      lan.draw([
        { t: 'Cổng', v: i => i.name === 'LAN' ? 0 : +i.short.slice(1), r: i => i.name === 'LAN' ? h('div', null, h('b', null, 'Toàn mạng LAN'), h('div', { class: 'muted small' }, 'tổng của mọi cổng')) : h('b', null, i.short) },
        { t: 'Trạng thái', v: i => i.text, r: state },
        { t: 'Client hoạt động', num: true, v: i => i.clients, r: i => i.clients ? h('a', { href: `#/r/${id}/clients` }, String(i.clients)) : '–' },
        num('Thiết bị tải xuống', 'txBps', fmtBps, has), num('Thiết bị tải lên', 'rxBps', fmtBps, has), num('Tổng tải xuống', 'txBytes', fmtBytes, has), num('Tổng tải lên', 'rxBytes', fmtBytes, has),
      ], [...whole.map(i => ({ ...i, st: i.running ? 'up' : 'idle', text: i.running ? 'Hoạt động' : 'Không hoạt động', clients: v.clientsOnline || 0 })), ...lp.list], { rowClass });
      const notes = [];
      if (lp.list.length && !lp.counted) notes.push('Router này không đếm lưu lượng theo từng cổng LAN; chỉ có số tổng ở dòng “Toàn mạng LAN”.');
      if (lp.list.length && !lp.trusted) notes.push('Router báo mọi cổng LAN đều có link dù có cắm dây hay không, nên trạng thái ở đây dựa vào ' + (lp.counted ? 'lưu lượng và ' : '') + 'client router ghi nhận trên cổng. Cổng có cắm dây mà không có hoạt động sẽ hiện “Không thấy dùng”.');
      lanHint.classList.toggle('hidden', !notes.length); lanHint.textContent = notes.join(' ');
      const rest = v.ifaces.filter(i => i.name !== 'LAN' && !['wan', 'dsl'].includes(i.type) && !/^LAN_PORT\d+$/.test(i.name));
      other.el.classList.toggle('hidden', !rest.length);
      other.draw([
        { t: 'Tên', v: i => i.name, r: i => h('b', null, i.name) },
        { t: 'Trạng thái', v: i => i.running ? 1 : 0, r: i => i.disabled ? badge('disabled', 'Tắt') : badge(i.running ? 'up' : 'disabled', i.running ? 'Có link' : 'Không link') },
        num('Vào', 'rxBps', fmtBps), num('Ra', 'txBps', fmtBps), num('Tổng vào', 'rxBytes', fmtBytes), num('Tổng ra', 'txBytes', fmtBytes),
      ], rest);
    },
  };
}

// --- clients tab
const NAME_SRC = { alias: 'tự đặt', device: 'thiết bị theo dõi', dhcp: 'DHCP', comment: 'ghi chú router', dns: 'DNS tĩnh', neighbor: 'neighbor', netbios: 'NetBIOS', mdns: 'mDNS', rdns: 'DNS ngược' };

function clientName(c) {
  if (c.name) return h('div', null, h('b', null, c.name), h('div', { class: 'muted small' }, [NAME_SRC[c.nameSrc] || c.nameSrc, c.vendor].filter(Boolean).join(' · ')));
  return h('div', null, h('span', { class: 'muted' }, c.vendor ? 'Thiết bị ' + c.vendor : c.randomMac ? 'MAC ngẫu nhiên' : 'Không rõ tên'),
    h('div', { class: 'muted small' }, c.randomMac ? 'điện thoại/laptop dùng địa chỉ riêng tư' : 'chưa dò được tên'));
}

function clientTime(c) {
  if (c.online) return h('div', null, h('b', null, fmtDur((Date.now() - c.since) / 1000)), h('div', { class: 'muted small' }, 'từ ' + fmtTime(c.since)));
  if (!c.since) return h('span', { class: 'muted small' }, 'chưa thấy hoạt động');
  return h('div', null, 'dừng ' + fmtTime(c.since), h('div', { class: 'muted small' }, fmtDur((Date.now() - c.since) / 1000) + ' trước' + (c.lastSession > 0 ? ' · phiên trước ' + fmtDur(c.lastSession / 1000) : '')));
}

function clientNameForm(routerId, c) {
  const name = h('input', { value: c.nameSrc === 'alias' ? c.name : '', placeholder: c.name || 'ví dụ: Camera cổng, PC kế toán', maxlength: 64 });
  modal('Đặt tên cho ' + c.mac, h('div', { class: 'stack' }, field('Tên hiển thị (để trống = dùng tên tự dò)', name),
    h('p', { class: 'hint' }, `IP ${c.ip}${c.vendor ? ' · ' + c.vendor : ''}. Tên gắn với địa chỉ MAC nên vẫn đúng khi IP thay đổi.`)),
    [{ t: 'Huỷ', fn: x => x() }, { t: 'Lưu', cls: 'primary', submit: true, fn: async close => {
      try { await api('PUT', `/api/admin/routers/${routerId}/clients/${encodeURIComponent(c.mac)}/name`, { name: name.value }); close(); toast('Đã lưu tên', 'ok'); refresh(); }
      catch (e) { toast(e.message, 'bad'); }
    } }]);
}

function blockForm(routerId, c) {
  const ip = h('input', { value: c.ip || '', class: 'mono', placeholder: '192.168.1.50' });
  const mac = h('input', { value: c.mac || '', class: 'mono', placeholder: 'AA:BB:CC:DD:EE:FF (để trống = chỉ chặn IP)' });
  const note = h('input', { maxlength: 200, placeholder: 'Lý do (tuỳ chọn)' });
  const host = c.host || '';
  const byHost = h('input', { type: 'checkbox', checked: !!host && !!c.randomMac });
  const ipOnly = h('input', { type: 'checkbox' });
  const hostRow = host ? h('div', null, check(`Báo cho tôi khi thiết bị đổi MAC nhưng vẫn mang tên máy “${host}”`, byHost),
    h('div', { class: 'hint' }, 'Hữu ích với điện thoại bật “địa chỉ Wi-Fi riêng tư”. DrayPulse KHÔNG tự chặn MAC mới: nó gửi cảnh báo và hiện gợi ý ở tab Client để bạn bấm “Chặn” hoặc “Bỏ qua”. Tên máy phổ biến (iPhone, Redmi-*, Galaxy-*… – xem Cài đặt → Chặn client an toàn) không bao giờ được dùng để nhận diện.')) : null;
  const sync = () => { if (hostRow) hostRow.classList.toggle('hidden', ipOnly.checked || !mac.value.trim()); };
  [mac, ipOnly].forEach(x => x.addEventListener('input', sync)); ipOnly.addEventListener('change', sync);
  modal('Chặn ' + (c.name || c.ip || c.mac || 'thiết bị'), h('div', { class: 'stack' },
    h('div', { class: 'form' }, field('MAC thiết bị', mac), field('IP hiện tại', ip)),
    h('p', { class: 'hint' }, h('b', null, 'Chặn theo thiết bị (MAC): '), 'DrayPulse đưa MAC này vào luật chặn của Firewall router (Data Filter, luật ghi chú “DrayPulse”): thiết bị không ra Internet được dù router cấp IP nào, và DrayPulse không cần đuổi theo IP. Thiết bị vẫn nhận IP và vẫn dùng được mạng nội bộ. Tối đa 48 thiết bị/IP mỗi router.'),
    hostRow,
    check('Chỉ chặn IP này (không theo dõi thiết bị)', ipOnly),
    field('Ghi chú', note),
    h('p', { class: 'hint' }, 'Thiết bị đổi sang MAC hoàn toàn mới và đổi cả tên máy sẽ là “thiết bị mới” với router; DrayPulse báo “Thiết bị mới vào mạng” (bật “Báo khi có thiết bị lạ lần đầu vào mạng” trong Cài đặt) để bạn chặn tiếp.')),
    [{ t: 'Huỷ', fn: x => x() }, { t: 'Chặn', cls: 'danger', submit: true, fn: async close => {
      try {
        const m = mac.value.trim(), i = ip.value.trim();
        if (!m && !i) throw new Error('Cần MAC hoặc IP');
        await api('POST', `/api/admin/routers/${routerId}/blocks`, { mac: ipOnly.checked ? '' : m, ip: i, name: c.name || '', host: host, note: note.value,
          matchHost: !!host && byHost.checked && !ipOnly.checked, ipOnly: ipOnly.checked || !m });
        close(); toast('Đã chặn ' + (c.name || m || i), 'ok'); refresh();
      } catch (e) { toast(e.message, 'bad'); }
    } }]);
  sync();
}

async function unblock(routerId, b, btn) {
  const dev = !!b.ips; // a device record has its IP list
  const label = b.name || b.host || (dev ? b.mac : b.ip);
  if (!await ask(dev ? `Bỏ chặn thiết bị ${label}${b.ips.length ? ' (IP ' + b.ips.join(', ') + ')' : ''}?` : `Bỏ chặn IP ${b.ip}?`, 'Bỏ chặn')) return;
  await busy(btn, async () => {
    await api('DELETE', dev ? `/api/admin/routers/${routerId}/devices/${encodeURIComponent(b.mac)}` : `/api/admin/routers/${routerId}/blocks/${encodeURIComponent(b.ip)}`);
    toast('Đã bỏ chặn', 'ok'); refresh();
  });
}

function unblockAllForm(routerId, bl) {
  const nDev = (bl.devices || []).length, nIP = (bl.ips || []).length;
  const ok = h('input', { type: 'checkbox' });
  modal('Bỏ chặn tất cả', h('div', { class: 'stack' },
    h('p', null, `DrayPulse sẽ tắt các luật chặn “DrayPulse”, “DrayPulse2” trong Firewall của router, làm trống nhóm IP DrayPulse1–4 và các đối tượng IP “DP-…”, rồi quên ${nDev} thiết bị, ${nIP} IP đang bị chặn cùng các gợi ý chặn. Mục chặn cũ của DrayPulse trong LAN → Bind IP to MAC (bản 0.4–0.6) cũng được xoá.`),
    h('p', { class: 'hint' }, 'Luật, nhóm và đối tượng do bạn tạo được giữ nguyên. Data Filter chỉ được TẮT nếu chính DrayPulse đã bật nó và bộ lọc không còn luật nào khác đang bật.'),
    check('Tôi hiểu: mọi thiết bị đang bị DrayPulse chặn trên router này sẽ vào mạng lại được', ok)),
    [{ t: 'Huỷ', fn: x => x() }, { t: 'Bỏ chặn tất cả', cls: 'danger', submit: true, fn: async close => {
      if (!ok.checked) return toast('Hãy đánh dấu ô xác nhận trước', 'bad');
      try {
        const r = await api('POST', `/api/admin/routers/${routerId}/blocks/unblock-all`);
        close(); toast(`Đã bỏ chặn tất cả (${r.removed} thiết bị/IP)`, 'ok'); refresh();
      } catch (e) { toast(e.message, 'bad'); }
    } }]);
}

async function suggestionAction(routerId, x, accept, btn) {
  if (accept && !await ask(`Chặn MAC ${x.mac}${x.ip ? ' (IP ' + x.ip + ')' : ''} – mang tên máy “${x.host}” giống thiết bị bị chặn ${x.refMac}?`, 'Chặn', 'danger')) return;
  await busy(btn, async () => {
    await api(accept ? 'POST' : 'DELETE', `/api/admin/routers/${routerId}/suggestions/${encodeURIComponent(x.mac)}`);
    toast(accept ? 'Đã chặn ' + x.mac : 'Đã bỏ qua gợi ý', 'ok'); refresh();
  });
}

function clientCols(id, view) {
  const watched = new Set(view.monitors.map(m => m.ip));
  const bl = view.blocking;
  const devs = new Map(((bl && bl.devices) || []).map(d => [d.mac, d]));
  const ipOnly = new Map(((bl && bl.ips) || []).filter(b => !b.mac).map(b => [b.ip, b]));
  const blockOf = c => devs.get(c.mac) || (c.ip && ipOnly.get(c.ip)) || null;
  const blocked = { get: blockOf };
  const isBlocked = c => !!blockOf(c);
  const cols = [
    { t: 'Trạng thái', v: c => (isBlocked(c) ? 2 : 0) + (c.online ? 1 : 0), r: c => h('div', { class: 'row' }, c.online ? badge('up', 'Hoạt động') : badge(c.since ? 'down' : 'unknown', c.since ? 'Ngừng' : 'Chưa rõ'), isBlocked(c) ? badge('down', '⛔ Bị chặn') : null) },
    { t: 'Tên máy', v: c => (c.name || '~' + (c.vendor || '')) + ' ' + c.mac + ' ' + (c.host || ''), r: clientName },
    { t: 'IP', v: c => ipKey(c.ip), r: c => h('span', { class: 'mono' }, c.ip) },
    { t: 'MAC', v: c => c.mac, r: c => h('div', null, h('span', { class: 'mono small' }, c.mac), c.randomMac ? h('div', { class: 'muted small' }, 'ngẫu nhiên') : null) },
    { t: 'Thời gian hoạt động / dừng', v: c => (c.online ? 1e15 : 0) + (c.online ? -c.since : c.since), r: clientTime },
    { t: 'Cổng', v: c => c.port || c.iface, r: c => c.port ? h('span', null, c.port, c.iface && c.iface !== c.port ? h('div', { class: 'muted small' }, c.iface) : null) : c.iface || '–' },
    { t: 'VLAN', v: c => c.vlan || '', r: c => c.vlan ? h('span', { class: 'chip' }, c.vlan.replace(/^VLAN/i, 'VLAN ')) : '–' },
    { t: 'DHCP', v: c => c.dhcp, r: c => c.dhcp ? badge(c.dhcp === 'bound' ? 'up' : 'unknown', c.dhcp) : h('span', { class: 'muted small' }, 'IP tĩnh') },
    { t: 'Lần đầu thấy', v: c => c.firstSeen, r: c => h('span', { class: 'small' }, fmtTime(c.firstSeen)) },
  ];
  if (me.role === 'admin') cols.push({ t: '', r: c => h('div', { class: 'row' },
    h('button', { class: 'sm', title: 'Đặt tên', onclick: () => clientNameForm(id, c) }, 'Đặt tên'),
    bl ? (isBlocked(c) ? h('button', { class: 'sm', onclick: e => unblock(id, blockOf(c), e.target) }, 'Bỏ chặn')
      : bl.enabled ? h('button', { class: 'sm danger', title: 'Chặn thiết bị này khỏi mạng', onclick: () => blockForm(id, c) }, 'Chặn') : null) : null,
    watched.has(c.ip) ? null : h('button', { class: 'sm', title: 'Ping định kỳ và báo khi mất kết nối', onclick: () => monitorForm(id, view, { name: c.name || c.ip, ip: c.ip }) }, '+ Theo dõi')) });
  return { cols, isBlocked, bl, blocked };
}

function tabClients(id) {
  let p, bp, bnote, addBtn, view, filter = ui.clientFilter || 'all';
  const seg = h('div', { class: 'seg' });
  const filters = [['all', 'Tất cả'], ['online', 'Đang hoạt động'], ['offline', 'Ngừng'], ['noname', 'Chưa có tên'], ['blocked', 'Bị chặn']];
  const drawSeg = () => fill(seg, filters.map(([k, t]) => h('button', { type: 'button', class: filter === k ? 'on' : null, onclick: () => { filter = ui.clientFilter = k; drawSeg(); render(); } }, t)));
  const render = () => {
    if (!view) return;
    const { cols, isBlocked, bl, blocked } = clientCols(id, view);
    const rows = view.clients.filter(c => filter === 'online' ? c.online : filter === 'offline' ? !c.online : filter === 'noname' ? !c.name : filter === 'blocked' ? isBlocked(c) : true);
    p.draw(cols, rows, { empty: filter === 'blocked' ? 'Không có client nào bị chặn.' : 'Chưa có dữ liệu client (cập nhật mỗi phút).', rowClass: c => c.online ? null : 'off' });
    // blocked devices (also those that left the ARP table) and IP-only blocks
    bp.el.classList.toggle('hidden', !bl);
    if (addBtn) addBtn.classList.toggle('hidden', !bl || !bl.enabled);
    if (bl) {
      const list = [...(bl.devices || []), ...((bl.ips || []).filter(b => !b.mac))];
      const seen = new Map();
      for (const c of view.clients) if (c.ip) seen.set(c.mac, [...(seen.get(c.mac) || []), c.ip]);
      bp.draw([
        { t: 'Thiết bị', v: b => b.name || b.host || b.mac || b.ip, r: b => h('div', null, h('b', null, b.name || b.host || (b.ips ? '–' : 'Chỉ IP')),
          b.ips ? h('div', { class: 'mono small muted' }, b.mac) : null, b.origin ? h('div', { class: 'small muted' }, 'tự chặn: ' + b.origin) : null) },
        { t: 'IP', v: b => b.ips ? (seen.get(b.mac) || []).join(' ') : b.ip, r: b => { const l = b.ips ? seen.get(b.mac) || [] : [b.ip]; return l.length ? h('div', { class: 'row wrap' }, l.map(x => h('span', { class: 'chip bad mono' }, x))) : h('span', { class: 'muted small' }, 'không thấy trong mạng'); } },
        { t: 'Kiểu chặn', v: b => b.ips ? (b.matchHost ? 2 : 1) : 0, r: b => b.ips ? (b.matchHost ? `MAC (mọi IP) + gợi ý theo tên máy “${b.host}”` : 'MAC (mọi IP)') : 'chỉ IP này' },
        { t: 'Chặn lúc', v: b => b.at, r: b => h('span', { class: 'small' }, fmtTime(b.at) + ' · ' + b.byUser) },
        { t: 'Ghi chú', v: b => b.note },
        { t: '', r: b => me.role === 'admin' ? h('button', { class: 'sm', onclick: e => unblock(id, b, e.target) }, 'Bỏ chặn') : null },
      ], list, { empty: 'Chưa chặn thiết bị nào.' });
      const sug = bl.suggestions || [], dr = bl.drift;
      const drLine = dr && (dr.readded.length || dr.extra.length || dr.error) ? h('div', { class: dr.error ? 'err-line' : 'hint' },
        `🔁 Đối chiếu với router lúc ${fmtTime(dr.at)}`
        + (dr.readded.length ? `: đã tạo lại cấu hình chặn cho ${dr.readded.join(', ')} (router đã mất – thường do khởi động lại)` : '')
        + (dr.extra.length ? `; gỡ ${dr.extra.join(', ')} khỏi luật chặn` : '')
        + (dr.error ? ` – lỗi: ${dr.error}` : '')) : null;
      patch(bnote,
        !bl.enabled ? h('div', { class: 'err-line' }, 'Chức năng chặn của router này đang TẮT, nhưng các mục dưới đây có thể vẫn còn hiệu lực trên router. Hãy “Bỏ chặn” từng mục hoặc “Bỏ chặn tất cả”, hoặc bật lại chức năng trong Router → Sửa.') : null,
        drLine,
        bl.autoPaused ? h('div', { class: 'err-line' }, `🛑 Tự động chặn đang TẠM DỪNG từ ${fmtTime(bl.autoPausedAt)}: DrayPulse định chặn nhiều thiết bị hơn giới hạn mỗi giờ. IP mới của thiết bị bị chặn sẽ không bị chặn cho tới khi bạn kiểm tra và bấm “Tiếp tục tự động chặn”. `,
          me.role === 'admin' ? h('button', { class: 'sm', onclick: e => busy(e.target, async () => { await api('POST', `/api/admin/routers/${id}/blocks/resume`); toast('Đã tiếp tục tự động chặn', 'ok'); refresh(); }) }, 'Tiếp tục tự động chặn') : null) : null,
        sug.length ? h('div', { class: 'stack' }, h('b', null, `❓ Gợi ý chặn (${sug.length}) – MAC mới mang tên máy của thiết bị bị chặn, chờ bạn xác nhận`),
          h('div', { class: 'tw' }, h('table', null, h('thead', null, h('tr', null, ['MAC mới', 'IP', 'Tên máy', 'Giống thiết bị', 'Thấy lúc', ''].map(x => h('th', null, x)))),
            h('tbody', null, sug.map(x => h('tr', { key: x.mac }, h('td', { class: 'mono' }, x.mac), h('td', { class: 'mono' }, x.ip || '–'), h('td', null, x.host),
              h('td', null, (x.name ? x.name + ' · ' : ''), h('span', { class: 'mono small' }, x.refMac)), h('td', { class: 'small' }, fmtTime(x.at)),
              h('td', null, me.role === 'admin' ? h('div', { class: 'row' },
                h('button', { class: 'sm danger', onclick: e => suggestionAction(id, x, true, e.target) }, 'Chặn'),
                h('button', { class: 'sm', onclick: e => suggestionAction(id, x, false, e.target) }, 'Bỏ qua')) : null))))))) : null,
        h('p', { class: 'hint' }, `Đang chặn ${list.length}/${bl.max || 48}. Chặn bằng Firewall của router: luật Data Filter ghi chú “DrayPulse” (LAN → WAN, Block Immediately) với nguồn là nhóm IP DrayPulse1/2 (nhóm 32, 31); từ thiết bị thứ 25 thêm luật “DrayPulse2” với nhóm DrayPulse3/4 (30, 29), vì mỗi luật chỉ nhận 2 nhóm; mỗi thiết bị là một đối tượng IP kiểu MAC (“DP-…”, lấy từ số 192 trở xuống). Thiết bị bị chặn vẫn nhận IP và dùng được mạng nội bộ, chỉ không ra Internet. DrayPulse không lưu vào bộ nhớ router: mỗi 5 phút nó đối chiếu và tạo lại cấu hình chặn nếu router khởi động lại. Không bao giờ tự chặn theo tên máy.`));
    }
  };
  return {
    mount(el) {
      drawSeg();
      p = tablePanel('Client', 'clients-' + id, seg);
      if (p.state.sort == null) { p.state.sort = 0; p.state.desc = true; }
      const live = me.role === 'admin' ? h('div', { class: 'row' },
        addBtn = h('button', { class: 'sm danger', onclick: () => blockForm(id, {}) }, '+ Chặn MAC/IP'),
        h('button', { class: 'sm', title: 'Xoá mọi mục chặn của DrayPulse trên router này', onclick: () => view && view.blocking && unblockAllForm(id, view.blocking) }, 'Bỏ chặn tất cả'),
        h('button', { class: 'sm', onclick: e => busy(e.target, async () => {
          const st = await api('GET', `/api/routers/${id}/blocks?live=1`);
          const issues = [];
          const nIP = st.blocks.filter(b => !b.mac).length, n = st.devices.length + nIP;
          if (st.missing.length) issues.push('router chưa có cấu hình chặn cho ' + st.missing.join(', '));
          if (st.extra.length) issues.push('router còn chặn ' + st.extra.join(', ') + ' (DrayPulse không còn chặn)');
          if (n && st.on === false) issues.push(st.rule ? `luật chặn ${st.rule} hoặc Data Filter đang TẮT` : 'router chưa có luật chặn DrayPulse');
          if (issues.length) toast('Lệch với router: ' + issues.join('; ') + '. DrayPulse sẽ tự sửa ở lần đối chiếu kế tiếp (≤ 5 phút).', 'bad');
          else toast(`Khớp với router: ${st.rule ? `luật Firewall ${st.rule} ${st.on ? 'đang chặn' : 'đang tắt'}` : 'chưa có luật chặn'}, ${st.devices.length} thiết bị, ${nIP} IP bị chặn${st.others ? `; ${st.others} luật khác của bạn đang bật trong cùng bộ lọc` : ''}`, 'ok');
        }) }, 'Đối chiếu với router')) : null;
      bp = tablePanel('Client bị chặn', 'blocked-' + id, live);
      bnote = h('p', { class: 'hint' });
      bp.el.append(h('div', { class: 'panel-b' }, bnote));
      el.append(h('div', { class: 'stack' }, p.el, bp.el, h('p', { class: 'hint' },
        'Hoạt động = thiết bị có trong bảng ARP của router (đọc mỗi phút qua Telnet/SSH). Cổng = cổng LAN (P1…) router ghi nhận. Tên máy lấy theo thứ tự: tên tự đặt → thiết bị theo dõi → DHCP (HOST ID) → NetBIOS/mDNS/DNS ngược (DrayPulse hỏi trực tiếp thiết bị). Nếu vẫn không có, hiện hãng sản xuất theo MAC.')));
    },
    update(v) { view = v; render(); },
  };
}

// used/size of a DHCP pool as a bar
function poolBar(used, size) {
  if (!size) return h('span', { class: 'muted small' }, used ? used + ' lease' : '–');
  const pct = Math.min(100, Math.round(used * 100 / size));
  const fillEl = h('i', { class: pct >= 90 ? 'bad' : pct >= 75 ? 'warn' : '' });
  fillEl.style.width = pct + '%'; // CSSOM, allowed by the page's CSP (inline style attributes are not)
  return h('div', { class: 'usage', title: `${used}/${size} địa chỉ` }, h('div', { class: 'bar' }, fillEl), h('span', { class: 'small' }, `${used}/${size}`));
}

// --- VLAN tab: profiles from "vlan status", subnets from "show lan"
function vlanClients(v, sel) {
  if (!sel) return [];
  const anyTag = v.clients.some(c => /^VLAN\d+$/i.test(c.vlan || ''));
  const num = x => x.split('.').reduce((a, o) => a * 256 + +o, 0);
  const inNet = (ip, net) => {
    const [base, bits] = (net || '').split('/');
    if (!ip || !base || bits == null) return false;
    const div = 2 ** (32 - +bits);
    return Math.floor(num(ip) / div) === Math.floor(num(base) / div);
  };
  if (sel.kind === 'vlan') {
    const vl = (v.vlans || []).find(x => x.id === sel.id);
    return v.clients.filter(c => anyTag ? (c.vlan || '').toUpperCase() === 'VLAN' + sel.id : vl && inNet(c.ip, vl.network));
  }
  const lan = (v.lans || []).find(x => x.name === sel.name);
  return v.clients.filter(c => lan && inNet(c.ip, lan.network));
}

function tabVlan(id) {
  let a, l, cp, note, view;
  const sel = ui.vlanSel && ui.vlanSel.router === id ? ui.vlanSel : null;
  let cur = sel;
  const pick = s => { cur = (cur && cur.kind === s.kind && (cur.id ?? cur.name) === (s.id ?? s.name)) ? null : { ...s, router: id }; ui.vlanSel = cur; draw(); };
  const draw = () => {
    if (!view) return;
    cp.el.classList.toggle('hidden', !cur);
    if (!cur) return;
    const { cols } = clientCols(id, view);
    const rows = vlanClients(view, cur);
    const title = cur.kind === 'vlan' ? 'VLAN ' + cur.id : cur.name;
    fill(cp.titleEl, 'Client trong ' + title);
    cp.draw(cols, rows, { empty: 'Không có client nào trong ' + title + '.', rowClass: c => c.online ? null : 'off' });
  };
  const portChip = pv => h('span', { class: 'chip ' + (pv.running == null ? '' : pv.running ? 'ok' : 'bad'), title: pv.label + (pv.running == null ? '' : pv.running ? ': có link' : ': mất link') }, pv.name.toUpperCase());
  return {
    mount(el) {
      a = tablePanel('VLAN', 'vlan-' + id); l = tablePanel('Mạng LAN (subnet)', 'lan-' + id); note = h('p', { class: 'hint' });
      const close = h('button', { class: 'sm', onclick: () => { cur = ui.vlanSel = null; draw(); if (view) this.update(view); } }, 'Đóng');
      cp = tablePanel('Client', 'vlanclients-' + id, close);
      cp.titleEl = cp.el.querySelector('.panel-h h2');
      if (cp.state.sort == null) { cp.state.sort = 0; cp.state.desc = true; }
      el.append(h('div', { class: 'stack' }, a.el, cp.el, l.el, note));
    },
    update(v) {
      view = v;
      const vl = v.vlans || [], lans = v.lans || [];
      a.draw([
        { t: 'VLAN', v: x => x.id, r: x => h('div', null, h('b', null, 'VLAN ' + x.id), h('div', { class: 'muted small' }, 'VID ' + x.vid + (x.pri ? ' · ưu tiên ' + x.pri : ''))) },
        { t: 'Trạng thái', v: x => x.enabled, r: x => x.enabled ? badge('up', 'Bật') : badge('disabled', 'Tắt') },
        { t: 'Subnet', v: x => x.subnet, r: x => h('div', null, h('b', null, x.subnet || '–'), x.network ? h('div', { class: 'mono small muted' }, x.network) : null) },
        { t: 'Cổng thành viên', v: x => x.ports.length, r: x => x.ports.length ? h('div', { class: 'row wrap' }, x.ports.map(portChip)) : h('span', { class: 'muted small' }, 'không có') },
        { t: 'Cổng có link', num: true, v: x => x.portsUp, r: x => { const lan = x.ports.filter(p => p.running != null); return lan.length ? `${x.portsUp}/${lan.length}` : '–'; } },
        { t: 'Client hoạt động', num: true, v: x => x.online, r: x => x.clients ? `${x.online}/${x.clients}` : '0' },
        { t: 'DHCP đã cấp', v: x => x.poolSize ? x.leases / x.poolSize : -1, r: x => poolBar(x.leases, x.poolSize) },
      ], vl, { empty: v.sections.vlan ? 'Router chưa cấu hình VLAN.' : 'Cần bật Telnet/SSH để đọc VLAN (lệnh “vlan status”).', rowClass: x => x.enabled ? null : 'off',
        onRow: x => pick({ kind: 'vlan', id: x.id }), selected: x => cur && cur.kind === 'vlan' && cur.id === x.id });
      l.draw([
        { t: 'Subnet', v: x => x.name, r: x => h('b', null, x.name) },
        { t: 'Mạng', v: x => x.network, r: x => h('span', { class: 'mono' }, x.network || '–') },
        { t: 'Gateway', v: x => x.gateway, r: x => h('span', { class: 'mono' }, x.gateway || '–') },
        { t: 'VLAN', v: x => x.vlans.join(','), r: x => x.vlans.length ? x.vlans.map(n => 'VLAN ' + n).join(', ') : '–' },
        { t: 'Client hoạt động', num: true, v: x => x.online, r: x => x.clients ? `${x.online}/${x.clients}` : '0' },
        { t: 'DHCP', v: x => x.poolSize ? x.leases / x.poolSize : -1, r: x => x.dhcp ? poolBar(x.leases, x.poolSize) : h('span', { class: 'muted small' }, 'tắt') },
      ], lans, { empty: 'Chưa đọc được danh sách LAN (lệnh “show lan”).', rowClass: x => x.enabled ? null : 'off',
        onRow: x => pick({ kind: 'lan', name: x.name }), selected: x => cur && cur.kind === 'lan' && cur.name === x.name });
      draw();
      const on = (v.sections.vlan || [])[0];
      patch(note, (on && on['vlan-on'] === 'false' ? 'Chức năng VLAN trên router đang TẮT. ' : '') +
        'Bấm vào một VLAN hoặc subnet để xem danh sách client của nó. Đọc mỗi phút qua Telnet/SSH. Cổng xanh/đỏ = có/mất link (SNMP); S1…S4 là SSID Wi-Fi. DrayPulse báo khi VLAN bị bật/tắt hoặc đổi VID/cổng/subnet, và khi DHCP của một subnet dùng ≥ 90% địa chỉ.');
    },
  };
}

// --- VPN tab (DRAYTEK-MIB: connected VPN sessions)
function tabPpp(id) {
  let a;
  return {
    mount(el) { a = tablePanel('VPN đang kết nối', 'vpn'); el.append(h('div', { class: 'stack' }, a.el, h('p', { class: 'hint' }, 'Đọc qua SNMP mỗi phút: LAN-to-LAN và Remote Dial-in (SSL, IPsec, WireGuard, OpenVPN, PPTP, L2TP…). Router không có bảng VPN trong SNMP (ví dụ Vigor2926 plus) được đọc qua Telnet/SSH: chỉ thấy VPN LAN-to-LAN, không có kiểu, WAN, tốc độ và thời gian nối. Sự kiện VPN kết nối/ngắt được ghi khi router gửi syslog về DrayPulse.'))); },
    update(v) {
      a.draw([
        { t: 'Profile / tài khoản', v: x => x.name, r: x => h('b', null, x.name) },
        { t: 'Kiểu', v: x => x.service, r: x => /PPTP/i.test(x.service || '') ? badge('waiting', x.service) : x.service || '–' },
        { t: 'IP phía kia', v: x => ipKey(x['caller-id'] || ''), r: x => h('span', { class: 'mono' }, x['caller-id'] || '–') },
        { t: 'Mạng phía kia', v: x => x.address, r: x => h('span', { class: 'mono small' }, x.address || '–') },
        { t: 'Qua WAN', v: x => x.interface, r: x => x.interface || '–' },
        { t: 'Tốc độ ra/vào', num: true, v: x => (+x['tx-rate'] || 0) + (+x['rx-rate'] || 0), r: x => x['tx-rate'] ? fmtBps(+x['tx-rate'] * 8) + ' / ' + fmtBps(+x['rx-rate'] * 8) : '–' },
        { t: 'Thời gian', num: true, v: x => rosSec(x.uptime), r: x => x.uptime ? fmtDur(rosSec(x.uptime)) : '–' },
      ], v.sections.ppp_active || [], { empty: v.sections.ppp_active ? 'Không có VPN nào đang kết nối.' : 'Router không cung cấp danh sách VPN qua SNMP. Bật Telnet/SSH trong Router → Sửa để đọc VPN LAN-to-LAN.' });
    },
  };
}

// --- Syslog tab: lines the router pushed to DrayPulse, plus diagnostics
function tabSyslog(id) {
  let a, diag, view, status = null, lastStatus = 0, fac = ui.syslogFac || '';
  let fsrc, fdst, flowSel = ui.flowSel && ui.flowSel.router === id ? ui.flowSel.ip : '', lastFlows = 0, flows = null, fnote;
  const nameOf = ip => { const c = view && view.clients.find(x => x.ip === ip); return c ? (c.name || c.vendor || '') : ''; };
  const loadFlows = async () => {
    lastFlows = Date.now();
    try { flows = await api('GET', `/api/routers/${id}/flows` + (flowSel ? '?src=' + encodeURIComponent(flowSel) : '')); } catch { flows = null; }
    drawFlows();
  };
  const drawFlows = () => {
    if (!fsrc) return;
    const f = flows || { total: 0, sources: [], dests: [] };
    fsrc.draw([
      { t: 'Thiết bị (IP nguồn)', v: x => ipKey(x.ip), r: x => h('div', null, h('b', { class: 'mono' }, x.ip), nameOf(x.ip) ? h('div', { class: 'small muted' }, nameOf(x.ip)) : null) },
      { t: 'Kết nối', num: true, v: x => x.flows },
      { t: 'Số đích khác nhau', num: true, v: x => x.dests },
      { t: 'Bị chặn', num: true, v: x => x.blocked, r: x => x.blocked ? h('span', { class: 'bad-text' }, String(x.blocked)) : '0' },
      { t: 'Lần cuối', v: x => x.last, r: x => h('span', { class: 'small' }, fmtTime(x.last)) },
    ], f.sources, { empty: 'Chưa có dòng Firewall log nào (xem hướng dẫn bật bên dưới).',
      onRow: x => { flowSel = flowSel === x.ip ? '' : x.ip; ui.flowSel = { router: id, ip: flowSel }; loadFlows(); }, selected: x => x.ip === flowSel });
    fdst.el.classList.toggle('hidden', !flowSel);
    if (flowSel) {
      fill(fdst.titleEl, `${flowSel}${nameOf(flowSel) ? ' (' + nameOf(flowSel) + ')' : ''} đang truy cập`);
      fdst.draw([
        { t: 'Đích', v: x => ipKey(x.dst), r: x => h('span', { class: 'mono' }, x.dst) },
        { t: 'Cổng', num: true, v: x => x.port, r: x => x.port ? String(x.port) : '–' },
        { t: 'Dịch vụ', v: x => x.service, r: x => x.service || '–' },
        { t: 'Giao thức', v: x => x.proto },
        { t: 'Số lần', num: true, v: x => x.count },
        { t: 'Bị chặn', num: true, v: x => x.blocked, r: x => x.blocked ? h('span', { class: 'bad-text' }, String(x.blocked)) : '0' },
        { t: 'Lần cuối', v: x => x.last, r: x => h('span', { class: 'small' }, fmtTime(x.last)) },
      ], f.dests, { key: x => [x.dst, x.port, x.proto].join(), empty: 'Không có kết nối nào của thiết bị này trong log gần đây.' });
    }
    patch(fnote, f.total ? `Thống kê từ ${f.total} kết nối gần nhất trong Firewall log (từ ${fmtTime(f.since)}; giữ tối đa 20.000 dòng, mất khi DrayPulse khởi động lại). Bấm vào một thiết bị để xem nó truy cập IP/cổng nào.` :
      ['Để thấy thiết bị đang truy cập gì, router cần gửi Firewall log: ', h('b', null, 'Firewall → General Setup / Filter Setup'), ' – bật Syslog cho rule cần theo dõi (ví dụ Default Data Filter, hướng LAN → WAN, Pass Immediately, Syslog: Enable); ',
        h('b', null, 'System Maintenance → SysLog / Mail Alert'), ' – tick Firewall Log. Lưu ý: log rất nhiều dòng, chỉ nên bật cho nhóm IP cần theo dõi (dùng IP Object làm Source IP của rule).']);
  };
  const FAC = { vpn: 'VPN', wan: 'WAN', user: 'Truy cập', call: 'Kết nối', system: 'Hệ thống', firewall: 'Firewall', other: 'Khác' };
  const facSel = h('select', { class: 'inline', onchange: e => { fac = ui.syslogFac = e.target.value; render(); } },
    [['', 'Mọi loại'], ...Object.entries(FAC)].map(([k, t]) => h('option', { value: k, selected: k === fac }, t)));
  const loadStatus = async () => {
    lastStatus = Date.now();
    try { status = await api('GET', `/api/routers/${id}/syslog`); } catch { status = null; }
    renderDiag();
  };
  const assign = async (ip, btn) => busy(btn, async () => {
    await api('POST', `/api/admin/routers/${id}/syslog-source`, { ip });
    toast(`Đã gán syslog từ ${ip} cho router này`, 'ok'); await loadStatus();
  });
  const unassign = async (ip, btn) => busy(btn, async () => {
    await api('DELETE', `/api/admin/routers/${id}/syslog-source/${encodeURIComponent(ip)}`);
    toast('Đã bỏ gán ' + ip, 'ok'); await loadStatus();
  });
  const renderDiag = () => {
    if (!status) return fill(diag, null);
    if (!status.enabled) return fill(diag, h('div', { class: 'box bad' }, 'Bộ nhận syslog của DrayPulse đang tắt (chạy với -syslog :514,:5514 để bật).'));
    const st = status.status, portList = st.listening.map(a => a.replace(/^.*:/, '')), ports = portList.join(', ');
    const got = st.received > 0;
    const parts = [h('div', null, got ? badge('up', 'Đang nhận') : badge('waiting', 'Chưa nhận được'), ' ',
      got ? `${st.received} dòng kể từ khi DrayPulse khởi động, lần cuối ${ago(st.lastAt)} từ ${st.lastFrom}.` : 'DrayPulse chưa nhận được syslog nào của router này kể từ khi khởi động.')];
    parts.push(h('div', { class: 'small' }, `DrayPulse nghe UDP cổng ${ports || '–'}. Gói được gán cho router này khi gửi từ ${status.host}` +
      (st.extra.length ? ' hoặc ' + st.extra.join(', ') : '') + ', hoặc khi tên trong syslog trùng tên router.'));
    if (st.failed.length) parts.push(h('div', { class: 'err-line' }, 'Không mở được: ' + st.failed.join('; ') + (st.failed.some(f => /:514:/.test(f)) ? ' – cổng 514 cần chạy bằng root hoặc quyền CAP_NET_BIND_SERVICE (bộ cài install.sh đã cấp), nếu không hãy đặt router gửi tới cổng ' + (ports || '5514') + '.' : '')));
    if (me.role === 'admin' && st.extra.length) parts.push(h('div', { class: 'row small' }, 'Địa chỉ gửi đã gán: ', st.extra.map(ip => h('span', { key: ip, class: 'chip' }, ip, h('button', { type: 'button', class: 'link', title: 'Bỏ gán', onclick: e => unassign(ip, e.target) }, '✕')))));
    if (me.role === 'admin' && st.unknown.length) parts.push(h('div', { class: 'stack' },
      h('b', { class: 'small' }, 'Syslog từ địa chỉ chưa gán cho router nào – nếu là router này, bấm “Gán”:'),
      h('div', { class: 'tw' }, h('table', null, h('tbody', null, st.unknown.map(u => h('tr', { key: u.ip },
        h('td', { class: 'mono' }, u.ip), h('td', null, u.host || '–'), h('td', { class: 'num' }, u.count + ' gói'), h('td', { class: 'small' }, ago(u.lastAt)),
        h('td', { class: 'mono small' }, u.sample), h('td', null, h('button', { class: 'sm primary', onclick: e => assign(u.ip, e.target) }, 'Gán')))))))));
    if (!got) parts.push(h('div', { class: 'small' }, h('b', null, 'Kiểm tra: '), h('ol', null,
      h('li', null, 'Trên router: System Maintenance → SysLog / Mail Alert → bật Syslog Save to Syslog Server, Server IP = IP máy DrayPulse, Destination Port = ', h('b', null, portList.includes('514') ? '514 (mặc định)' : ports || '514'), '; chọn loại log (Firewall, VPN, User Access, Call, WAN, Router/DSL) rồi bấm OK.'),
      h('li', null, 'Nếu máy DrayPulse bật tường lửa: ', h('code', null, `sudo ufw allow proto udp from <IP-router> to any port ${portList.join(',') || '514'}`)),
      h('li', null, 'Router ở chi nhánh khác gửi qua VPN/Internet sẽ dùng IP khác – địa chỉ đó sẽ hiện trong danh sách “chưa gán” ở trên để bạn bấm “Gán”.'))));
    patch(diag, h('div', { class: 'box stack' }, parts));
  };
  const render = () => {
    if (!view) return;
    const rows = (view.sections.syslog || []).filter(x => !fac || x.facility === fac).slice().reverse();
    a.draw([
      { t: 'Thời gian', v: x => +x.time, r: x => h('span', { class: 'small' }, fmtTime(+x.time)) },
      { t: 'Loại', v: x => x.facility, r: x => FAC[x.facility] || x.facility },
      { t: 'Mức', num: true, v: x => +x.severity, r: x => ['emerg', 'alert', 'crit', 'err', 'warning', 'notice', 'info', 'debug'][+x.severity] || x.severity },
      { t: 'Nội dung', v: x => x.message, r: x => h('span', { class: 'mono small' }, x.message) },
    ], rows, { key: x => x.time + x.message, empty: (view.sections.syslog || []).length ? 'Không có dòng nào thuộc loại này.' : 'Chưa nhận syslog từ router này.', rowClass: x => +x.severity <= 3 ? 'bad' : null });
  };
  return {
    mount(el) {
      a = tablePanel('Syslog gần đây (300 dòng mới nhất)', 'syslog-' + id, facSel);
      diag = h('div');
      fsrc = tablePanel('Thiết bị đang truy cập gì (từ Firewall log)', 'flows-' + id);
      fdst = tablePanel('Đích truy cập', 'flowdst-' + id);
      fdst.titleEl = fdst.el.querySelector('.panel-h h2');
      fnote = h('p', { class: 'hint' });
      el.append(h('div', { class: 'stack' }, diag, fsrc.el, fdst.el, fnote, a.el));
      loadStatus(); loadFlows();
    },
    update(v) {
      view = v; render();
      if (Date.now() - lastStatus > 15000) loadStatus();
      if (Date.now() - lastFlows > 10000) loadFlows();
    },
  };
}

// --- IP tab
function tabIp(id) {
  let a, r, d, n;
  return {
    mount(el) {
      a = tablePanel('Địa chỉ IP', 'addr'); r = tablePanel('Route mặc định', 'routes'); d = tablePanel('DHCP lease (srv dhcp status)', 'leases');
      el.append(h('div', { class: 'stack' }, a.el, r.el, d.el));
    },
    update(v) {
      const sec = v.sections;
      a.draw([
        { t: 'Địa chỉ', v: x => ipKey(x.address), r: x => h('span', { class: 'mono' }, x.address) },
        { t: 'Interface', v: x => x.interface },
        { t: 'Loại', v: x => truthy(x.dynamic) ? 'động' : 'tĩnh' },
        { t: 'Ghi chú', v: x => x.comment },
      ], sec.address || [], { rowClass: x => truthy(x.disabled) || truthy(x.invalid) ? 'off' : null });
      r.draw([
        { t: 'Gateway', v: x => x.gateway, r: x => h('span', { class: 'mono' }, x['immediate-gw'] || x.gateway) },
        { t: 'Trạng thái', v: x => x.active, r: x => truthy(x.disabled) ? badge('disabled', 'Tắt') : truthy(x.active) ? badge('up', 'Đang dùng') : badge('unknown', 'Dự phòng') },
        { t: 'Kiểu WAN', v: x => x.comment },
      ], sec.route || []);
      d.draw([
        { t: 'IP', v: x => ipKey(x.address), r: x => h('span', { class: 'mono' }, x.address) },
        { t: 'MAC', v: x => x['mac-address'], r: x => h('span', { class: 'mono small' }, x['mac-address']) },
        { t: 'Tên máy (HOST ID)', v: x => x['host-name'] },
        { t: 'LAN', v: x => x.server },
        { t: 'Thời gian thuê còn lại', v: x => x['expires-after'] },
      ], sec.lease || [], { empty: 'Cần bật Telnet/SSH để đọc DHCP lease.' });
    },
  };
}

// --- audit tab (security & performance, optional AI agent)
const SEV = { critical: ['down', 'Nghiêm trọng'], high: ['down', 'Cao'], medium: ['waiting', 'Trung bình'], low: ['unknown', 'Thấp'], info: ['unknown', 'Thông tin'] };
const AREA = { security: 'Bảo mật', performance: 'Hiệu suất', reliability: 'Độ ổn định' };

// slugify makes GitHub-style heading anchors (Vietnamese letters kept).
const slugify = t => t.toLowerCase().replace(/\[([^\]]+)\]\([^)]+\)/g, '$1').replace(/[^\p{L}\p{N}\s-]/gu, '').trim().replace(/\s/g, '-');

// md renders a safe subset of Markdown into DOM nodes (never innerHTML):
// headings with anchors, paragraphs, nested lists, fenced code (copyable),
// tables, blockquotes, links, **bold**, `code`, horizontal rules.
function md(text, opts = {}) {
  const root = h('div', { class: 'md' });
  const inline = str => {
    const out = [];
    const re = /(`[^`]+`|\*\*[^*]+\*\*|\[[^\]]+\]\([^)\s]+\))/g;
    let last = 0, m;
    while ((m = re.exec(str))) {
      if (m.index > last) out.push(str.slice(last, m.index));
      const t = m[0];
      if (t[0] === '`') out.push(h('code', null, t.slice(1, -1)));
      else if (t[0] === '*') out.push(h('b', null, t.slice(2, -2)));
      else {
        const [, label, href] = /^\[([^\]]+)\]\(([^)\s]+)\)$/.exec(t);
        if (href.startsWith('#')) out.push(h('a', { href: '#', onclick: e => { e.preventDefault(); opts.onAnchor && opts.onAnchor(decodeURIComponent(href.slice(1))); } }, inline(label)));
        else if (/^https?:\/\//.test(href)) out.push(h('a', { href, target: '_blank', rel: 'noopener noreferrer' }, label));
        else out.push(label);
      }
      last = m.index + t.length;
    }
    if (last < str.length) out.push(str.slice(last));
    return out;
  };
  const lines = String(text || '').replace(/\r/g, '').split('\n');
  let list = null, para = [];
  const flushPara = () => { if (para.length) { root.append(h('p', null, inline(para.join(' ')))); para = []; } };
  const flushList = () => { list = null; };
  const indentOf = l => l.length - l.trimStart().length;
  const place = (el, indent) => { if (indent >= 2 && list) (list.sub ? list.sub.el.lastChild || list.li : list.li).append(el); else { flushList(); root.append(el); } };
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i], ind = indentOf(line), tl = line.trim();
    let m;
    if (/^```/.test(tl)) {
      flushPara();
      const code = [];
      while (++i < lines.length && !/^\s*```/.test(lines[i])) code.push(lines[i].slice(Math.min(ind, indentOf(lines[i]))));
      place(codeBlock(code.join('\n')), ind);
      continue;
    }
    if (/^>/.test(tl)) {
      flushPara();
      const q = [];
      while (i < lines.length && /^\s*>/.test(lines[i])) { q.push(lines[i].trim().replace(/^>\s?/, '')); i++; }
      i--;
      place(h('div', { class: 'quote' }, md(q.join('\n'), opts)), ind);
      continue;
    }
    if (/^\|.*\|$/.test(tl)) {
      flushPara();
      const rows = [];
      while (i < lines.length && /^\|.*\|$/.test(lines[i].trim())) { rows.push(lines[i].trim()); i++; }
      i--;
      const cells = r => r.replace(/^\||\|$/g, '').split('|').map(x => x.trim());
      const body = rows.filter(r => !/^\|[\s:|-]+\|$/.test(r));
      place(h('div', { class: 'tw' }, h('table', null,
        h('thead', null, h('tr', null, cells(body[0] || '').map(x => h('th', null, inline(x))))),
        h('tbody', null, body.slice(1).map(r => h('tr', null, cells(r).map(x => h('td', null, inline(x)))))))), ind);
      continue;
    }
    if (/^-{3,}$/.test(tl) && ind === 0) { flushPara(); flushList(); root.append(h('hr')); continue; }
    if ((m = /^(#{1,4})\s+(.*)/.exec(tl)) && ind === 0) {
      flushPara(); flushList();
      const level = Math.min(m[1].length + (opts.levelOffset ?? 1), 5); // reports demote headings under the panel title
      root.append(h('h' + level, { id: (opts.idPrefix || '') + slugify(m[2]) }, inline(m[2])));
      continue;
    }
    if ((m = /^([-*]|(\d+)[.)])\s+(.*)/.exec(tl))) {
      flushPara();
      const ordered = !!m[2];
      if (ind >= 2 && list) { // nested item
        if (!list.sub || list.sub.ordered !== ordered) { list.sub = { el: h(ordered ? 'ol' : 'ul'), ordered }; list.li.append(list.sub.el); }
        list.sub.el.append(h('li', null, inline(m[3])));
        continue;
      }
      if (!list || list.ordered !== ordered) { list = { el: h(ordered ? 'ol' : 'ul', ordered ? { start: m[2] } : null), ordered }; root.append(list.el); }
      list.li = h('li', null, inline(m[3]));
      list.sub = null;
      list.el.append(list.li);
      continue;
    }
    if (!tl) { flushPara(); continue; } // blank lines keep lists open (numbering continues)
    if (ind >= 2 && list) { list.li.append(' ', ...inline(tl)); continue; }
    flushList();
    para.push(tl);
  }
  flushPara();
  return root;
}

function codeBlock(text) {
  const pre = h('pre', { title: 'Bấm để chọn toàn bộ' }, text);
  pre.addEventListener('click', () => { const r = document.createRange(); r.selectNodeContents(pre); const sel = getSelection(); sel.removeAllRanges(); sel.addRange(r); });
  const copy = h('button', { type: 'button', class: 'sm copy', onclick: async e => {
    const el = e.target.parentNode.querySelector('pre'); // a redrawn table keeps its elements
    try { await navigator.clipboard.writeText(text); toast('Đã sao chép lệnh', 'ok'); }
    catch { el.click(); toast('Đã chọn lệnh – nhấn Ctrl+C để sao chép'); }
  } }, 'Sao chép');
  return h('div', { class: 'codewrap' }, copy, pre);
}

function scoreCard(label, v) {
  const cls = v >= 80 ? 'up' : v >= 50 ? 'waiting' : 'down';
  return h('div', { class: 'tile score ' + cls }, h('div', { class: 'k' }, label), h('div', { class: 'v' }, v, h('span', { class: 'muted small' }, '/100')));
}

function tabAudit(id) {
  let head, body, histSel, runBtn, provSel, cur = null, lastList = 0, info = null, loadedId = 0;
  const showReport = async aid => {
    try { cur = await api('GET', `/api/audits/${aid}`); loadedId = aid; render(); } catch (e) { toast(e.message, 'bad'); }
  };
  const render = () => {
    if (!info) return;
    const running = info.running;
    runBtn && (runBtn.disabled = !!running);
    const parts = [];
    if (running) parts.push(h('div', { class: 'box' }, h('b', null, '⏳ Đang kiểm tra… '), running.progress || '',
      running.steps && running.steps.length ? h('div', { class: 'muted small' }, 'Đã xem: ' + running.steps.join(' · ')) : null));
    if (!info.aiReady && me.role === 'admin') parts.push(h('div', { class: 'hint' }, 'Trợ lý AI chưa bật: báo cáo chỉ dùng bộ kiểm tra có sẵn (miễn phí, chạy trên máy này). ', h('a', { href: '#/admin/settings' }, 'Bật trợ lý AI trong Cài đặt →')));
    if (!cur) {
      parts.push(h('div', { class: 'panel panel-b empty' }, info.reports.length ? 'Chọn một báo cáo.' : 'Chưa có báo cáo. ' + (me.role === 'admin' ? 'Bấm “Chạy kiểm tra” để bắt đầu.' : '')));
      fill(body, parts);
      return;
    }
    const r = cur;
    const findings = r.findings || [];
    const u = r.usage;
    parts.push(h('div', { class: 'grid tiles' }, scoreCard('Bảo mật', r.secScore), scoreCard('Hiệu suất & ổn định', r.perfScore),
      h('div', { class: 'tile' }, h('div', { class: 'k' }, 'Nguồn'), h('div', { class: 'v sm' }, r.source === 'ai' ? (r.provider || 'Trợ lý AI') + ' · ' + (r.model || '') : 'Bộ kiểm tra có sẵn'),
        h('div', { class: 'muted small' }, fmtTime(r.startedAt) + (r.trigger === 'weekly' ? ' · định kỳ' : ''))),
      u ? h('div', { class: 'tile' }, h('div', { class: 'k' }, 'Chi phí AI (ước tính)'), h('div', { class: 'v sm' }, u.costKnown ? '$' + u.costUsd.toFixed(3) : 'chưa rõ giá'),
        h('div', { class: 'muted small' }, `${Math.round((u.inputTokens + u.cacheRead + u.cacheWrite) / 1000)}k vào · ${Math.round(u.outputTokens / 1000)}k ra · ${u.turns} lượt`)) : null));
    if (r.summary) parts.push(h('div', { class: 'panel panel-b' }, h('b', null, 'Tóm tắt: '), r.summary));
    if (r.error) parts.push(h('div', { class: 'box bad' }, r.error));
    else if (r.attempts && r.attempts.length) parts.push(h('div', { class: 'hint' }, 'Đã tự chuyển tài khoản AI vì: ' + r.attempts.join('; ')));
    if (r.note) parts.push(h('div', { class: 'hint' }, r.note));
    const fp = tablePanel('Vấn đề và cách khắc phục', 'audit-f-' + id);
    fp.draw([
      { t: 'Mức', v: f => -({ critical: 4, high: 3, medium: 2, low: 1, info: 0 })[f.severity], r: f => badge(SEV[f.severity][0], SEV[f.severity][1]) },
      { t: 'Loại', v: f => AREA[f.area] || f.area },
      { t: 'Vấn đề', v: f => f.title + ' ' + f.evidence, r: f => h('div', null, h('b', null, f.title), f.evidence ? h('div', { class: 'muted small' }, f.evidence) : null) },
      { t: 'Cách khắc phục', v: f => f.fix, r: f => h('div', { class: 'fix' }, f.fix, f.commands && f.commands.length ? codeBlock(f.commands.join('\n')) : null) },
    ], findings, { key: f => f.title + f.evidence, empty: 'Không phát hiện vấn đề.' });
    if (fp.state.sort == null) { fp.state.sort = 0; fp.redraw(); }
    parts.push(fp.el);
    if (r.markdown) parts.push(h('details', { class: 'panel', open: r.source === 'ai' }, h('summary', { class: 'panel-h' }, h('h2', null, 'Báo cáo đầy đủ')), h('div', { class: 'panel-b' }, md(r.markdown))));
    if (r.source === 'ai' && (r.ruleFindings || []).length) parts.push(h('details', { class: 'panel' }, h('summary', { class: 'panel-h' }, h('h2', null, `Kết quả bộ kiểm tra có sẵn (${r.ruleFindings.length})`)),
      h('div', { class: 'panel-b' }, h('ul', null, r.ruleFindings.map(f => h('li', null, badge(SEV[f.severity][0], SEV[f.severity][1]), ' ', f.title))))));
    if (r.steps && r.steps.length) parts.push(h('p', { class: 'hint' }, 'Trợ lý AI đã xem: ' + r.steps.join(' · ') + '. Dữ liệu được đọc một lần ở chế độ chỉ đọc; mật khẩu và khoá không được gửi đi.'));
    if (me.role === 'admin') parts.push(h('div', null, h('button', { class: 'sm danger', onclick: async () => {
      if (!await ask('Xoá báo cáo này?', 'Xoá', 'danger')) return;
      await api('DELETE', `/api/admin/audits/${r.id}`).catch(e => toast(e.message, 'bad'));
      cur = null; loadedId = 0; lastList = 0; refresh();
    } }, 'Xoá báo cáo')));
    fill(body, parts);
  };
  return {
    mount(el) {
      head = h('div', { class: 'row' });
      body = h('div', { class: 'stack' });
      histSel = h('select', { class: 'search', 'aria-label': 'Báo cáo đã lưu', onchange: e => e.target.value && showReport(+e.target.value) });
      provSel = me.role === 'admin' ? h('select', { class: 'search hidden', title: 'Tài khoản AI dùng cho lần kiểm tra này' }) : null;
      runBtn = me.role === 'admin' ? h('button', { class: 'primary', onclick: e => busy(e.target, async () => {
        await api('POST', `/api/admin/routers/${id}/audit`, { provider: provSel && !provSel.classList.contains('hidden') ? provSel.value : '' });
        lastList = 0; cur = null; loadedId = 0; toast('Đã bắt đầu kiểm tra', 'ok'); refresh();
      }) }, 'Chạy kiểm tra') : null;
      el.append(h('div', { class: 'stack' }, h('div', { class: 'panel' }, h('div', { class: 'panel-h' },
        h('h2', null, 'Kiểm tra bảo mật & hiệu suất'), h('span', { class: 'muted small' }, 'đọc cấu hình ở chế độ chỉ đọc, không thay đổi router'),
        h('div', { class: 'grow' }), histSel, provSel, runBtn)), body));
    },
    async update() {
      const wasRunning = info && info.running;
      if (Date.now() - lastList < 4000 && !wasRunning) return;
      lastList = Date.now();
      try { info = await api('GET', `/api/routers/${id}/audits`); } catch (e) { return toast(e.message, 'bad'); }
      const opts = info.reports.map(r => h('option', { key: r.id, value: r.id, selected: r.id === loadedId },
        `${fmtTime(r.startedAt)} · ${r.status === 'running' ? 'đang chạy' : r.status === 'error' ? 'lỗi' : `bảo mật ${r.secScore} · hiệu suất ${r.perfScore}`}${r.source === 'ai' ? ' · AI' : ''}`));
      patch(histSel, info.reports.length ? opts : h('option', { value: '' }, 'Chưa có báo cáo'));
      if (provSel) {
        const usable = (info.providers || []).filter(p => p.usable);
        const prev = provSel.value || info.aiDefault;
        provSel.classList.toggle('hidden', !info.aiReady || usable.length < 2);
        patch(provSel, usable.map(p => h('option', { key: p.id, value: p.id, selected: p.id === prev }, p.name + ' · ' + p.model)));
      }
      const newest = info.reports.find(r => r.status !== 'running');
      if (wasRunning && !info.running && newest) { await showReport(newest.id); return; }
      if (!loadedId && newest) { await showReport(newest.id); return; }
      render();
    },
  };
}

// --- events tab
function tabEvents(id) {
  let panel, last = 0;
  return {
    mount(el) { panel = eventsPanel('Sự kiện của router', 'events-' + id, false); el.append(panel.el); },
    async update() {
      if (Date.now() - last < 10000) return;
      last = Date.now();
      try { panel.draw(await api('GET', `/api/events?router=${id}&limit=1000`), {}); } catch (e) { toast(e.message, 'bad'); }
    },
  };
}

// ---------- chart ----------
// Time series panel in the style of Grafana: thin lines over a light fill, a
// full grid, a crosshair shared by the charts in o.group, a tooltip with every
// series, drag to zoom, and a legend with last/mean/max that isolates a series.
// o: fmt, height, max (fixed top), mirror [in, out] (series with neg go below 0)
function timeChart(o) {
  const plot = h('div', { class: 'tc-plot', tabindex: '0', role: 'group', 'aria-label': (o.label || 'Biểu đồ') + '. Dùng phím mũi tên trái, phải để xem từng thời điểm.' });
  const tip = h('div', { class: 'tc-tip hidden' }), legend = h('div', { class: 'tw' });
  const zoomBtn = h('button', { type: 'button', class: 'sm tc-reset hidden', onclick: () => o.group.forEach(c => c.zoom(null)) }, '⤢ Bỏ phóng to');
  const el = h('div', { class: 'tc' }, h('div', { class: 'tc-box' }, plot, tip, zoomBtn), legend);
  const hidden = new Set();
  let data = null, zoom = null, geo = null, hoverT = null;
  const L = 74, R = 10, T = 12, B = 24, H = o.height || 240, MIN = 60000, DAY = 86400000;
  const axis = v => o.fmt(Math.abs(v)).replace(/[.,]0+(?=\D|$)/, '');
  const niceStep = raw => { const p = 10 ** Math.floor(Math.log10(raw)), m = raw / p; return (m <= 1 ? 1 : m <= 2 ? 2 : m <= 5 ? 5 : 10) * p; };
  const shown = () => data.series.filter(x => !hidden.has(x.name));

  const draw = () => {
    if (!data) return;
    const W = Math.round(plot.clientWidth);
    if (!W) return;
    geo = null;
    zoomBtn.classList.toggle('hidden', !zoom);
    const [t0, t1] = zoom || [data.from, data.to], times = data.times;
    const idx = []; // samples inside the visible range
    times.forEach((t, i) => { if (t >= t0 - data.gap / 3 && t <= t1) idx.push(i); });
    const has = data.series.some(x => idx.some(i => x.vals[i] != null));
    drawLegend(idx);
    if (!has) { fill(plot, h('div', { class: 'empty' }, zoom ? 'Không có dữ liệu trong khoảng này.' : o.empty)); hideHover(); return; }
    let hi = 0, lo = 0;
    for (const x of shown()) for (const i of idx) { const v = x.vals[i]; if (v != null) { if (x.neg) lo = Math.max(lo, v); else hi = Math.max(hi, v); } }
    if (o.max) hi = o.max;
    if (!hi && !lo) hi = 1;
    const step = o.max ? o.max / 4 : niceStep((hi + lo) / 6), top = Math.ceil(hi / step - 1e-9) * step, bot = Math.ceil(lo / step - 1e-9) * step;
    const X = t => L + (t - t0) / (t1 - t0) * (W - L - R), Y = v => T + (top - v) / (top + bot) * (H - T - B);
    const svg = s('svg', { class: 'chart', width: W, height: H, viewBox: `0 0 ${W} ${H}`, 'aria-hidden': 'true' });
    for (let k = Math.round(-bot / step); k <= Math.round(top / step); k++) {
      const y = Y(k * step);
      svg.append(s('line', { class: k ? 'grid-l' : 'zero', x1: L, x2: W - R, y1: y, y2: y }), s('text', { x: L - 8, y: y + 4, 'text-anchor': 'end' }, axis(k * step)));
    }
    // round local times: every 1, 2, 5, 10… minutes up to whole days
    const minPx = 46, per = (t1 - t0) / (W - L - R) * minPx;
    const tick = [1, 2, 5, 10, 15, 30, 60, 120, 180, 360, 720, 1440, 2880, 7200, 14400].map(m => m * MIN).find(m => m >= per) || 30 * DAY;
    const off = new Date(t0).getTimezoneOffset() * MIN;
    for (let t = Math.ceil((t0 - off) / tick) * tick + off; t <= t1; t += tick) {
      const d = new Date(t), x = X(t), mid = d.getHours() === 0 && d.getMinutes() === 0;
      svg.append(s('line', { class: 'grid-l', x1: x, x2: x, y1: T, y2: H - B }));
      if (x > L + 14 && x < W - R - 14) svg.append(s('text', { x, y: H - 7, 'text-anchor': 'middle', class: mid ? 'day' : null }, mid || tick >= DAY ? d.toLocaleDateString('vi-VN', { day: '2-digit', month: '2-digit' }) : d.toLocaleTimeString('vi-VN', { hour: '2-digit', minute: '2-digit' })));
    }
    if (o.mirror) svg.append(s('text', { class: 'side', x: L + 6, y: T + 12 }, o.mirror[0]), bot ? s('text', { class: 'side', x: L + 6, y: H - B - 6 }, o.mirror[1]) : '');
    for (const x of shown()) {
      const sign = x.neg ? -1 : 1, g = s('g', { class: 's c' + x.c });
      let seg = [], prev = null;
      const flush = () => { // a line stops at missing samples instead of bridging them
        if (seg.length > 1) {
          const d = seg.map((p, i) => (i ? 'L' : 'M') + p[0].toFixed(1) + ',' + p[1].toFixed(1)).join('');
          g.append(s('path', { class: 'ar', d: `${d}L${seg.at(-1)[0].toFixed(1)},${Y(0).toFixed(1)}L${seg[0][0].toFixed(1)},${Y(0).toFixed(1)}Z` }), s('path', { class: 'ln', d }));
        } else if (seg.length) g.append(s('circle', { cx: seg[0][0], cy: seg[0][1], r: 2 }));
        seg = [];
      };
      for (const i of idx) {
        const v = x.vals[i];
        if (v == null || (prev != null && times[i] - prev > data.gap)) flush();
        if (v != null) seg.push([X(times[i]), Y(sign * v)]);
        prev = times[i];
      }
      flush();
      svg.append(g);
    }
    const cross = s('g', { class: 'cross hidden' }), sel = s('rect', { class: 'sel hidden', y: T, height: H - T - B });
    svg.append(sel, cross);
    fill(plot, svg);
    geo = { W, X, Y, t0, t1, idx, cross, sel, at: x => t0 + (Math.min(W - R, Math.max(L, x)) - L) / (W - L - R) * (t1 - t0) };
    if (hoverT != null) hover(hoverT, null);
  };

  const drawLegend = idx => {
    fill(legend, h('table', { class: 'tc-legend' }, h('thead', null, h('tr', null, ['', 'Mới nhất', 'Trung bình', 'Cao nhất'].map((t, i) => h('th', { class: i ? 'num' : null }, t)))),
      h('tbody', null, data.series.map(x => {
        const v = idx.map(i => x.vals[i]).filter(y => y != null), f = y => h('td', { class: 'num' }, v.length ? o.fmt(y()) : '–');
        return h('tr', { class: hidden.has(x.name) ? 'off' : null },
          h('td', null, h('button', { type: 'button', class: 'link', title: 'Bấm để chỉ xem đường này; giữ Ctrl để ẩn/hiện', 'aria-pressed': String(!hidden.has(x.name)), onclick: e => toggle(x.name, e.ctrlKey || e.metaKey) }, h('i', { class: 'sw c' + x.c + (x.neg ? ' neg' : '') }), x.name)),
          f(() => v.at(-1)), f(() => v.reduce((a, b) => a + b, 0) / v.length), f(() => v.reduce((a, b) => Math.max(a, b))));
      }))));
  };
  const toggle = (name, one) => {
    const names = data.series.map(x => x.name), only = !hidden.has(name) && names.every(n => n === name || hidden.has(n));
    if (one) hidden.has(name) ? hidden.delete(name) : hidden.add(name);
    else { hidden.clear(); if (!only) names.forEach(n => n !== name && hidden.add(n)); }
    if (names.every(n => hidden.has(n))) hidden.clear();
    draw();
  };

  // y = pointer position when this chart is the one being pointed at
  const hover = (t, y) => {
    hoverT = t;
    if (!geo || !geo.idx.length) return;
    let i = geo.idx[0];
    for (const j of geo.idx) if (Math.abs(data.times[j] - t) < Math.abs(data.times[i] - t)) i = j;
    // over a gap (router or DrayPulse was off) show no values from elsewhere
    const at = Math.abs(data.times[i] - t) <= data.gap ? data.times[i] : null, x = geo.X(at ?? t);
    const rows = shown().map(se => ({ se, v: at == null ? null : se.vals[i] }));
    geo.cross.classList.remove('hidden');
    fill(geo.cross, s('line', { class: 'cur', x1: x, x2: x, y1: T, y2: H - B }), rows.filter(r => r.v != null).map(r => s('circle', { class: 'c' + r.se.c, cx: x, cy: geo.Y(r.se.neg ? -r.v : r.v), r: 3.5 })));
    if (y == null) { tip.classList.add('hidden'); return; }
    let near = null, best = 40;
    for (const r of rows) if (r.v != null) { const d = Math.abs(geo.Y(r.se.neg ? -r.v : r.v) - y); if (d < best) { best = d; near = r; } }
    fill(tip, h('div', { class: 'tc-time' }, new Date(at ?? t).toLocaleString('vi-VN', { day: '2-digit', month: '2-digit', year: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' })),
      rows.map(r => h('div', { class: 'tc-row' + (r === near ? ' near' : '') }, h('i', { class: 'sw c' + r.se.c + (r.se.neg ? ' neg' : '') }), h('span', { class: 'grow' }, r.se.name), h('b', null, r.v == null ? 'không có' : o.fmt(r.v)))));
    tip.classList.remove('hidden');
    const w = tip.offsetWidth, left = x + 14 + w > geo.W ? x - w - 14 : x + 14;
    tip.style.left = Math.max(0, left) + 'px';
    tip.style.top = Math.max(0, Math.min(H - tip.offsetHeight, y - tip.offsetHeight / 2)) + 'px';
  };
  const hideHover = () => { hoverT = null; tip.classList.add('hidden'); if (geo) geo.cross.classList.add('hidden'); };
  const share = (t, y) => o.group.forEach(c => c === self ? hover(t, y) : c.hover(t, null));
  const leave = () => o.group.forEach(c => c.leave());

  let drag = null;
  const pos = e => { const r = plot.getBoundingClientRect(); return [e.clientX - r.left, e.clientY - r.top]; };
  plot.addEventListener('pointerdown', e => {
    if (e.pointerType !== 'mouse' || e.button !== 0 || !geo) return;
    drag = { x: pos(e)[0], from: geo.at(pos(e)[0]) }; plot.setPointerCapture(e.pointerId);
  });
  plot.addEventListener('pointermove', e => {
    if (!geo) return;
    const [x, y] = pos(e);
    share(geo.at(x), y);
    if (!drag || Math.abs(x - drag.x) < 6) return;
    const a = geo.X(drag.from), b = geo.X(geo.at(x));
    geo.sel.setAttribute('x', Math.min(a, b)); geo.sel.setAttribute('width', Math.abs(a - b)); geo.sel.classList.remove('hidden');
  });
  const drop = e => {
    if (!drag) return;
    const d = drag; drag = null;
    if (geo) geo.sel.classList.add('hidden');
    if (e.type !== 'pointerup' || !geo || Math.abs(pos(e)[0] - d.x) < 6) return;
    const t = geo.at(pos(e)[0]), a = Math.min(t, d.from), b = Math.max(t, d.from), least = data.gap * 1.5;
    const pad = Math.max(0, least - (b - a)) / 2; // keep at least a few samples in view
    o.group.forEach(c => c.zoom([a - pad, b + pad]));
  };
  plot.addEventListener('pointerup', drop); plot.addEventListener('pointercancel', drop);
  plot.addEventListener('pointerleave', leave); plot.addEventListener('blur', leave);
  plot.addEventListener('dblclick', () => o.group.forEach(c => c.zoom(null)));
  plot.addEventListener('keydown', e => {
    const d = { ArrowLeft: -1, ArrowRight: 1 }[e.key];
    if (e.key === 'Escape') return leave();
    if (!d || !geo || !geo.idx.length) return;
    e.preventDefault();
    const k = hoverT == null ? geo.idx.length - 1 : geo.idx.reduce((b, j, n) => Math.abs(data.times[j] - hoverT) < Math.abs(data.times[geo.idx[b]] - hoverT) ? n : b, 0) + d;
    share(data.times[geo.idx[Math.min(geo.idx.length - 1, Math.max(0, k))]], H / 3);
  });
  let width = 0;
  new ResizeObserver(() => { if (plot.clientWidth !== width) { width = plot.clientWidth; draw(); } }).observe(plot);

  const self = {
    el, hover, leave: hideHover,
    zoom(z) { zoom = z; if (data) draw(); },
    set(d) {
      if (!d.keepZoom) { zoom = null; hidden.clear(); }
      data = d;
      if (!drag) draw();
    },
  };
  o.group = o.group || [];
  o.group.push(self);
  return self;
}

// ---------- admin: routers ----------
function connText(r) {
  if (r.mode === 'demo') return 'Mô phỏng';
  const o = r.opts || {}, parts = [];
  if (o.snmpVersion && o.snmpVersion !== 'off') parts.push('SNMPv' + o.snmpVersion);
  if (o.cli) parts.push(o.cli === 'ssh' ? 'SSH' : 'Telnet');
  return `${parts.join(' + ') || '–'} · ${r.host}`;
}

function adminRoutersPage() {
  let p, list = [], sys = null;
  const editId = +(new URLSearchParams(location.hash.split('?')[1] || '').get('edit') || 0);
  let opened = false;
  const sysNote = h('p', { class: 'hint' });
  return {
    every: 10000,
    mount(main) {
      p = tablePanel('Router DrayTek', 'adm-routers', h('button', { class: 'primary', onclick: () => routerForm({}, null, sys) }, '+ Thêm router'));
      main.append(h('div', { class: 'stack' }, p.el, sysNote));
    },
    async load() {
      const [a, ov] = await Promise.all([api('GET', '/api/admin/routers'), api('GET', '/api/overview')]);
      sys = a.syslog || null;
      return { routers: a.routers, views: Object.fromEntries(ov.routers.map(v => [v.id, v])) };
    },
    update(d) {
      list = d.routers;
      p.draw([
        { t: 'Tên', v: r => r.name, r: r => h('a', { href: `#/r/${r.id}/overview` }, h('b', null, r.name)) },
        { t: 'Trạng thái', v: r => d.views[r.id]?.status, r: r => badge(d.views[r.id]?.status || 'unknown') },
        { t: 'Kết nối', v: r => connText(r), r: r => h('span', { class: 'small' }, connText(r)) },
        { t: 'Model', v: r => d.views[r.id]?.resource?.['board-name'], r: r => [d.views[r.id]?.resource?.['board-name'], d.views[r.id]?.resource?.version].filter(Boolean).join(' · ') || '–' },
        { t: 'WAN theo dõi', v: r => r.wans.length, r: r => r.wans.map(w => w.label || w.iface).join(', ') || '–' },
        { t: 'Lỗi gần nhất', v: r => d.views[r.id]?.lastErr, r: r => h('span', { class: 'small' }, d.views[r.id]?.status !== 'up' ? d.views[r.id]?.lastErr || '' : '') },
        { t: '', r: r => h('button', { class: 'sm', onclick: () => routerForm(r, d.views[r.id], sys) }, 'Sửa') },
      ], list, { empty: 'Chưa có router. Bấm “Thêm router”.', rowClass: r => r.enabled ? null : 'off' });
      const ports = sys ? (sys.listening || []).map(a => a.replace(/^.*:/, '')) : [];
      patch(sysNote, ports.length ? `Nhận syslog từ router tại UDP cổng ${ports.join(', ')}. Xem tình trạng và gán địa chỉ gửi ở tab Syslog của từng router.` +
        ((sys.failed || []).length ? ' Không mở được: ' + sys.failed.join('; ') + '.' : '') : 'Bộ nhận syslog đang tắt (chạy với -syslog :514,:5514 để bật).');
      if (editId && !opened) { opened = true; const r = list.find(x => x.id === editId); if (r) routerForm(r, d.views[r.id], sys); }
    },
  };
}

function routerForm(r, view, sys) {
  const isNew = !r.id, o = r.opts || {};
  const sel = (opts, cur) => h('select', null, opts.map(([v, t]) => h('option', { value: v, selected: cur === v }, t)));
  const mode = sel([['pull', 'Router DrayTek thật']].concat(me.demo ? [['demo', 'Mô phỏng (demo)']] : []), r.mode || 'pull');
  const name = h('input', { value: r.name || '', required: true, maxlength: 64 });
  const host = h('input', { value: r.host || '', placeholder: '192.168.1.1', class: 'mono' });
  // SNMP
  const snmpVer = sel([['2c', 'SNMP v2c (phổ biến)'], ['3', 'SNMP v3 (mã hoá, khuyên dùng)'], ['1', 'SNMP v1'], ['off', 'Không dùng SNMP']], o.snmpVersion || '2c');
  const snmpPort = h('input', { type: 'number', min: 0, max: 65535, value: o.snmpPort || '', placeholder: '161' });
  const community = h('input', { type: 'password', autocomplete: 'new-password', maxlength: 23, placeholder: r.hasSnmpSecret ? '(giữ nguyên)' : 'Get Community đặt trên router' });
  const v3user = h('input', { value: o.snmpUser || '', maxlength: 23, autocomplete: 'off' });
  const authProto = sel([['SHA', 'SHA'], ['MD5', 'MD5']], (o.authProto || 'SHA').toUpperCase());
  const authPass = h('input', { type: 'password', autocomplete: 'new-password', maxlength: 23, placeholder: r.hasSnmpSecret ? '(giữ nguyên)' : '≥ 8 ký tự' });
  const privProto = sel([['AES', 'AES'], ['DES', 'DES']], (o.privProto || 'AES').toUpperCase());
  const privPass = h('input', { type: 'password', autocomplete: 'new-password', maxlength: 23, placeholder: r.hasSnmpSecret ? '(giữ nguyên)' : '≥ 8 ký tự (trống = không mã hoá)' });
  // CLI
  const cli = sel([['ssh', 'SSH (khuyên dùng)'], ['telnet', 'Telnet'], ['', 'Không dùng']], isNew ? 'ssh' : (o.cli || ''));
  const cliPort = h('input', { type: 'number', min: 0, max: 65535, value: o.cliPort || '', placeholder: 'mặc định 22/23' });
  const user = h('input', { value: r.username || 'admin', autocomplete: 'off' });
  const pass = h('input', { type: 'password', autocomplete: 'new-password', placeholder: r.hasPassword ? '(giữ nguyên)' : '' });
  const pingFrom = sel([['local', 'Từ máy DrayPulse'], ['router', 'Từ router (lệnh ip ping)']], o.pingFrom || 'local');
  const interval = h('input', { type: 'number', min: 5, max: 300, value: r.interval || 15 });
  const target = h('input', { value: r.wanTarget || '8.8.8.8', class: 'mono' });
  const chat = h('input', { value: r.chatId || '', placeholder: '-100123456789 (tuỳ chọn)', class: 'mono' });
  const zchat = h('input', { value: r.zaloChat || '', placeholder: 'Chat ID Zalo (tuỳ chọn)', class: 'mono' });
  const enabled = h('input', { type: 'checkbox', checked: isNew ? true : r.enabled });
  const ifList = h('datalist', { id: 'np-ifaces' });
  const known = new Set([...(view?.wans || []).map(w => w.iface)]);
  const fillIfaces = names => { names.forEach(n => known.add(n)); fill(ifList, [...known].map(n => h('option', { value: n }))); };
  fillIfaces([]);
  const wanRows = h('div', { class: 'stack' });
  const addWan = (w = {}) => {
    const iface = h('input', { value: w.iface || '', placeholder: 'WAN1', list: 'np-ifaces', class: 'mono' });
    const label = h('input', { value: w.label || '', placeholder: 'Tên nhà mạng (VNPT, Viettel…)', maxlength: 40 });
    const row = h('div', { class: 'row wan-row' }, h('div', { class: 'grow' }, iface), h('div', { class: 'grow' }, label), h('button', { type: 'button', class: 'sm danger', onclick: () => row.remove() }, 'Bỏ'));
    row._get = () => ({ iface: iface.value.trim(), label: label.value.trim() });
    wanRows.append(row);
  };
  (r.wans || []).forEach(addWan);
  let detected = (view?.detectedWans || []).filter(n => !(r.wans || []).some(w => w.iface === n));
  const detBox = h('span', { class: 'hint' });
  const drawDetected = () => fill(detBox, detected.length ? ['Router có: ', detected.map(n => h('button', { type: 'button', class: 'link', onclick: () => { addWan({ iface: n }); detected = detected.filter(x => x !== n); drawDetected(); } }, n))] : null);
  drawDetected();
  const testOut = h('div');

  // --- setup command generator for DrayOS (Telnet/SSH console of the router)
  const wzIP = h('input', { value: lanHost(), class: 'mono', placeholder: 'IP máy DrayPulse mà router nhìn thấy' });
  const sysPorts = sys ? (sys.listening || []).map(a => a.replace(/^.*:/, '')) : [];
  const syslogPort = sysPorts.includes('514') ? '514' : sysPorts[0] || '';
  const wzOut = h('div', { class: 'stack' });
  let wzSecret = '';
  const genSecret = n => {
    const cs = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789';
    const a = new Uint32Array(n);
    crypto.getRandomValues(a);
    return [...a].map(x => cs[x % cs.length]).join('');
  };
  const renderWizard = () => {
    const ip = wzIP.value.trim() || '<IP-DrayPulse>';
    const step = (title, cmds, note) => h('div', null, h('b', null, title), note ? h('div', { class: 'hint' }, note) : null, cmds ? codeBlock(cmds) : null);
    const steps = [];
    if (snmpVer.value === '3') {
      const u = v3user.value.trim() || 'draypulse', ap = authPass.value || '<MatKhauXacThuc>', pp = privPass.value || '<MatKhauMaHoa>';
      steps.push(step('Bước 1 – Bật SNMPv3 chỉ cho máy DrayPulse', `mngt snmp -e 1 -c 1 -o ${u} -p 2 -q ${ap} -r 6 -u ${pp} -m ${ip}`,
        'Tương đương Web UI: System Maintenance → SNMP → Enable SNMP Agent, SNMPv3 Agent: USM User, Auth = SHA, Privacy = AES; Manager Host IP = IP máy DrayPulse. Mật khẩu tối đa 23 ký tự.'));
    } else if (snmpVer.value !== 'off') {
      const c = community.value || '<Community>';
      steps.push(step('Bước 1 – Bật SNMP (chỉ đọc) và giới hạn cho máy DrayPulse', `mngt snmp -e 1 -${snmpVer.value === '1' ? 'a' : 'b'} 1 -g ${c} -m ${ip}`,
        'Tương đương Web UI: System Maintenance → SNMP → Enable SNMP Agent, Get Community = chuỗi khó đoán (không dùng “public”), Manager Host IP = IP máy DrayPulse. Community tối đa 23 ký tự.'));
    }
    if (cli.value) steps.push(step(`Bước ${steps.length + 1} – Bật ${cli.value === 'ssh' ? 'SSH' : 'Telnet'} cho mạng LAN`, null,
      `Web UI: System Maintenance → Management → Management Port Setup: bật ${cli.value === 'ssh' ? 'SSH Server (cổng 22)' : 'Telnet Server (cổng 23)'} và chỉ cho LAN. KHÔNG bật “Allow management from the Internet”. DrayPulse dùng tài khoản quản trị chỉ để chạy các lệnh xem (sys version, wan status, ip arp status, srv dhcp status, ip ping) – không bao giờ gửi lệnh thay đổi cấu hình.`));
    steps.push(step(`Bước ${steps.length + 1} – (Tuỳ chọn) Gửi syslog VPN/WAN về DrayPulse`, `sys syslog -a 1 -s 1 -i ${ip} -d ${syslogPort || 5514} -f 0 -v 1 -w 1 -r 1 -e 0`,
      'Web UI: System Maintenance → SysLog / Mail Alert → Syslog Access Setup. DrayPulse ghi sự kiện VPN kết nối/ngắt, WAN lên/xuống. Firewall log nên tắt (rất nhiều dòng).' + (sys ? '' : ' Lưu ý: bộ nhận syslog của DrayPulse đang tắt.')));
    fill(wzOut, steps);
  };
  const wizard = h('details', { class: 'full box wizard', open: isNew }, h('summary', null, h('b', null, '🛠 Tạo lệnh cấu hình router'), h('span', { class: 'muted small' }, ' – dán vào Telnet/SSH của router, hoặc làm theo đường dẫn Web UI')),
    h('div', { class: 'stack' },
      h('div', { class: 'form' }, field('IP máy DrayPulse (router chỉ cho phép IP này)', wzIP),
        h('div', { class: 'row' }, h('button', { type: 'button', onclick: () => {
          wzSecret = genSecret(16);
          if (snmpVer.value === '3') { authPass.value = wzSecret; privPass.value = genSecret(16); if (!v3user.value) v3user.value = 'draypulse'; }
          else community.value = wzSecret;
          renderWizard(); toast('Đã sinh chuỗi bí mật và điền vào form', 'ok');
        } }, '🔑 Sinh community / mật khẩu SNMP'))),
      h('p', { class: 'hint' }, '1) Điền địa chỉ router. 2) Bấm “Sinh community”. 3) Đăng nhập router (Telnet/SSH từ LAN) và chạy từng khối lệnh, hoặc cấu hình theo Web UI. 4) Quay lại bấm “Kiểm tra kết nối”. ', helpLink('router', 'Hướng dẫn chi tiết')),
      wzOut));
  [wzIP, community, v3user, authPass, privPass].forEach(x => x.addEventListener('input', renderWizard));
  [snmpVer, cli].forEach(x => x.addEventListener('change', renderWizard));
  renderWizard();

  const v2Box = h('div', { class: 'form full' }, field('Community (Get)', community));
  const v3Box = h('div', { class: 'form full' }, field('User SNMPv3', v3user), field('Xác thực', authProto), field('Mật khẩu xác thực', authPass), field('Mã hoá', privProto), field('Mật khẩu mã hoá', privPass));
  const snmpBox = h('div', { class: 'form full' }, field('Phiên bản SNMP', snmpVer), field('Cổng SNMP', snmpPort), v2Box, v3Box,
    h('p', { class: 'hint full' }, 'SNMP cho CPU, RAM, uptime, model/firmware, lưu lượng từng cổng/WAN và danh sách VPN đang kết nối.'));
  const diagSel = h('select', { class: 'inline' }, ['sys version', 'wan status', 'show status', 'ip arp status', 'srv dhcp status', 'vlan status', 'show lan', 'sys iface', 'ip bindmac show', 'mngt rmtcfg status', 'ip dhcpc status', 'show session', 'vpn list', 'ip route status', 'ip session status', 'ip session show', 'ip dataflowmonitor status'].map(c => h('option', { value: c }, c)));
  const diagOut = h('pre', { class: 'small hidden' });
  const diagBox = isNew ? null : h('div', { class: 'full stack' }, h('div', { class: 'row' }, h('span', { class: 'small' }, 'Thử lệnh xem trên router:'), diagSel,
    h('button', { type: 'button', class: 'sm', onclick: e => busy(e.target, async () => {
      const res = await api('POST', `/api/admin/routers/${r.id}/cli`, { cmd: diagSel.value });
      diagOut.textContent = '> ' + res.cmd + '\n' + (res.output || '(router không in gì)');
      diagOut.classList.remove('hidden');
    }) }, 'Chạy')), diagOut,
    h('p', { class: 'hint' }, 'Chỉ chạy được các lệnh xem trong danh sách. Dùng để kiểm tra định dạng output của firmware khi một chức năng báo lỗi đọc dữ liệu.'));
  // SSH host key: remembered at the first login, a changed key needs a decision
  const keyBox = h('div', { class: 'full' });
  const loadKey = async () => {
    if (isNew || o.cli !== 'ssh') return;
    let k; try { k = await api('GET', `/api/admin/routers/${r.id}/ssh-key`); } catch { return; }
    fill(keyBox, k.offered ? h('div', { class: 'box bad' }, h('b', null, '⚠ Khoá SSH của router đã đổi. '),
      'DrayPulse đang ngừng đăng nhập SSH và không gửi mật khẩu. Chỉ chấp nhận nếu bạn vừa thay, reset hoặc nâng cấp router; nếu không, có thể có thiết bị khác đang giả làm router.',
      h('div', { class: 'small mono' }, 'Đã lưu: ' + k.known), h('div', { class: 'small mono' }, 'Router đưa ra: ' + k.offered),
      h('button', { type: 'button', class: 'sm', onclick: e => busy(e.target, async () => {
        if (!await ask('Chấp nhận khoá SSH mới của router?\n' + k.offered, 'Chấp nhận', 'danger')) return;
        await api('POST', `/api/admin/routers/${r.id}/ssh-key`, { fingerprint: k.offered });
        toast('Đã chấp nhận khoá SSH mới', 'ok'); await loadKey();
      }) }, 'Chấp nhận khoá mới'))
      : k.known ? h('p', { class: 'hint' }, 'Khoá SSH đã lưu: ', h('span', { class: 'mono' }, k.known)) : null);
  };
  loadKey();
  const cliBox = h('div', { class: 'form full' }, field('Telnet/SSH', cli), field('Cổng', cliPort), field('Tài khoản quản trị router', user), field('Mật khẩu', pass),
    field('Ping thiết bị LAN', pingFrom), keyBox, diagBox,
    h('p', { class: 'hint full' }, 'Telnet/SSH (tuỳ chọn) cho: trạng thái WAN chi tiết, IP public, bảng ARP & DHCP (client, tên máy, cổng LAN) và kiểm tra Internet riêng từng WAN bằng “ip ping … WANx”. DrayPulse chỉ gửi lệnh xem trong danh sách cố định.'));
  // --- client blocking (writes a firewall rule, IP groups and objects: off by default)
  const bkOn = h('input', { type: 'checkbox', checked: !!(o.block && o.block.enabled) });
  const blockBox = h('div', { class: 'form full' }, h('div', { class: 'full' }, check('Cho phép DrayPulse chặn IP client (cần Telnet/SSH)', bkOn)),
    h('p', { class: 'hint full' }, 'Khi bạn bấm “Chặn” ở tab Client, DrayPulse dùng Firewall của router: đối tượng IP kiểu MAC (“DP-…”, số 192 trở xuống), nhóm IP 32, 31 (DrayPulse1/2) và một luật trống trong bộ lọc đang dùng của Data Filter (ghi chú “DrayPulse”; từ thiết bị thứ 25 thêm nhóm 30, 29 và luật thứ hai “DrayPulse2”; chuyển lên trên các luật “Pass Immediately”). DrayPulse không sửa luật, nhóm hay đối tượng do bạn tạo. Nếu Data Filter đang TẮT mà bộ lọc có luật của bạn đang bật, DrayPulse từ chối tự bật Data Filter (bật nó sẽ áp dụng cả các luật đó): hãy kiểm tra rồi bật trong Firewall → General Setup.'));
  const syncSnmp = () => {
    v2Box.classList.toggle('hidden', !['1', '2c'].includes(snmpVer.value));
    v3Box.classList.toggle('hidden', snmpVer.value !== '3');
    [snmpPort].forEach(x => x.disabled = snmpVer.value === 'off');
    [cliPort, user, pass, pingFrom].forEach(x => x.disabled = !cli.value);
  };
  snmpVer.addEventListener('change', syncSnmp); cli.addEventListener('change', syncSnmp); syncSnmp();

  const pullBox = h('div', { class: 'form full' },
    field('Địa chỉ router (IP LAN/VPN hoặc tên miền)', host, 'full'),
    h('div', { class: 'full stack' }, h('h3', null, 'SNMP'), snmpBox),
    h('div', { class: 'full stack' }, h('h3', null, 'Telnet / SSH'), cliBox),
    h('div', { class: 'full row' }, h('button', { type: 'button', onclick: e => busy(e.target, async () => {
      const res = await api('POST', '/api/admin/routers/test', { ...collect(), id: r.id || 0 });
      fillIfaces(res.interfaces || []);
      (res.wans || []).forEach(n => { if (!detected.includes(n) && ![...wanRows.children].some(x => x._get().iface === n)) detected.push(n); });
      drawDetected();
      fill(testOut, h('div', { class: 'box ok' }, `✓ Kết nối được: ${[res.identity, res.board, res.version && 'DrayOS ' + res.version].filter(Boolean).join(' · ')} · ${res.interfaces.length} interface` + (res.cli ? ` · CLI: ${res.cli}` : ''),
        (res.warnings || []).map(w => h('div', { class: 'err-line' }, w))));
      await loadKey();
    }).catch(() => { }) }, 'Kiểm tra kết nối'), testOut),
    wizard);
  const syncMode = () => pullBox.classList.toggle('hidden', mode.value !== 'pull');
  mode.addEventListener('change', syncMode); syncMode();
  function collect() {
    const body = { name: name.value, mode: mode.value, host: host.value, username: user.value,
      opts: { snmpVersion: snmpVer.value, snmpPort: +snmpPort.value || 0, snmpUser: v3user.value, authProto: authProto.value, privProto: privProto.value,
        cli: cli.value, cliPort: +cliPort.value || 0, pingFrom: pingFrom.value,
        block: { enabled: bkOn.checked } },
      interval: +interval.value || 15, wans: [...wanRows.children].map(x => x._get()).filter(w => w.iface), wanTarget: target.value, chatId: chat.value, zaloChat: zchat.value, enabled: enabled.checked };
    if (pass.value) body.password = pass.value;
    if (community.value || authPass.value || privPass.value) body.snmp = { community: community.value, authPass: authPass.value, privPass: privPass.value };
    return body;
  }
  const actions = [{ t: 'Huỷ', fn: c => c() }, { t: isNew ? 'Thêm router' : 'Lưu', cls: 'primary', submit: true, fn: async close => {
    try {
      await api(isNew ? 'POST' : 'PUT', isNew ? '/api/admin/routers' : `/api/admin/routers/${r.id}`, collect());
      close(); toast('Đã lưu router', 'ok'); refresh();
    } catch (e) { toast(e.message, 'bad'); }
  } }];
  if (!isNew) actions.unshift({ t: 'Xoá router', cls: 'danger', fn: async close => {
    if (!await ask(`Xoá router “${r.name}” cùng toàn bộ lịch sử, thiết bị và sự kiện?`, 'Xoá router', 'danger')) return;
    const url = `/api/admin/routers/${r.id}`;
    toast('Đang xoá router…');
    try {
      try { await api('DELETE', url); } catch (e) {
        if (e.status !== 409) throw e;
        // the blocks could not be removed from the router: only the admin can decide
        if (!await ask(`${e.message}\n\nNếu vẫn xoá, các thiết bị đang bị chặn sẽ tiếp tục bị router chặn cho đến khi bạn tự xoá luật “DrayPulse” trong Firewall của router. Vẫn xoá?`, 'Vẫn xoá', 'danger')) return;
        await api('DELETE', url + '?force=1');
      }
      close(); toast('Đã xoá'); refresh();
    } catch (e) { toast(e.message, 'bad'); }
  } });
  modal(isNew ? 'Thêm router DrayTek' : 'Sửa router: ' + r.name, h('div', { class: 'form' },
    field('Tên hiển thị', name), field('Loại', mode), pullBox,
    h('div', { class: 'full stack' }, h('h3', null, 'Chặn client'), blockBox),
    field('Chu kỳ đọc (giây)', interval), field('IP kiểm tra Internet', target), field('Chat ID Telegram riêng cho router này', chat), field('Chat ID Zalo riêng cho router này', zchat),
    h('div', { class: 'full stack' }, h('h3', null, 'WAN cần theo dõi'),
      h('p', { class: 'hint' }, 'DrayPulse báo khi WAN mất link hoặc mất Internet. Tên WAN theo router: WAN1, WAN2… (bấm “Kiểm tra kết nối” để lấy danh sách).'),
      wanRows, ifList,
      h('div', { class: 'row' }, h('button', { type: 'button', class: 'sm', onclick: () => addWan() }, '+ Thêm WAN'), detBox)),
    h('div', { class: 'full' }, check('Đang giám sát (bỏ chọn để tạm dừng)', enabled))), actions);
}

// ---------- admin: users ----------
function usersPage() {
  let p, routers = [];
  return {
    mount(main) {
      p = tablePanel('Người dùng', 'users', h('button', { class: 'primary', onclick: () => userForm({}, routers) }, '+ Thêm người dùng'));
      main.append(h('div', { class: 'stack' }, p.el, h('p', { class: 'hint' }, 'Quản trị viên xem và cấu hình mọi router. Người xem chỉ thấy các router được chọn và không thay đổi được gì.')));
    },
    async load() {
      const [u, r] = await Promise.all([api('GET', '/api/admin/users'), api('GET', '/api/admin/routers')]);
      routers = r.routers; return u;
    },
    update(users) {
      const rn = Object.fromEntries(routers.map(r => [r.id, r.name]));
      p.draw([
        { t: 'Tên đăng nhập', v: u => u.username, r: u => h('b', null, u.username) },
        { t: 'Vai trò', v: u => u.role, r: u => u.role === 'admin' ? 'Quản trị' : 'Người xem' },
        { t: 'Router được xem', v: u => u.routers.length, r: u => u.role === 'admin' ? 'Tất cả' : u.routers.map(id => rn[id]).filter(Boolean).join(', ') || '–' },
        { t: 'Trạng thái', v: u => u.disabled, r: u => u.disabled ? badge('disabled', 'Đã khoá') : badge('up', 'Hoạt động') },
        { t: '', r: u => h('button', { class: 'sm', onclick: () => userForm(u, routers) }, 'Sửa') },
      ], users);
    },
  };
}

function userForm(u, routers) {
  const isNew = !u.id;
  const name = h('input', { value: u.username || '', required: isNew, disabled: !isNew, maxlength: 32 });
  const role = h('select', null, [['viewer', 'Người xem (chỉ đọc)'], ['admin', 'Quản trị viên']].map(([v, t]) => h('option', { value: v, selected: (u.role || 'viewer') === v }, t)));
  const pass = h('input', { type: 'password', autocomplete: 'new-password', placeholder: isNew ? '≥ 10 ký tự' : '(để trống = giữ nguyên)' });
  const disabled = h('input', { type: 'checkbox', checked: !!u.disabled });
  const boxes = routers.map(r => ({ id: r.id, cb: h('input', { type: 'checkbox', checked: (u.routers || []).includes(r.id) }), name: r.name }));
  const rbox = h('div', { class: 'full stack' }, h('h3', null, 'Router được xem'), boxes.length ? h('div', { class: 'form' }, boxes.map(b => check(b.name, b.cb))) : h('p', { class: 'hint' }, 'Chưa có router.'));
  const sync = () => rbox.classList.toggle('hidden', role.value === 'admin');
  role.addEventListener('change', sync); sync();
  const actions = [{ t: 'Huỷ', fn: c => c() }, { t: 'Lưu', cls: 'primary', submit: true, fn: async close => {
    try {
      await api(isNew ? 'POST' : 'PUT', isNew ? '/api/admin/users' : `/api/admin/users/${u.id}`, { username: name.value, role: role.value, password: pass.value, disabled: disabled.checked, routers: boxes.filter(b => b.cb.checked).map(b => b.id) });
      close(); toast('Đã lưu', 'ok'); refresh();
    } catch (e) { toast(e.message, 'bad'); }
  } }];
  if (!isNew && u.id !== me.id) actions.unshift({ t: 'Xoá', cls: 'danger', fn: async close => {
    if (!await ask(`Xoá người dùng ${u.username}?`, 'Xoá', 'danger')) return;
    try { await api('DELETE', `/api/admin/users/${u.id}`); close(); refresh(); } catch (e) { toast(e.message, 'bad'); }
  } });
  modal(isNew ? 'Thêm người dùng' : 'Sửa ' + u.username, h('div', { class: 'form' }, field('Tên đăng nhập', name), field('Vai trò', role), field('Mật khẩu', pass),
    h('div', { class: 'full' }, check('Khoá tài khoản', disabled)), rbox), actions);
}

// ---------- admin: settings ----------
function settingsPage() {
  let box, built = false, recentBox = h('div'), inputs = {};
  const CH = [
    { k: 'telegram', title: 'Telegram', tokenKey: 'tgToken', chatKey: 'adminChat', tokenPh: '123456789:AA…', how: 'Tạo bot bằng @BotFather trong Telegram, dán Bot Token vào đây và Lưu. Sau đó nhắn /start cho bot (hoặc thêm bot vào nhóm rồi gõ /id). Chat ID sẽ hiện ở bảng “Tin nhắn gần đây” bên dưới.' },
    { k: 'zalo', title: 'Zalo', tokenKey: 'zaloToken', chatKey: 'zaloAdmin', tokenPh: '12345678:abc-xyz…', how: 'Trong Zalo, tìm OA “Zalo Bot Manager” → Tạo bot → đặt tên bắt đầu bằng “Bot”. Zalo gửi Bot Token cho bạn; dán vào đây và Lưu. Sau đó mở bot, nhắn “id”. Chat ID sẽ hiện ở bảng “Tin nhắn gần đây”.' },
  ];
  return {
    every: 15000,
    mount(main) { box = h('div'); main.append(box); },
    load: () => api('GET', '/api/admin/settings'),
    update(d) {
      const useChat = (ch, id) => { inputs[ch].chat.value = id; inputs[ch].chat.focus(); toast('Đã điền Chat ID – bấm “Lưu cài đặt”', 'ok'); };
      const recent = d.recentChats || [];
      patch(recentBox, recent.length ? table([
        { t: 'Kênh', v: x => x.channel, r: x => x.channel === 'zalo' ? 'Zalo' : 'Telegram' },
        { t: 'Người gửi / nhóm', v: x => x.name, r: x => h('div', null, x.name || '–', x.kind ? h('div', { class: 'muted small' }, x.kind) : null) },
        { t: 'Chat ID', v: x => x.chatId, r: x => h('span', { class: 'mono' }, x.chatId) },
        { t: 'Tin nhắn', v: x => x.text },
        { t: 'Lúc', v: x => x.at, r: x => fmtTime(x.at) },
        { t: '', r: x => h('button', { type: 'button', class: 'sm', onclick: () => useChat(x.channel, x.chatId) }, 'Dùng làm Chat ID quản trị') },
      ], recent) : h('div', { class: 'empty' }, 'Chưa có. Lưu Bot Token rồi nhắn bất kỳ tin nào cho bot (ví dụ “id”); bảng tự cập nhật sau vài giây.'));
      if (built) return; // periodic refresh only updates the table above, never the form being edited
      built = true;
      const st = d.settings;
      inputs = {};
      const chPanel = c => {
        const token = h('input', { type: 'password', autocomplete: 'off', placeholder: d.hasToken[c.k] ? '(đã lưu – để trống để giữ nguyên)' : c.tokenPh });
        const remove = h('input', { type: 'checkbox' });
        const chat = h('input', { value: st[c.chatKey] || '', placeholder: 'Chat ID nhận mọi cảnh báo', class: 'mono' });
        inputs[c.k] = { token, remove, chat };
        const err = d.errors[c.k];
        return h('div', { class: 'panel' },
          h('div', { class: 'panel-h' }, h('h2', null, 'Cảnh báo ' + c.title), d.hasToken[c.k] ? badge(d.tokenOk[c.k] ? 'up' : 'down', d.tokenOk[c.k] ? 'Đã có Bot Token' : 'Không giải mã được token') : badge('unknown', 'Chưa cấu hình'), err ? h('span', { class: 'st down' }, err) : null),
          h('div', { class: 'panel-b form' },
            field('Bot Token', token), field('Chat ID quản trị', chat),
            d.hasToken[c.k] ? h('div', { class: 'full' }, check('Xoá Bot Token đã lưu', remove)) : null,
            h('div', { class: 'full row' }, h('button', { type: 'button', onclick: e => busy(e.target, async () => {
              await api('POST', '/api/admin/settings/test', { channel: c.k, chat: chat.value }); toast('Đã gửi tin thử qua ' + c.title + ' – kiểm tra điện thoại', 'ok');
            }) }, 'Gửi tin thử'), h('span', { class: 'hint' }, 'Lưu cài đặt trước khi gửi thử.')),
            h('p', { class: 'hint full' }, c.how)));
      };
      const aiConsent = h('input', { type: 'checkbox', checked: st.aiConsent });
      const aiAnon = h('input', { type: 'checkbox', checked: st.aiAnonymize });
      const aiFallback = h('input', { type: 'checkbox', checked: st.aiFallback });
      const autoAudit = h('input', { type: 'checkbox', checked: st.autoAudit });
      const provs = d.aiProviders || [];
      const setDefault = async pid => { try { await api('PUT', '/api/admin/ai/default', { id: pid }); built = false; refresh(); } catch (e) { toast(e.message, 'bad'); } };
      const aiPanel = h('div', { class: 'panel' }, h('div', { class: 'panel-h' }, h('h2', null, 'Trợ lý AI kiểm tra router'),
        h('span', { class: 'muted small' }, 'Claude, ChatGPT, Gemini, DeepSeek, Grok, Mistral, Ollama…'), h('div', { class: 'grow' }),
        h('button', { type: 'button', class: 'primary', onclick: () => aiAccountForm({}, () => { built = false; refresh(); }) }, '+ Thêm tài khoản AI')),
        provs.length ? table([
          { t: 'Mặc định', r: p => h('input', { type: 'radio', name: 'ai-default', checked: p.id === st.aiDefault, onchange: () => setDefault(p.id), title: 'Dùng tài khoản này khi chạy kiểm tra' }) },
          { t: 'Tài khoản', v: p => p.name, r: p => h('div', null, h('b', null, p.name), h('div', { class: 'muted small' }, p.kind === 'anthropic' ? 'Anthropic (SDK chính thức)' : p.baseUrl)) },
          { t: 'Mô hình', v: p => p.model, r: p => h('span', { class: 'mono small' }, p.model || '– chưa chọn –') },
          { t: 'Trạng thái', v: p => p.usable ? 1 : 0, r: p => !p.enabled ? badge('disabled', 'Tắt') : !p.keyOk ? badge('down', 'Key hỏng') : p.usable ? badge('up', p.hasKey ? 'Sẵn sàng' : 'Sẵn sàng (không key)') : badge('waiting', 'Thiếu mô hình') },
          { t: '', r: p => h('button', { type: 'button', class: 'sm', onclick: () => aiAccountForm(p, () => { built = false; refresh(); }) }, 'Sửa') },
        ], provs) : h('div', { class: 'empty' }, 'Chưa có tài khoản AI. Không có AI thì báo cáo chỉ gồm bộ kiểm tra có sẵn (miễn phí).'),
        h('div', { class: 'panel-b stack' },
          check('Cho phép gửi cấu hình router (đã xoá mật khẩu, khoá, PSK) tới nhà cung cấp AI đã chọn để phân tích', aiConsent),
          check('Che IP public và địa chỉ MAC trước khi gửi (khuyên dùng; báo cáo vẫn hiện giá trị thật)', aiAnon),
          check('Nếu tài khoản AI đang chọn bị lỗi (hết credit, key sai, quá tải), tự chuyển sang tài khoản khác', aiFallback),
          check('Tự động kiểm tra mọi router sáng Chủ nhật hằng tuần và gửi tóm tắt qua Telegram/Zalo', autoAudit),
          h('p', { class: 'hint' }, helpLink('ai', 'Cách lấy API key cho từng nhà cung cấp'), ' · ', helpLink('audit', 'Trợ lý AI hoạt động thế nào')),
          h('p', { class: 'hint' }, 'Chi phí ước tính hiện trong từng báo cáo (với tài khoản ngoài Claude, nhập giá trong phần Sửa để tính). Ollama/LM Studio chạy trên máy của bạn: dữ liệu không ra khỏi mạng nội bộ, nhưng cần mô hình đủ mạnh và hỗ trợ gọi công cụ (tools).')));
      const sumOn = h('input', { type: 'checkbox', checked: st.summaryOn });
      const sumAt = h('input', { type: 'time', value: st.summaryAt });
      const notifyNew = h('input', { type: 'checkbox', checked: st.notifyNew });
      const dhcpWatch = h('input', { type: 'checkbox', checked: !!st.dhcpWatch });
      const dhcpAllowed = h('input', { value: st.dhcpAllowed || '', class: 'mono', placeholder: 'ví dụ 192.168.1.2 (AP/switch có DHCP hợp lệ)' });
      const dhcpOut = h('div');
      const drawScan = sc => fill(dhcpOut, !sc ? h('p', { class: 'hint' }, 'Chưa dò lần nào kể từ khi DrayPulse khởi động.') : h('div', { class: 'stack' },
        h('div', { class: 'small' }, 'Lần dò gần nhất: ' + fmtTime(sc.at)),
        sc.seen.length ? h('div', { class: 'tw' }, h('table', null, h('thead', null, h('tr', null, ['DHCP server', 'Cấp IP', 'Gateway', 'Qua cổng', 'Đánh giá'].map(x => h('th', null, x)))),
          h('tbody', null, sc.seen.map(x => h('tr', { class: x.allowed ? null : 'bad' }, h('td', { class: 'mono' }, x.server), h('td', { class: 'mono' }, x.offered), h('td', { class: 'mono' }, x.gateway || '–'), h('td', null, x.iface),
            h('td', null, x.allowed ? badge('up', 'Hợp lệ' + (x.owner ? ' · ' + x.owner : '')) : badge('down', 'DHCP lạ')))))))
          : h('p', { class: 'hint' }, 'Không có DHCP server nào trả lời trên các cổng mạng của máy DrayPulse.'),
        (sc.errors || []).map(e => h('div', { class: 'err-line' }, e))));
      api('GET', '/api/admin/dhcp-scan').then(r => drawScan(r.scan)).catch(() => { });
      const dhcpPanel = h('div', { class: 'panel' }, h('div', { class: 'panel-h' }, h('h2', null, 'Phát hiện DHCP giả mạo')),
        h('div', { class: 'panel-b stack' },
          check('Dò DHCP server lạ mỗi 10 phút và cảnh báo', dhcpWatch),
          field('DHCP server hợp lệ khác (ngoài các router đang giám sát)', dhcpAllowed),
          h('div', { class: 'row' }, h('button', { type: 'button', onclick: e => busy(e.target, async () => { const r = await api('POST', '/api/admin/dhcp-scan'); drawScan(r.scan); }) }, 'Dò ngay')),
          dhcpOut,
          h('p', { class: 'hint' }, 'DrayPulse gửi một gói DHCPDISCOVER trên mỗi cổng mạng của máy chạy nó và ghi lại mọi DHCP server trả lời (không nhận IP). Server không phải router đang giám sát – thường là modem/router Wi-Fi cắm nhầm vào LAN – sẽ bị cảnh báo qua Telegram/Zalo. Chỉ thấy được các mạng/VLAN mà máy DrayPulse cắm vào; cần chạy bằng dịch vụ từ install.sh (quyền dùng cổng 68).')));
      const bkProtected = h('textarea', { rows: 3, class: 'mono', placeholder: 'ví dụ AA:BB:CC:DD:EE:FF, 192.168.1.10 (máy chủ, camera, máy của quản trị…)' }, st.blockProtected || '');
      const bkIgnore = h('textarea', { rows: 3, class: 'mono' }, st.blockHostIgnore || '');
      const blockPanel = h('div', { class: 'panel' }, h('div', { class: 'panel-h' }, h('h2', null, 'Chặn client an toàn')),
        h('div', { class: 'panel-b form' },
          field('Không bao giờ chặn (MAC hoặc IP, cách nhau dấu phẩy / xuống dòng)', bkProtected, 'full'),
          field('Tên máy phổ biến – không dùng để nhận diện thiết bị (dùng * và ?)', bkIgnore, 'full'),
          h('p', { class: 'hint full' }, 'Thiết bị/IP trong danh sách “Không bao giờ chặn” bị từ chối khi chặn; nếu đang bị chặn sẽ được gỡ khỏi luật chặn ở lần đối chiếu kế tiếp (≤ 5 phút). Tên máy phổ biến không bao giờ được dùng để gợi ý chặn thiết bị đổi MAC.')));
      const repeat = h('select', null, [[0, 'Không nhắc lại'], [15, '15 phút'], [30, '30 phút'], [60, '1 giờ'], [120, '2 giờ']].map(([v, t]) => h('option', { value: v, selected: st.repeatMin === v }, t)));
      const tz = h('input', { value: st.timezone });
      const keep = h('input', { type: 'number', min: 1, max: 400, value: st.retentionDays });
      const base = h('input', { value: st.pushBase, placeholder: 'http://192.168.1.10:8080', class: 'mono' });
      const save = h('button', { class: 'primary', type: 'submit' }, 'Lưu cài đặt');
      const recentPanel = h('div', { class: 'panel' }, h('div', { class: 'panel-h' }, h('h2', null, 'Tin nhắn gần đây gửi tới bot'), h('span', { class: 'muted small' }, 'dùng để lấy Chat ID')), recentBox);
      const form = h('form', { class: 'stack', onsubmit: e => { e.preventDefault(); busy(save, async () => {
        const body = { adminChat: inputs.telegram.chat.value, zaloAdmin: inputs.zalo.chat.value, summaryOn: sumOn.checked, summaryAt: sumAt.value, notifyNew: notifyNew.checked,
          repeatMin: +repeat.value, timezone: tz.value, retentionDays: +keep.value, pushBase: base.value,
          aiFallback: aiFallback.checked, aiConsent: aiConsent.checked, aiAnonymize: aiAnon.checked, autoAudit: autoAudit.checked,
          dhcpWatch: dhcpWatch.checked, dhcpAllowed: dhcpAllowed.value,
          blockProtected: bkProtected.value, blockHostIgnore: bkIgnore.value };
        for (const c of CH) {
          const i = inputs[c.k];
          if (i.remove.checked) body[c.tokenKey] = ''; else if (i.token.value) body[c.tokenKey] = i.token.value;
        }
        const res = await api('PUT', '/api/admin/settings', body);
        built = false; page.update(res); toast('Đã lưu cài đặt', 'ok');
      }); } },
        h('div', { class: 'grid two' }, chPanel(CH[0]), chPanel(CH[1])),
        aiPanel,
        recentPanel,
        h('div', { class: 'panel' }, h('div', { class: 'panel-h' }, h('h2', null, 'Khi nào gửi cảnh báo')),
          h('div', { class: 'panel-b form' },
            h('div', { class: 'full row' }, check('Gửi bản tin tổng hợp hằng ngày lúc', sumOn), h('div', null, sumAt)),
            field('Nhắc lại khi WAN/router vẫn lỗi', repeat),
            h('div', { class: 'full' }, check('Báo khi có thiết bị lạ lần đầu vào mạng', notifyNew)),
            h('p', { class: 'hint full' }, 'Cảnh báo gửi tới Chat ID quản trị của mọi kênh đã cấu hình, và tới Chat ID riêng của từng router (nếu có). Gõ /status (Telegram) hoặc “status” (Zalo) cho bot để xem tình trạng bất cứ lúc nào.'))),
        dhcpPanel,
        blockPanel,
        h('div', { class: 'panel' }, h('div', { class: 'panel-h' }, h('h2', null, 'Hệ thống')),
          h('div', { class: 'panel-b form' },
            field('Múi giờ', tz), field('Số ngày lưu lịch sử', keep),
            field('Địa chỉ DrayPulse mà router nhìn thấy (dùng khi tạo lệnh cấu hình SNMP/Syslog)', base, 'full'),
            h('p', { class: 'hint full' }, 'Để trống thì dùng địa chỉ bạn đang mở trang. Phải là địa chỉ router gọi tới được, ví dụ IP LAN hoặc tên miền.'))),
        h('div', { class: 'row' }, save));
      const backup = h('div', { class: 'panel' }, h('div', { class: 'panel-h' }, h('h2', null, 'Sao lưu')),
        h('div', { class: 'panel-b stack' },
          h('p', null, 'Tải bản sao database (nhất quán, an toàn khi đang chạy). Để khôi phục: dừng DrayPulse, chép file vào ', h('code', null, d.dataDir + '/draypulse.db'), ' và giữ nguyên file ', h('code', null, 'secret.key'), ' (dùng để giải mã mật khẩu router và Bot Token).'),
          h('div', null, h('a', { class: 'btn', href: '/api/admin/backup' }, 'Tải bản sao lưu')),
          h('p', { class: 'hint' }, `DrayPulse ${d.version}`)));
      fill(box, h('div', { class: 'stack' }, form, backup));
    },
  };
}

// ---------- in-app guide ----------
const HELP = { router: '2-thêm-router-draytek', syslog: 'bước-d3-tuỳ-chọn-gửi-syslog-về-draypulse', telegram: '4-nhận-cảnh-báo-qua-telegram', zalo: '5-nhận-cảnh-báo-qua-zalo', ai: 'thêm-tài-khoản-ai', audit: '7-trợ-lý-ai-kiểm-tra-bảo-mật-và-hiệu-suất', trouble: '8-xử-lý-sự-cố' };
const helpLink = (key, text = 'Xem hướng dẫn') => h('a', { href: '#/help/' + encodeURIComponent(HELP[key]), target: '_blank', rel: 'noopener' }, text + ' ↗');

function lanHost() {
  const hst = location.hostname;
  return /^\d+\.\d+\.\d+\.\d+$/.test(hst) && !hst.startsWith('127.') ? hst : '';
}

function helpPage(section) {
  let box;
  return {
    mount(main) { box = h('div', null, h('div', { class: 'empty' }, 'Đang tải hướng dẫn…')); main.append(box); },
    load: () => api('GET', '/api/help'),
    update(d) {
      if (box.dataset.loaded) return;
      box.dataset.loaded = '1';
      const host = lanHost();
      let text = d.markdown;
      if (host && host !== '192.168.1.4') text = text.split('192.168.1.4').join(host); // examples use this server's real address
      const go = slug => {
        const el = document.getElementById('h-' + slug);
        if (!el) return;
        el.scrollIntoView({ behavior: 'smooth', block: 'start' });
        history.replaceState(null, '', '#/help/' + encodeURIComponent(slug));
      };
      const content = md(text, { onAnchor: go, idPrefix: 'h-', levelOffset: 0 });
      const heads = [...content.querySelectorAll('h2, h3')];
      const toc = h('nav', { class: 'toc panel' }, h('b', null, 'Mục lục'),
        heads.map(x => h('a', { href: '#', class: x.tagName === 'H3' ? 'sub' : null, onclick: e => { e.preventDefault(); go(x.id.slice(2)); } }, x.textContent)));
      fill(box, h('div', { class: 'help-grid' }, toc, h('div', { class: 'panel panel-b help-body' },
        host ? h('div', { class: 'hint' }, `Các lệnh mẫu đã dùng địa chỉ DrayPulse bạn đang mở: ${host}. Nếu router kết nối tới DrayPulse qua địa chỉ khác (VPN, NAT…), thay cho phù hợp.`) : null,
        content, h('p', { class: 'hint' }, 'DrayPulse ' + d.version))));
      if (section) setTimeout(() => go(section), 60);
    },
  };
}

// ---------- about ----------
const REPO_URL = 'https://github.com/ngank491/draypulse';

function aboutPage() {
  const ext = (href, ...text) => h('a', { href, target: '_blank', rel: 'noopener' }, ...text);
  const btn = (href, text) => h('a', { class: 'btn', href, target: '_blank', rel: 'noopener' }, text);
  return {
    mount(main) {
      const upd = h('div', { 'aria-live': 'polite' });
      const checkBtn = me.role !== 'admin' ? null : h('button', { class: 'primary', onclick: e => busy(e.target, async () => {
        const r = await api('POST', '/api/admin/update-check');
        fill(upd, r.newer
          ? h('div', { class: 'box ok' }, h('b', null, `Có bản mới ${r.latest}. `), `Bạn đang dùng ${r.current}. `, ext(r.url, 'Xem và tải bản mới ↗'))
          : h('div', { class: 'box' }, r.current === 'dev' ? `Bạn đang chạy bản tự build. Bản phát hành mới nhất là ${r.latest}.` : `Bạn đang dùng bản mới nhất (${r.current}).`));
      }) }, 'Kiểm tra bản mới');
      main.append(h('div', { class: 'stack about' },
        h('div', { class: 'panel panel-b about-head' },
          h('img', { class: 'about-logo', src: 'favicon.svg', alt: '' }),
          h('div', { class: 'stack' },
            h('div', null, h('h1', null, 'DrayPulse'), h('div', { class: 'muted' }, `Phiên bản ${me.version} · Giám sát router DrayTek Vigor · Phát triển bởi Linh Anh Digital`)),
            h('p', null, 'Theo dõi router DrayTek, WAN, VPN và thiết bị trong mạng, cảnh báo qua Telegram và Zalo trong một phần mềm nhỏ gọn, giao diện tiếng Việt. Chạy trên Windows, Linux, macOS, Raspberry Pi, Docker và Home Assistant. Miễn phí, mã nguồn mở.'),
            h('div', { class: 'row' }, checkBtn, btn(REPO_URL, 'Mã nguồn trên GitHub'), btn(REPO_URL + '/releases', 'Có gì mới'), h('a', { class: 'btn', href: '#/help' }, 'Hướng dẫn')),
            upd)),
        h('h2', null, 'Đơn vị phát triển'),
        h('div', { class: 'panel panel-b stack' },
          h('div', { class: 'row' }, h('img', { class: 'maker-logo', src: 'linhanh.png', alt: 'Logo Linh Anh Digital' }),
            h('div', null, h('h2', null, 'Linh Anh Digital'), h('i', { class: 'slogan' }, '“Xây nền tảng số – Mở lối tăng trưởng.”'))),
          h('p', null, 'DrayPulse được Linh Anh Digital lên ý tưởng và phát triển, với mong muốn giúp gia đình, cửa hàng và doanh nghiệp Việt theo dõi mạng dùng router DrayTek dễ dàng hơn mà không cần hệ thống giám sát phức tạp. Linh Anh Digital đồng hành cùng cá nhân và doanh nghiệp trong ',
            h('b', null, 'thiết kế website'), ', ', h('b', null, 'SEO'), ' và ', h('b', null, 'Digital Marketing'), ', ứng dụng công nghệ và AI để giải quyết bài toán thực tế.'),
          h('div', { class: 'row contacts' },
            ext('https://linhanhdigital.com', '🌐 linhanhdigital.com'),
            h('a', { href: 'tel:+84328083886' }, '📞 0328 083 886'),
            ext('https://zalo.me/0328083886', '💬 Zalo'),
            h('a', { href: 'mailto:hotro@linhanhdigital.com' }, '✉ hotro@linhanhdigital.com'),
            ext('https://www.facebook.com/linhanhdigital/', '📘 Facebook'),
            ext('https://www.tiktok.com/@linhanhdigital', '🎵 TikTok @linhanhdigital')),
          h('div', { class: 'hint' }, '📍 Kim Ngọc 1, Bắc Tiên Hưng, Hưng Yên · 🕗 Thứ Hai – Thứ Bảy, 8:00 – 17:30')),
        h('h2', null, 'Lưu ý'),
        h('p', { class: 'hint' }, 'DrayPulse chỉ đọc dữ liệu từ router; tính năng chặn client là phần duy nhất thay đổi cấu hình router và tắt mặc định. Dữ liệu nằm trên máy chạy DrayPulse. Phần mềm chỉ kết nối ra ngoài khi bạn dùng tính năng cần tới: gửi cảnh báo qua Telegram hoặc Zalo, trợ lý AI, hay bấm “Kiểm tra bản mới” (hỏi GitHub).'),
        h('p', { class: 'hint' }, '© 2026 DrayPulse · Ý tưởng & phát triển bởi ', ext('https://linhanhdigital.com', 'Linh Anh Digital'), ' · Mã nguồn theo giấy phép MIT. DrayTek và Vigor là nhãn hiệu của DrayTek Corp.; DrayPulse không phải sản phẩm của DrayTek.')));
    },
  };
}

// ---------- AI accounts ----------
const AI_PRESETS = [
  { k: 'anthropic', name: 'Claude (Anthropic)', kind: 'anthropic', base: '', model: 'claude-opus-5-5', key: 'console.anthropic.com → API Keys', url: 'https://console.anthropic.com/settings/keys',
    steps: ['Đăng nhập console.anthropic.com (đăng ký bằng email nếu chưa có).', 'Vào Settings → Billing, nạp credit (thanh toán thẻ quốc tế).', 'Vào API Keys → Create Key, đặt tên “DrayPulse”, sao chép key (bắt đầu bằng sk-ant-).', 'Dán key vào ô bên dưới. Mô hình mặc định Claude Opus 5.5 đã được điền sẵn.'],
    note: 'Key chỉ hiện một lần khi tạo. Có thể đặt giới hạn chi tiêu hằng tháng trong Settings → Limits.' },
  { k: 'openai', name: 'ChatGPT (OpenAI)', kind: 'openai', base: 'https://api.openai.com/v1', key: 'platform.openai.com → API keys', url: 'https://platform.openai.com/api-keys',
    steps: ['Đăng nhập platform.openai.com (trang dành cho lập trình viên, khác với chatgpt.com).', 'Vào Settings → Billing, nạp credit.', 'Vào API keys → Create new secret key, sao chép key (bắt đầu bằng sk-).', 'Dán key, bấm “Kiểm tra & lấy danh sách mô hình”, chọn mô hình GPT mới và mạnh nhất.'],
    note: 'Gói ChatGPT Plus/Pro KHÔNG kèm API – API tính tiền riêng theo lượng dùng.' },
  { k: 'gemini', name: 'Gemini (Google)', kind: 'openai', base: 'https://generativelanguage.googleapis.com/v1beta/openai', key: 'aistudio.google.com → Get API key', url: 'https://aistudio.google.com/apikey',
    steps: ['Đăng nhập aistudio.google.com bằng tài khoản Google.', 'Bấm Get API key → Create API key (chọn hoặc tạo một Google Cloud project).', 'Sao chép key (thường bắt đầu bằng AIza).', 'Dán key, bấm “Kiểm tra & lấy danh sách mô hình”, chọn mô hình Gemini Pro mới nhất.'],
    note: 'Có gói miễn phí (giới hạn tần suất). Theo điều khoản Gemini API, dữ liệu gửi qua gói miễn phí có thể được Google dùng để cải thiện sản phẩm – nên bật thanh toán (Billing) nếu gửi cấu hình mạng thật.' },
  { k: 'deepseek', name: 'DeepSeek', kind: 'openai', base: 'https://api.deepseek.com/v1', key: 'platform.deepseek.com → API keys', url: 'https://platform.deepseek.com/api_keys',
    steps: ['Đăng nhập platform.deepseek.com.', 'Vào Top up, nạp tiền.', 'Vào API keys → Create new API key, sao chép key (bắt đầu bằng sk-).', 'Dán key và lấy danh sách mô hình.'],
    note: 'Giá rẻ. Máy chủ DeepSeek đặt tại Trung Quốc – cân nhắc trước khi gửi cấu hình mạng của doanh nghiệp.' },
  { k: 'xai', name: 'Grok (xAI)', kind: 'openai', base: 'https://api.x.ai/v1', key: 'console.x.ai → API Keys', url: 'https://console.x.ai',
    steps: ['Đăng nhập console.x.ai (bằng tài khoản X hoặc email).', 'Nạp credit trong mục Billing.', 'Vào API Keys → Create API Key, sao chép key (bắt đầu bằng xai-).', 'Dán key và lấy danh sách mô hình.'] },
  { k: 'mistral', name: 'Mistral', kind: 'openai', base: 'https://api.mistral.ai/v1', key: 'console.mistral.ai → API Keys', url: 'https://console.mistral.ai/api-keys',
    steps: ['Đăng nhập console.mistral.ai.', 'Chọn gói (có gói dùng thử) trong mục Billing/Subscriptions.', 'Vào API Keys → Create new key, sao chép key.', 'Dán key và lấy danh sách mô hình (chọn bản “large”).'] },
  { k: 'groq', name: 'Groq', kind: 'openai', base: 'https://api.groq.com/openai/v1', key: 'console.groq.com → API Keys', url: 'https://console.groq.com/keys',
    steps: ['Đăng nhập console.groq.com.', 'Vào API Keys → Create API Key, sao chép key (bắt đầu bằng gsk_).', 'Dán key và lấy danh sách mô hình (chọn mô hình lớn có hỗ trợ tool use).'],
    note: 'Có gói miễn phí giới hạn tần suất; tốc độ trả lời rất nhanh.' },
  { k: 'openrouter', name: 'OpenRouter (nhiều mô hình)', kind: 'openai', base: 'https://openrouter.ai/api/v1', key: 'openrouter.ai → Keys', url: 'https://openrouter.ai/keys',
    steps: ['Đăng nhập openrouter.ai.', 'Vào Credits, nạp tiền.', 'Vào Keys → Create Key, sao chép key (bắt đầu bằng sk-or-).', 'Dán key, lấy danh sách và chọn mô hình theo dạng hãng/tên (ví dụ của Anthropic, OpenAI, Google…).'],
    note: 'Một key dùng được mô hình của nhiều hãng; giá theo từng mô hình trên openrouter.ai/models.' },
  { k: 'qwen', name: 'Qwen (Alibaba Cloud)', kind: 'openai', base: 'https://dashscope-intl.aliyuncs.com/compatible-mode/v1', key: 'Alibaba Cloud Model Studio → API Key', url: 'https://www.alibabacloud.com/help/en/model-studio/get-api-key',
    steps: ['Đăng nhập Alibaba Cloud (bản quốc tế), kích hoạt Model Studio.', 'Tạo API Key trong Model Studio, sao chép key (bắt đầu bằng sk-).', 'Dán key và lấy danh sách mô hình (chọn qwen-max hoặc bản mới hơn).'],
    note: 'Địa chỉ API mặc định là máy chủ quốc tế (Singapore).' },
  { k: 'ollama', name: 'Ollama (máy cục bộ)', kind: 'openai', base: 'http://localhost:11434/v1', key: 'không cần key', local: true, url: 'https://ollama.com/download',
    steps: ['Cài Ollama trên máy chạy DrayPulse (hoặc một máy có GPU trong LAN).', 'Tải một mô hình hỗ trợ tools: chạy “ollama pull <tên-mô-hình>” (danh sách: ollama.com/search?c=tools).', 'Nếu Ollama ở máy khác: đặt biến môi trường OLLAMA_HOST=0.0.0.0, khởi động lại Ollama, và đổi “localhost” bên dưới thành IP máy đó.', 'Để trống API key, bấm “Kiểm tra & lấy danh sách mô hình”.'],
    note: 'Miễn phí, dữ liệu không rời mạng nội bộ. Mô hình nhỏ phân tích kém hơn nhiều so với mô hình đám mây; nên dùng mô hình từ ~30B tham số trở lên.' },
  { k: 'lmstudio', name: 'LM Studio (máy cục bộ)', kind: 'openai', base: 'http://localhost:1234/v1', key: 'không cần key', local: true, url: 'https://lmstudio.ai',
    steps: ['Cài LM Studio, tải một mô hình có hỗ trợ tool use.', 'Vào tab Developer → Start Server (cổng 1234). Nếu ở máy khác, bật “Serve on Local Network” và đổi “localhost” thành IP máy đó.', 'Để trống API key, bấm “Kiểm tra & lấy danh sách mô hình”.'],
    note: 'Miễn phí, dữ liệu không rời mạng nội bộ.' },
  { k: 'custom', name: 'Khác (tương thích OpenAI)', kind: 'openai', base: '', key: 'theo nhà cung cấp',
    steps: ['Dùng cho dịch vụ có API tương thích OpenAI Chat Completions và hỗ trợ tools (function calling).', 'Nhập địa chỉ API theo tài liệu nhà cung cấp (thường kết thúc bằng /v1).', 'Dán API key (nếu có) và lấy danh sách mô hình.'] },
];

function aiAccountForm(p, done) {
  const isNew = !p.id;
  const preset = h('select', null, AI_PRESETS.map(x => h('option', { value: x.k, selected: !isNew && (p.kind === 'anthropic' ? x.k === 'anthropic' : x.base === p.baseUrl) }, x.name)));
  const name = h('input', { value: p.name || '', maxlength: 40, required: true });
  const base = h('input', { value: p.baseUrl || '', class: 'mono', placeholder: 'https://…/v1' });
  const key = h('input', { type: 'password', autocomplete: 'off', placeholder: p.hasKey ? '(đã lưu – để trống để giữ nguyên)' : 'API key' });
  const removeKey = h('input', { type: 'checkbox' });
  const models = h('datalist', { id: 'np-ai-models' });
  const model = h('input', { value: p.model || '', class: 'mono', list: 'np-ai-models', placeholder: 'chọn sau khi bấm “Kiểm tra & lấy danh sách”' });
  const priceIn = h('input', { type: 'number', min: 0, step: 'any', value: p.priceIn || '', placeholder: 'tuỳ chọn' });
  const priceOut = h('input', { type: 'number', min: 0, step: 'any', value: p.priceOut || '', placeholder: 'tuỳ chọn' });
  const enabled = h('input', { type: 'checkbox', checked: isNew ? true : p.enabled });
  const keyHint = h('div', { class: 'full' });
  const testOut = h('div', { class: 'full' });
  const cur = () => AI_PRESETS.find(x => x.k === preset.value);
  const sync = (fromPreset) => {
    const x = cur();
    base.closest('label').classList.toggle('hidden', x.kind === 'anthropic');
    if (fromPreset) {
      if (!name.value || AI_PRESETS.some(y => y.name === name.value)) name.value = x.name;
      if (x.kind === 'openai' && x.base) base.value = x.base;
      model.value = x.model || '';
      fill(models);
    }
    fill(keyHint, h('div', { class: 'box keyguide' },
      h('div', { class: 'row' }, h('b', { class: 'grow' }, x.local ? 'Cách cài đặt ' + x.name : 'Cách lấy API key ' + x.name),
        x.url ? h('a', { class: 'btn sm', href: x.url, target: '_blank', rel: 'noopener noreferrer' }, x.local ? 'Trang tải về ↗' : 'Mở trang lấy key ↗') : null),
      h('ol', null, (x.steps || []).map(t => h('li', null, t))),
      x.note ? h('div', { class: 'hint' }, '⚠ ', x.note) : null,
      h('div', { class: 'hint' }, helpLink('ai', 'Hướng dẫn đầy đủ'))));
  };
  preset.addEventListener('change', () => sync(true));
  const collect = () => {
    const x = cur();
    const b = { id: p.id || '', name: name.value, kind: x.kind, baseUrl: base.value, model: model.value, priceIn: +priceIn.value || 0, priceOut: +priceOut.value || 0, enabled: enabled.checked };
    if (removeKey.checked) b.key = ''; else if (key.value) b.key = key.value;
    return b;
  };
  const actions = [{ t: 'Huỷ', fn: c => c() }, { t: isNew ? 'Thêm tài khoản' : 'Lưu', cls: 'primary', submit: true, fn: async close => {
    try { await api('POST', '/api/admin/ai/providers', collect()); close(); toast('Đã lưu tài khoản AI', 'ok'); done(); } catch (e) { toast(e.message, 'bad'); }
  } }];
  if (!isNew) actions.unshift({ t: 'Xoá', cls: 'danger', fn: async close => {
    if (!await ask(`Xoá tài khoản AI “${p.name}”?`, 'Xoá', 'danger')) return;
    try { await api('DELETE', `/api/admin/ai/providers/${p.id}`); close(); done(); } catch (e) { toast(e.message, 'bad'); }
  } });
  modal(isNew ? 'Thêm tài khoản AI' : 'Sửa tài khoản AI: ' + p.name, h('div', { class: 'form' },
    field('Nhà cung cấp', preset, 'full'), field('Tên hiển thị', name), field('Địa chỉ API (OpenAI-compatible)', base),
    field('API key', key), p.hasKey ? h('div', null, check('Xoá key đã lưu', removeKey)) : null, keyHint,
    h('div', { class: 'full row' }, h('button', { type: 'button', onclick: e => busy(e.target, async () => {
      const res = await api('POST', '/api/admin/ai/models', collect());
      fill(models, res.models.map(m => h('option', { value: m })));
      if (!model.value && res.models.length) model.value = res.models[0];
      fill(testOut, h('div', { class: 'box ok' }, `✓ Key hợp lệ · ${res.models.length} mô hình. Gõ hoặc chọn trong ô Mô hình.`,
        h('div', { class: 'muted small' }, res.models.slice(0, 40).join(' · ') + (res.models.length > 40 ? ' …' : ''))));
    }) }, 'Kiểm tra & lấy danh sách mô hình'), testOut),
    field('Mô hình', model, 'full'), models,
    field('Giá đầu vào (USD / 1 triệu token)', priceIn), field('Giá đầu ra (USD / 1 triệu token)', priceOut),
    h('div', { class: 'full' }, check('Đang dùng', enabled)),
    h('p', { class: 'hint full' }, 'Mô hình cần hỗ trợ gọi công cụ (tools / function calling). Nên chọn mô hình mạnh nhất của nhà cung cấp cho phân tích bảo mật. Giá chỉ dùng để ước tính chi phí; Claude có sẵn giá.')), actions);
  sync(isNew); // after the form is in the modal (sync looks up the field labels)
}

// ---------- account ----------
function accountPage() {
  return {
    mount(main) {
      const old = h('input', { type: 'password', required: true, autocomplete: 'current-password' });
      const p1 = h('input', { type: 'password', required: true, minlength: 10, autocomplete: 'new-password' });
      const p2 = h('input', { type: 'password', required: true, autocomplete: 'new-password' });
      const btn = h('button', { class: 'primary', type: 'submit' }, 'Đổi mật khẩu');
      const look = h('div', { class: 'seg' }, [['auto', 'Theo hệ thống'], ['light', '☀ Sáng'], ['dark', '☾ Tối']].map(([k, t]) => h('button', { type: 'button', 'data-k': k, onclick: () => theme.set(k) }, t)));
      const mark = () => [...look.children].forEach(b => { b.classList.toggle('on', b.dataset.k === theme.choice); b.setAttribute('aria-pressed', String(b.dataset.k === theme.choice)); });
      mark(); document.addEventListener('themechange', () => mark());
      main.append(h('div', { class: 'panel' }, h('div', { class: 'panel-h' }, h('h2', null, 'Giao diện')), h('div', { class: 'panel-b row' }, look, h('span', { class: 'hint' }, 'Lưu trên trình duyệt này.'))), h('br'), h('form', { class: 'panel', onsubmit: e => { e.preventDefault(); busy(btn, async () => {
        if (p1.value !== p2.value) throw new Error('Hai mật khẩu mới không khớp');
        await api('POST', '/api/me/password', { old: old.value, new: p1.value });
        old.value = p1.value = p2.value = ''; toast('Đã đổi mật khẩu. Các thiết bị khác đã bị đăng xuất.', 'ok');
      }); } }, h('div', { class: 'panel-h' }, h('h2', null, 'Tài khoản: ' + me.username)),
        h('div', { class: 'panel-b form' }, field('Mật khẩu hiện tại', old), field('Mật khẩu mới (≥ 10 ký tự)', p1), field('Nhập lại mật khẩu mới', p2), h('div', { class: 'full' }, btn))));
    },
  };
}

boot();

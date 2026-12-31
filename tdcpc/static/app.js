// SPDX-License-Identifier: AGPL-3.0-or-later
// TDCPC Web - page logic. Same tabs and rules as TDCPC for Windows 2.0.0.
'use strict';

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));
const NOT_SET = "(don't change)";
const LAST_KEY = 'tdcpc.web.last';

let B = null;            // bootstrap data from the server
let cfg = null;          // the package being edited
let editing = -1;        // selected server
let edKey = null;        // selected setting on All Settings
let takCerts = null;     // {truststores, clientCerts} from the TAK Server (loaded on demand)
let batchPool = [];      // certificates uploaded on the Batch tab
let loading = false;

// ---------------- helpers ----------------

function el(tag, attrs = {}, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === null || v === undefined || v === false) continue;
    if (k === 'class') e.className = v;
    else if (k === 'text') e.textContent = v;
    else if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
    else if (k === 'checked' || k === 'disabled' || k === 'selected' || k === 'value') e[k] = v;
    else e.setAttribute(k, v === true ? '' : v);
  }
  for (const kid of kids.flat()) if (kid !== null && kid !== undefined) e.append(kid.nodeType ? kid : document.createTextNode(kid));
  return e;
}

async function api(method, path, data) {
  const opt = { method, headers: { 'X-TDCPC': '1' }, credentials: 'same-origin' };
  if (data instanceof FormData) opt.body = data;
  else if (data !== undefined) { opt.body = JSON.stringify(data); opt.headers['Content-Type'] = 'application/json'; }
  const r = await fetch(path, opt);
  const type = r.headers.get('Content-Type') || '';
  const body = type.includes('json') ? await r.json() : await r.text();
  if (r.status === 401 && B && B.auth === 'local') { location.href = '/login'; throw new Error('Signed out'); }
  if (!r.ok) {
    const errs = body && body.errors ? body.errors : [typeof body === 'string' && body ? body : ('Request failed (HTTP ' + r.status + ')')];
    const e = new Error(errs.join('\n')); e.errors = errs; e.status = r.status; e.body = body; throw e;
  }
  return body;
}

function upload(path, files, field = 'files', onProgress) {
  return new Promise((resolve, reject) => {
    const fd = new FormData();
    for (const f of files) fd.append(field, f, f.name);
    const x = new XMLHttpRequest();
    x.open('POST', path);
    x.setRequestHeader('X-TDCPC', '1');
    x.upload.onprogress = e => { if (onProgress && e.lengthComputable) onProgress(e.loaded / e.total); };
    x.onload = () => {
      let b; try { b = JSON.parse(x.responseText); } catch (_) { b = null; }
      if (x.status >= 200 && x.status < 300) resolve(b);
      else reject(Object.assign(new Error('upload failed'), { errors: (b && b.errors) || ['Upload failed (HTTP ' + x.status + ')'] }));
    };
    x.onerror = () => reject(Object.assign(new Error('upload failed'), { errors: ['Upload failed: no connection.'] }));
    x.send(fd);
  });
}

function size(n) {
  if (n === null || n === undefined) return '';
  if (n < 1024) return n + ' B';
  if (n < 1024 * 1024) return (n / 1024).toFixed(1) + ' KB';
  if (n < 1024 * 1024 * 1024) return (n / 1024 / 1024).toFixed(1) + ' MB';
  return (n / 1024 / 1024 / 1024).toFixed(2) + ' GB';
}
function when(iso) { if (!iso) return ''; const d = new Date(iso); return isNaN(d) ? iso : d.toLocaleString(); }
function debounce(fn, ms) { let t; return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); }; }
function pref(key) { return B.prefsByKey[key]; }
function usesTls(s) { return s.protocol === 'ssl' || s.protocol === 'quic'; }
function deepCopy(o) { return JSON.parse(JSON.stringify(o)); }

// ---------------- dialogs ----------------

function dialog(title, body, buttons = [{ text: 'OK', primary: true }], size = '') {
  return new Promise(resolve => {
    $('#modal .dialog').classList.toggle('wide', size === 'wide');
    $('#modal-title').textContent = title;
    const b = $('#modal-body'); b.replaceChildren(...(Array.isArray(body) ? body : [body]));
    const foot = $('#modal-foot'); foot.replaceChildren();
    const close = v => { $('#modal').hidden = true; document.removeEventListener('keydown', esc); resolve(v); };
    const esc = e => { if (e.key === 'Escape') close(null); };
    document.addEventListener('keydown', esc);
    for (const btn of buttons) {
      const e = btn.href ? el('a', { class: 'button' + (btn.primary ? ' primary' : ''), href: btn.href, text: btn.text,
                                     ...(btn.newTab ? { target: '_blank', rel: 'noopener' } : { download: '' }) })
        : el('button', { type: 'button', class: btn.primary ? 'primary' : (btn.danger ? 'danger' : ''), text: btn.text });
      e.addEventListener('click', async ev => {
        if (btn.action) { const keep = await btn.action(ev); if (keep === false) return; }
        if (!btn.href || btn.close) close(btn.value === undefined ? btn.text : btn.value);
      });
      foot.append(e);
    }
    $('#modal').hidden = false;
    const first = b.querySelector('input,select') || foot.querySelector('.primary');
    if (first) first.focus();
  });
}
function errorList(errs) { return el('div', { class: 'errors' }, el('ul', {}, (errs || []).map(e => el('li', { text: e })))); }
function showErrors(title, e) { return dialog(title, errorList(e.errors || [e.message])); }
const confirmBox = (title, text, yes = 'Yes') => dialog(title, el('p', { text }), [{ text: yes, primary: true, value: true }, { text: 'Cancel', value: false }]);

// ---------------- state ----------------

function newServer(desc) {
  return { description: desc, host: '', port: 8089, protocol: 'ssl', auth: 'cert', ca: null, caPassword: '', client: null,
    clientPassword: '', username: '', enrollPassword: '' };
}
function newConfig() {
  return { packageName: '', deleteAfterImport: true, showConnectionWidget: true, servers: [], files: [], settings: [], batch: [] };
}
function getSetting(key) { return cfg.settings.find(s => s.key === key) || null; }
function ensureSetting(key) {
  let s = getSetting(key);
  if (!s) { s = { key, value: null, javaClass: '', lock: false, hide: false }; cfg.settings.push(s); }
  return s;
}
function prune() { cfg.settings = cfg.settings.filter(s => s.value !== null || s.lock || s.hide); }

function stripPasswords(c) {
  const m = B.takPassword, x = deepCopy(c);
  for (const s of x.servers) for (const k of ['caPassword', 'clientPassword', 'enrollPassword']) if (s[k] !== m) s[k] = '';
  for (const r of x.batch) if (r.password !== m) r.password = '';
  return x;
}
// "Your last entries come back when you restart. Passwords are never saved."
const remember = debounce(() => { try { localStorage.setItem(LAST_KEY, JSON.stringify(stripPasswords(cfg))); } catch (_) {} }, 400);
function changed() { remember(); previewDirty = true; }

function loadConfig(c) {
  cfg = Object.assign(newConfig(), deepCopy(c || {}));
  quickOn = false; accessRef = null;
  editing = cfg.servers.length ? 0 : -1;
  edKey = null;
  batchPool = [];
  loading = true;
  $('#pkg-name').value = cfg.packageName;
  $('#pkg-delete').checked = cfg.deleteAfterImport;
  $('#pkg-widget').checked = cfg.showConnectionWidget;
  loading = false;
  refreshServers(); refreshFiles(); loadQuick(); refreshAll(); refreshBatch(); refreshQrList();
  previewDirty = true;
  if (currentTab === 'preview') refreshPreview();
  changed();
}

// ---------------- tabs ----------------

let currentTab = 'servers';
let previewDirty = true;
function showTab(name) {
  currentTab = name;
  for (const b of $$('#tabs button')) b.classList.toggle('active', b.dataset.tab === name);
  for (const t of $$('.tab')) t.hidden = t.id !== 'tab-' + name;
  if (name === 'preview' && previewDirty) refreshPreview();
  if (name === 'qr') refreshQr();
  if (name === 'packages') refreshPackages();
  if (name === 'users') refreshTakUsers(false);
  if (name === 'onboard') loadOnboard();
  if (name === 'incidents') refreshIncidents();
  if (name === 'settings') { refreshSettingsTab(); refreshAdmins(); showRestartState(); refreshLog(); }
  if (name === 'all') refreshAll();
  if (name === 'quick') loadQuick();
}

// ---------------- file pickers (CA / client certificate) ----------------

async function loadTakCerts(force) {
  if (!B.tak.available) return { truststores: [], clientCerts: [] };
  if (!takCerts || force) takCerts = await api('GET', '/api/tak/certs');
  return takCerts;
}

function filePicker(host, item, onPick, which) {
  host.replaceChildren();
  const name = el('span', { class: 'fname' + (item ? '' : ' none'), text: item ? item.name + (item.ref.startsWith('tak:') ? '  (TAK Server)' : '') : '(none)' });
  const input = el('input', { type: 'file', accept: '.p12,.pfx', hidden: true });
  input.addEventListener('change', async () => {
    if (!input.files.length) return;
    name.textContent = 'Uploading...';
    try { const [up] = await upload('/api/files', [input.files[0]]); onPick({ ref: up.ref, name: up.name }); }
    catch (e) { showErrors('Upload failed', e); onPick(item); }
  });
  host.append(name, input, el('button', { type: 'button', text: 'Upload .p12...', onclick: () => input.click() }));
  if (B.tak.available) {
    const sel = el('select', {}, el('option', { value: '', text: 'From TAK Server...' }));
    sel.addEventListener('focus', async () => {
      if (sel.options.length > 1) return;
      const c = await loadTakCerts();
      const list = which === 'ca' ? c.truststores : c.clientCerts;
      if (!list.length) sel.append(el('option', { value: '', text: '(none found)', disabled: true }));
      for (const x of list) sel.append(el('option', { value: x.ref, text: x.name }));
    });
    sel.addEventListener('change', () => { if (sel.value) onPick({ ref: sel.value, name: sel.value.slice(4) }); });
    host.append(sel);
  }
  if (item) host.append(el('button', { type: 'button', class: 'small', text: 'Clear', onclick: () => onPick(null) }));
}

function passwordBox(host, value, item, onChange) {
  host.replaceChildren();
  const isTak = value === B.takPassword;
  const input = el('input', { type: 'password', autocomplete: 'new-password', value: isTak ? '' : value, disabled: isTak, placeholder: isTak ? '(TAK Server certificate password)' : '' });
  input.addEventListener('input', () => onChange(input.value));
  const show = el('label', { class: 'check' }, el('input', { type: 'checkbox', onchange: e => { input.type = e.target.checked ? 'text' : 'password'; } }), 'Show');
  host.append(input, show);
  if (B.tak.available && B.tak.passwordSet) {
    const cb = el('input', { type: 'checkbox', checked: isTak });
    cb.addEventListener('change', () => {
      input.disabled = cb.checked; input.value = '';
      input.placeholder = cb.checked ? '(TAK Server certificate password)' : '';
      onChange(cb.checked ? B.takPassword : '');
    });
    host.append(el('label', { class: 'check', title: 'The password stays on the server and is filled in when the package is built.' }, cb, 'Use the TAK Server certificate password'));
  }
}

const checkCache = new Map();
async function certStatus(host, item, pw) {
  host.textContent = ''; host.className = 'tls status' + (host.classList.contains('cert') ? ' cert' : '');
  if (!item) return;
  const key = item.ref + '\n' + pw;
  let r = checkCache.get(key);
  if (!r) {
    host.textContent = 'Checking...';
    try { r = await api('POST', '/api/check', { ref: item.ref, password: pw }); checkCache.set(key, r); }
    catch (e) { host.textContent = e.message; return; }
  }
  host.textContent = r.summary;
  host.classList.add(r.password === 'wrong' ? 'bad' : r.problem ? 'warn' : r.password === 'ok' ? 'good' : 'x');
}
const certStatusLater = debounce(() => updateCertStatus(), 350);

// ---------------- Servers ----------------

function serverLabel(s) {
  return (s.description.trim() || '(no name)') + '  -  ' + (s.host.trim() || '?') + ':' + s.port + ' ' + s.protocol;
}

function refreshServers() {
  const list = $('#sv-list');
  list.replaceChildren(...cfg.servers.map((s, i) => el('option', { value: i, text: serverLabel(s) })));
  if (editing >= cfg.servers.length) editing = cfg.servers.length - 1;
  if (editing >= 0) list.selectedIndex = editing;
  showServer();
  refreshQrList();
}

function showServer() {
  const has = editing >= 0 && editing < cfg.servers.length;
  $('#sv-form').hidden = !has;
  $('#sv-empty').hidden = has;
  for (const id of ['sv-copy', 'sv-remove', 'sv-up', 'sv-down']) $('#' + id).disabled = !has;
  if (!has) { $('#sv-access').hidden = true; accessRef = null; return; }
  const s = cfg.servers[editing];
  loading = true;
  $('#sv-desc').value = s.description;
  $('#sv-host').value = s.host;
  $('#sv-port').value = s.port;
  $('#sv-proto').value = s.protocol;
  $('#sv-auth-cert').checked = s.auth !== 'enroll';
  $('#sv-auth-enroll').checked = s.auth === 'enroll';
  $('#sv-user').value = s.username;
  $('#sv-enroll-pw').value = s.enrollPassword;
  loading = false;
  filePicker($('#sv-ca'), s.ca, it => { s.ca = it; serverChanged(true); }, 'ca');
  filePicker($('#sv-client'), s.client, it => { s.client = it; serverChanged(true); }, 'client');
  passwordBox($('#sv-ca-pwbox'), s.caPassword, s.ca, v => { s.caPassword = v; serverChanged(); certStatusLater(); });
  passwordBox($('#sv-client-pwbox'), s.clientPassword, s.client, v => { s.clientPassword = v; serverChanged(); certStatusLater(); });
  accessRef = null;   // a different server (or a fresh editor): always redraw the access section
  updateAuthRows();
  updateCertStatus();
}

function updateAuthRows() {
  const s = cfg.servers[editing];
  if (!s) return;
  const tls = usesTls(s), enroll = s.auth === 'enroll';
  for (const e of $$('#sv-form .tls')) {
    let show = tls;
    if (e.classList.contains('cert')) show = show && !enroll;
    if (e.classList.contains('enroll')) show = show && enroll;
    e.hidden = !show;
  }
  showAccess();
}

function updateCertStatus() {
  const s = cfg.servers[editing];
  if (!s) return;
  certStatus($('#sv-ca-status'), s.ca, s.caPassword);
  certStatus($('#sv-client-status'), s.client, s.clientPassword);
}

function serverChanged(rebuild) {
  const s = cfg.servers[editing];
  if (s) {
    const opt = $('#sv-list').options[editing];
    if (opt) opt.textContent = serverLabel(s);
  }
  changed();
  if (rebuild) showServer();
  refreshQrList();
}

function bindServerForm() {
  $('#sv-list').addEventListener('change', e => { editing = e.target.selectedIndex; showServer(); });
  const s = () => cfg.servers[editing];
  $('#sv-desc').addEventListener('input', e => { if (!loading) { s().description = e.target.value; serverChanged(); } });
  $('#sv-host').addEventListener('input', e => { if (!loading) { s().host = e.target.value; serverChanged(); } });
  $('#sv-port').addEventListener('input', e => { if (!loading) { s().port = parseInt(e.target.value, 10) || 0; serverChanged(); } });
  $('#sv-proto').addEventListener('change', e => {
    const x = s(); const p = x.port;
    x.protocol = e.target.value;
    // follow the usual port when the user hasn't picked their own
    if (p === 8089 || p === 8087 || p === 8090) { x.port = B.protocols[x.protocol]; $('#sv-port').value = x.port; }
    x.auth = usesTls(x) ? (x.auth === 'none' ? 'cert' : x.auth) : 'none';
    updateAuthRows(); serverChanged();
  });
  for (const r of $$('input[name=sv-auth]')) r.addEventListener('change', e => { s().auth = e.target.value; updateAuthRows(); serverChanged(); });
  $('#sv-user').addEventListener('input', e => { s().username = e.target.value; changed(); });
  $('#sv-enroll-pw').addEventListener('input', e => { s().enrollPassword = e.target.value; changed(); });

  $('#sv-add').addEventListener('click', () => {
    const s = newServer(cfg.servers.length === 0 ? 'TAK Server' : 'TAK Server ' + (cfg.servers.length + 1));
    if (cfg.servers.length) {
      // new servers usually share the first one's certificates
      const f = cfg.servers[0];
      Object.assign(s, { ca: f.ca, caPassword: f.caPassword, client: f.client, clientPassword: f.clientPassword, auth: f.auth === 'none' ? 'cert' : f.auth });
    }
    cfg.servers.push(s); editing = cfg.servers.length - 1; refreshServers(); changed();
    $('#sv-desc').focus(); $('#sv-desc').select();
  });
  $('#sv-copy').addEventListener('click', () => {
    const c = deepCopy(cfg.servers[editing]); c.description += ' (copy)';
    cfg.servers.push(c); editing = cfg.servers.length - 1; refreshServers(); changed();
  });
  $('#sv-remove').addEventListener('click', () => { cfg.servers.splice(editing, 1); refreshServers(); changed(); });
  const move = d => {
    const i = editing, j = i + d;
    if (j < 0 || j >= cfg.servers.length) return;
    [cfg.servers[i], cfg.servers[j]] = [cfg.servers[j], cfg.servers[i]];
    editing = j; refreshServers(); changed();
  };
  $('#sv-up').addEventListener('click', () => move(-1));
  $('#sv-down').addEventListener('click', () => move(1));
  $('#sv-add-tak').addEventListener('click', addTakServer);
}

async function addTakServer() {
  const t = B.tak;
  const c = await loadTakCerts();
  const ts = c.truststores[0] || null;
  const s = newServer(t.name || 'TAK Server');
  s.host = t.host || '';
  s.port = t.ports.ssl || 8089;
  s.ca = ts ? { ref: ts.ref, name: ts.name } : null;
  s.caPassword = t.passwordSet ? B.takPassword : '';
  s.clientPassword = t.passwordSet ? B.takPassword : '';
  cfg.servers.push(s); editing = cfg.servers.length - 1; refreshServers(); changed();
  if (c.truststores.length > 1)
    dialog('Trust store', el('p', { text: 'This TAK Server has ' + c.truststores.length + ' trust stores. ' + ts.name + ' was picked; change it under "CA trust store" if the users\' certificates come from another CA.' }));
}

// ---------------- TAK Server access (groups and role) of a server certificate ----------------

let accessRef = null;
// The "TAK Server access" section is always on the Servers tab: groups and role of the picked
// certificate, or how to get there, plus "Create certificate...".
async function showAccess() {
  const box = $('#sv-access'), s = cfg.servers[editing];
  if (!s) { box.hidden = true; return; }
  box.hidden = false;
  const ref = usesTls(s) && s.auth === 'cert' && s.client && s.client.ref.startsWith('tak:') ? s.client.ref : null;
  const key = editing + '|' + (ref || '') + '|' + s.protocol + '|' + s.auth + '|' + (s.client ? s.client.ref : '');
  if (key === accessRef) return;
  accessRef = key;
  $('#ac-title').textContent = 'TAK Server access (groups and role)';
  const body = $('#ac-body');
  const create = createCertButton();
  if (!usesTls(s)) { body.replaceChildren(el('p', { class: 'note', text: 'Groups and role belong to a user\'s certificate; this connection uses no TLS.' })); return; }
  if (s.auth === 'enroll') { body.replaceChildren(el('p', { class: 'note', text: 'This connection uses certificate enrollment: TAK Server gives the user the groups of their account. Switch Sign-in to "Client certificate" to pick or create a certificate here.' })); return; }
  if (!B.access) { body.replaceChildren(el('p', { class: 'note', text: 'Changing a certificate\'s groups and role is not available: ' + B.accessReason }), create); return; }
  if (!ref) {
    body.replaceChildren(el('p', { class: 'note', text: s.client ? 'This certificate was uploaded. To see and change groups and role, pick the person\'s certificate with "From TAK Server..." above, or create a new one.' : 'Pick the person\'s certificate with "From TAK Server..." above to see and change its groups and role, or create a new certificate.' }), create);
    return;
  }
  body.replaceChildren(el('span', { class: 'muted', text: 'Reading...' }));
  let st;
  try { st = await api('GET', '/api/access?ref=' + encodeURIComponent(ref)); }
  catch (e) { if (accessRef === key) body.replaceChildren(el('span', { class: 'bad-text', text: e.message }), create); return; }
  if (accessRef === key) { renderAccess(ref, st); body.append(createCertButton()); }
}

function createCertButton() {
  if (!B.certCreate) return el('p', { class: 'muted', text: 'Create certificate: not available (' + B.certCreateReason + ')' });
  return el('div', { class: 'btnrow' }, el('button', { type: 'button', text: 'Create certificate...', onclick: createCertDialog }),
    el('span', { class: 'muted', text: 'A new user certificate signed by this TAK Server (like makeCert.sh client).' }));
}

// ---------------- choosing groups with their direction (read = out, write = in) ----------------

const DIR_OPTS = [['', '-'], ['both', 'Read + write (in + out)'], ['out', 'Read only (out)'], ['in', 'Write only (in)']];
const DIR_SHORT = { both: 'read + write', out: 'read only (out)', in: 'write only (in)' };

// channels: names; dirs: {name: 'both'|'in'|'out'} the user has now; variants: {name: [directions that
// exist as Authentik groups]} or null (TAK's user file: every direction is possible).
function groupPicker(channels, dirs, variants, allowNew) {
  dirs = dirs || {};
  const names = [...new Set([...channels, ...Object.keys(dirs)])].sort((a, b) => a.localeCompare(b));
  const box = el('div', { class: 'grouppick' });
  const filter = el('input', { type: 'search', class: 'w160', placeholder: 'Filter groups' });
  const add = (n, d) => {
    const sel = el('select', { 'data-group': n }, DIR_OPTS.map(([v, t]) => {
      const missing = variants && v && !(variants[n] || []).includes(v) && !(v === 'both' && (variants[n] || []).includes('in') && (variants[n] || []).includes('out'));
      return el('option', { value: v, text: t + (missing ? ' (new)' : '') });
    }));
    sel.value = d || '';
    const row = el('label', { class: 'gp-row' + (d ? ' on' : '') }, el('span', { text: n }), sel);
    sel.addEventListener('change', () => row.classList.toggle('on', !!sel.value));
    box.append(row);
  };
  names.forEach(n => add(n, dirs[n]));
  filter.addEventListener('input', () => {
    const q = filter.value.trim().toLowerCase();
    $$('.gp-row', box).forEach(r => { r.hidden = q && !r.textContent.toLowerCase().includes(q); });
  });
  const parts = [el('div', { class: 'btnrow' }, el('b', { text: 'Groups (channels)' }), filter,
    el('span', { class: 'muted', text: 'Read = TAK Server sends the group\'s data to the user (out). Write = the user sends data into the group (in).' })), box];
  if (!names.length) parts.push(el('div', { class: 'muted', text: 'No groups found.' }));
  if (allowNew) {
    const nn = el('input', { type: 'text', class: 'w200', placeholder: 'New group name', maxlength: 100 });
    const msg = el('span', { class: 'status' });
    const make = () => {
      let v = nn.value.trim().replace(/\s+/g, ' ');
      if (variants) v = v.replace(/^tak_/i, '').replace(/_(READ|WRITE)$/i, '');   // Authentik: the channel name only
      msg.className = 'status bad';
      if (!v) return;
      if (/[<>&"\u0000-\u001f]/.test(v)) { msg.textContent = 'A group name cannot hold < > & or ".'; return; }
      const have = $$('select', box).find(x => x.dataset.group.toLowerCase() === v.toLowerCase());
      if (have) { msg.textContent = v + ' is already in the list.'; have.focus(); return; }
      add(v, 'both'); box.lastChild.classList.add('on'); box.lastChild.scrollIntoView({ block: 'nearest' });
      msg.className = 'status good';
      msg.textContent = variants ? 'Made in Authentik (tak_' + v + ', or its _READ / _WRITE group) when you save.' : 'Added to TAK Server when you save.';
      nn.value = '';
    };
    nn.addEventListener('keydown', e => { if (e.key === 'Enter') { e.preventDefault(); make(); } });
    parts.push(el('div', { class: 'btnrow' }, nn, el('button', { type: 'button', class: 'small', text: 'Create group', onclick: make }), msg));
  }
  const value = () => Object.fromEntries($$('select', box).filter(x => x.value).map(x => [x.dataset.group, x.value]));
  const changes = () => {
    const now = value(), lines = [];
    for (const [g, d] of Object.entries(now)) if (dirs[g] !== d) lines.push((dirs[g] ? 'Change ' : 'Add to ') + g + ': ' + DIR_SHORT[d]);
    for (const g of Object.keys(dirs)) if (!now[g]) lines.push('Remove from ' + g);
    return lines;
  };
  return { parts, value, changes };
}

// ---------------- certificate lifetime and incident fields ----------------

function lifetimeSelect(days) {
  const label = d => d === 7 ? '7 days' : d === 30 ? '30 days' : d === 90 ? '90 days' : d === 365 ? '1 year' : d === 730 ? '2 years' : d + ' days';
  return el('select', { class: 'lifetime' }, (B.lifetimes || [7, 30, 90, 365, 730]).map(d => el('option', { value: d, text: label(d), selected: d === (days || B.defaultDays || 730) })));
}
function incidentInput(v) {
  const i = el('input', { type: 'text', class: 'w200', placeholder: '(optional, e.g. Flood Dec 2026)', maxlength: 80, list: 'incident-list' });
  i.value = v || lastIncident || '';
  return i;
}
let lastIncident = '';

async function createCertDialog() {
  const name = el('input', { type: 'text', class: 'w200', placeholder: 'e.g. ALPHA-1', autocomplete: 'off' });
  let ch = { channels: [], variants: null };
  if (B.access) { try { ch = await api('GET', '/api/access/channels'); } catch (_) {} }
  const gp = groupPicker(ch.channels || [], {}, ch.mode === 'authentik' ? ch.variants : null, true);
  const device = el('input', { type: 'text', class: 'w160', placeholder: '(optional, e.g. firestick)', autocomplete: 'off', maxlength: 32 });
  const life = lifetimeSelect(), inc = incidentInput();
  const parts = [el('div', { class: 'grid2 small' }, el('label', { text: 'User name (CN):' }), name, el('label', { text: 'Device name:' }), device,
      el('label', { text: 'Good for:' }), life, el('label', { text: 'Incident:' }), inc),
    el('p', { class: 'muted', text: 'With a device name the file is <user>-<device>.p12, so one user can have several certificate files (Fire Stick, drone controller...); the certificate still says the user name, so it gets that user\'s groups.' }),
    el('p', { class: 'note', text: 'Signed by this TAK Server\'s CA and saved in its certificate folder with the TAK certificate password, the same as makeCert.sh client.' + (B.access === 'authentik' ? ' An Authentik user with the same name (certificate only, no password) is made too, so TAK Server gives it the groups below.' : '') })];
  let rAdmin = null;
  if (B.access) {
    parts.push(...gp.parts);
    const rUser = el('input', { type: 'radio', name: 'cc-role', checked: true }); rAdmin = el('input', { type: 'radio', name: 'cc-role' });
    parts.push(el('div', {}, el('b', { text: 'Role' })), el('div', { class: 'row' }, el('label', { class: 'radio' }, rUser, 'User'), el('label', { class: 'radio' }, rAdmin, 'TAK Server admin')));
  }
  const status = el('div', { class: 'status' }); parts.push(status);
  await dialog('Create certificate', parts, [{ text: 'Create', primary: true, action: async ev => {
    ev.target.disabled = true; status.className = 'status'; status.textContent = 'Creating...';
    try {
      const r = await api('POST', '/api/certs', { name: name.value.trim(), device: device.value.trim(), dirs: gp.value(), admin: !!(rAdmin && rAdmin.checked), days: +life.value, incident: (lastIncident = inc.value.trim()) });
      const s = cfg.servers[editing];
      if (s) { s.auth = 'cert'; s.client = { ref: r.ref, name: r.name }; s.clientPassword = B.tak.passwordSet ? B.takPassword : ''; }
      takCerts = null; loadTakCerts(true).then(refreshBatch).catch(() => {});
      accessRef = null; changed(); showServer();
      $('#modal').hidden = true;
      dialog('Certificate created', [el('p', { text: r.name + ' was created on the TAK Server and picked as this connection\'s client certificate.' }),
        el('p', { class: 'muted', text: r.check.summary }), ...(r.notes || []).map(n => el('p', { text: n }))]);
    } catch (e) { ev.target.disabled = false; status.className = 'status bad'; status.textContent = e.message; }
    return false;
  } }, { text: 'Cancel' }]);
}

function renderAccess(ref, st) {
  const body = $('#ac-body');
  const where = st.mode === 'authentik' ? "Authentik groups (tak_...), read by TAK Server over LDAP" : "TAK Server's user file (UserAuthenticationFile.xml)";
  $('#ac-title').textContent = 'TAK Server access for ' + st.cn;
  if (st.protected) { body.replaceChildren(el('p', { class: 'note', text: st.cn + ' is an account infra-TAK or Authentik manages. Change it in Authentik.' })); return; }
  if (st.mode === 'authentik' && !st.user) {
    body.replaceChildren(el('p', { class: 'note', text: 'There is no Authentik user named ' + st.cn + ', so TAK Server gives this certificate no groups.' }),
      el('div', { class: 'btnrow' }, el('button', { type: 'button', class: 'primary', text: 'Add to Authentik...', onclick: async () => {
        if (await userAccessDialog(st.cn, { groups: [], admin: false }, true)) { accessRef = null; takUsers = null; showAccess(); }
      } })));
    return;
  }
  const gp = groupPicker(st.mode === 'authentik' ? (st.bases || []) : st.channels, st.dirs || {}, st.mode === 'authentik' ? st.variants : null, true);
  const parts = [];
  if (st.fileGroups) parts.push(el('div', { class: 'errors', text: st.cn + ' is also in TAK Server\'s user file, with other groups: ' + groupText(st.fileGroups, st.fileDirs) + '. TAK Server and CloudTAK keep re-checking a user like that; give it the same groups in both, or take it out of the file.' }));
  if (st.mode === 'file' && st.authentik) parts.push(el('div', { class: 'muted', text: st.cn + ' is not in Authentik, so TAK Server takes its groups from its own user file, as makeCert.sh and UserManager certmod set them.' }));
  parts.push(el('div', { class: 'muted', text: 'Kept in ' + where + '.' + (st.mode === 'file' && !st.user ? ' This certificate has no entry yet; saving adds one.' : '') }), ...gp.parts);
  const rUser = el('input', { type: 'radio', name: 'ac-role', checked: !st.admin }), rAdmin = el('input', { type: 'radio', name: 'ac-role', checked: st.admin });
  parts.push(el('div', {}, el('b', { text: 'Role' })), el('div', { class: 'row' },
    el('label', { class: 'radio' }, rUser, 'User'), el('label', { class: 'radio' }, rAdmin, 'TAK Server admin')));
  const status = el('span', { class: 'status' });
  parts.push(el('div', { class: 'btnrow' }, el('button', { type: 'button', class: 'primary', text: 'Save access', onclick: async () => {
    const lines = gp.changes();
    const roleChange = rAdmin.checked !== st.admin;
    if (!lines.length && !roleChange) { status.className = 'status'; status.textContent = 'Nothing changed.'; return; }
    if (roleChange) lines.push(rAdmin.checked ? 'Make TAK Server admin' : 'Remove TAK Server admin');
    const ok = await dialog('Change TAK Server access', [el('p', { text: 'This changes ' + st.cn + ' on the TAK Server right away (' + where + '):' }),
      el('ul', {}, lines.map(l => el('li', { text: l })))], [{ text: 'Change', primary: true, value: true }, { text: 'Cancel', value: false }]);
    if (!ok) return;
    try {
      const r = await api('POST', '/api/access', { ref, dirs: gp.value(), admin: rAdmin.checked });
      renderAccess(ref, r);
      const st2 = $('#ac-body .status');
      st2.className = 'status good';
      st2.textContent = 'Saved. ' + (r.liveRefreshed ? 'TAK Server updated the live connections.' : 'Takes effect when the device reconnects.');
    } catch (e) { status.className = 'status bad'; status.textContent = e.message; }
  } }), status));
  body.replaceChildren(...parts);
}

// ---------------- groups and role of a TAK user (shared by the TAK Users tab and the Servers tab) ----------------

const DIR_LABEL = { in: 'write only', out: 'read only' };
function groupText(groups, dirs) {
  return (groups || []).map(g => {
    if (dirs && DIR_LABEL[dirs[g]]) return g + ' (' + DIR_LABEL[dirs[g]] + ')';
    const m = /^(.+)_(READ|WRITE)$/i.exec(g);   // TAK Portal's one-way groups
    return m ? m[1] + ' (' + (m[2].toUpperCase() === 'READ' ? 'read only' : 'write only') + ')' : g;
  }).join(', ');
}

async function userAccessDialog(name, cur, addToAuthentik) {
  // where = 'authentik' or 'file' (TAK Server's UserAuthenticationFile.xml)
  const where = addToAuthentik ? 'authentik' : (cur.where || (B.access === 'file' ? 'file' : 'authentik'));
  let ch = { channels: [], variants: null };
  try { ch = await api('GET', '/api/access/channels' + (where === 'file' ? '?for=file' : '')); } catch (_) {}
  const variants = where === 'authentik' ? (ch.variants || {}) : null;
  let dirs = { ...(cur.dirs || {}) }, unmapped = [];
  if (addToAuthentik) {   // the user's groups in TAK's file, as Authentik channels
    dirs = {};
    const lower = Object.fromEntries((ch.channels || []).map(c => [c.toLowerCase(), c]));
    for (const [g, d] of Object.entries(cur.fileDirs || cur.dirs || {})) {
      const c = lower[g.toLowerCase()];
      if (c) dirs[c] = d; else unmapped.push(g);
    }
  }
  const gp = groupPicker(ch.channels || [], dirs, variants, true);
  const admin0 = addToAuthentik ? !!(cur.fileAdmin ?? cur.admin) : !!cur.admin;
  const rUser = el('input', { type: 'radio', name: 'ua-role', checked: !admin0 }), rAdmin = el('input', { type: 'radio', name: 'ua-role', checked: admin0 });
  const parts = [];
  let clearFile = null;
  if (addToAuthentik) {
    parts.push(el('p', { text: 'Adds ' + name + ' to Authentik as a certificate-only user (no password, cannot sign in to web pages), so TAK Server gives this certificate the groups below.' }));
    if (cur.inFile) {
      parts.push(el('p', { class: 'muted', text: 'The groups set below are the ones ' + name + ' has in TAK Server\'s user file now, with the same read / write.' }));
      clearFile = el('input', { type: 'checkbox', checked: true });
      parts.push(el('label', { class: 'check' }, clearFile, 'Take ' + name + ' out of TAK Server\'s user file (recommended: a user with different groups in Authentik and in the file makes TAK Server and CloudTAK re-check that user over and over)'));
    }
    if (unmapped.length) parts.push(el('div', { class: 'errors', text: 'Not in Authentik yet: ' + unmapped.join(', ') + '. Make these groups (tak_ prefix) in Authentik or TAK Portal first, or pick them again afterward.' }));
  } else if (where === 'file' && B.access === 'authentik') {
    parts.push(el('p', { class: 'muted', text: name + ' is not in Authentik, so TAK Server takes its groups from its own user file (UserAuthenticationFile.xml), as makeCert.sh and UserManager certmod set them. Changes are made there.' }));
  }
  if (where === 'authentik') parts.push(el('p', { class: 'muted', text: 'In Authentik, read only and write only are TAK Portal\'s tak_<group>_READ and tak_<group>_WRITE groups; one that does not exist yet (marked "(new)") is made when you save.' }));
  parts.push(...gp.parts);
  parts.push(el('div', {}, el('b', { text: 'Role' })), el('div', { class: 'row' }, el('label', { class: 'radio' }, rUser, 'User'), el('label', { class: 'radio' }, rAdmin, 'TAK Server admin')));
  const status = el('div', { class: 'status' }); parts.push(status);
  let done = false;
  await dialog((addToAuthentik ? 'Add to Authentik: ' : 'Groups and role: ') + name, parts, [{ text: addToAuthentik ? 'Add to Authentik' : 'Save', primary: true, action: async ev => {
    ev.target.disabled = true; status.className = 'status'; status.textContent = 'Saving...';
    try {
      const r = addToAuthentik ? await api('POST', '/api/takusers/authentik', { name, dirs: gp.value(), admin: rAdmin.checked, clearFile: !!(clearFile && clearFile.checked) })
                               : await api('POST', '/api/takusers/access', { name, dirs: gp.value(), admin: rAdmin.checked });
      done = true;
      status.className = 'status good';
      status.textContent = 'Saved. ' + (r.liveRefreshed ? 'TAK Server updated the live connections.' : 'Takes effect when the device reconnects.');
      ev.target.textContent = 'Saved';
    } catch (e) { ev.target.disabled = false; status.className = 'status bad'; status.textContent = e.message; }
    return false;
  } }, { text: 'Close' }]);
  return done;
}

// ---------------- TAK Users tab ----------------

let takUsers = null, revokeInfo = null, revokePoll = null;
const EXPIRY_DAYS = 60;

function renderExpiry() {
  const bar = $('#tu-expiry'), d = takUsers;
  const soon = [];
  for (const u of d.users) for (const f of u.certFiles || []) if (f.days != null && f.days <= EXPIRY_DAYS && !u.protected) soon.push({ f, u });
  soon.sort((a, b) => a.f.days - b.f.days);
  const parts = [];
  if (d.ca && d.ca.days <= 180) parts.push(el('div', { class: d.ca.days <= 30 ? 'bad' : 'warn-text' },
    el('b', { text: 'TAK Server\'s CA ' + d.ca.name + (d.ca.days < 0 ? ' has expired' : ' expires in ' + d.ca.days + ' days') + ' (' + d.ca.expires + '). ' }),
    'Every certificate it signed stops working then; renew the CA in infra-TAK (or with makeCert.sh) ahead of time.'));
  if (soon.length) parts.push(el('div', {}, el('b', { text: soon.length + ' certificate file' + (soon.length === 1 ? '' : 's') + ' expire' + (soon.length === 1 ? 's' : '') + ' within ' + EXPIRY_DAYS + ' days: ' }),
    ...soon.map(({ f, u }, i) => el('span', {}, i ? ', ' : '', f.name + ' (' + (f.days < 0 ? 'expired' : f.days + ' d') + ') ',
      revokeInfo && revokeInfo.available ? el('button', { type: 'button', class: 'link', text: 'Renew', onclick: () => renewDialog(f, u) }) : ''))));
  bar.hidden = !parts.length;
  bar.replaceChildren(...parts);
}

async function renewDialog(f, u) {
  let used = [], others = 0;
  try { const r = await api('GET', '/api/certs/usage?ref=' + encodeURIComponent(f.ref)); used = r.packages; others = r.others || 0; } catch (_) {}
  const upd = el('input', { type: 'checkbox', checked: true }), rev = el('input', { type: 'checkbox' });
  const status = el('div', { class: 'status' });
  let done = null;
  await dialog('Renew ' + f.name, [
    el('p', { text: 'Makes a new ' + f.name + ' for ' + u.name + ' (same name, same groups) signed by TAK Server\'s CA. The old file moves to files/renewed and keeps working until it expires, unless you revoke it.' }),
    used.length || others ? el('label', { class: 'check' }, upd, 'Put the new certificate in the kept packages that hold the old one: ' +
      [used.map(p => p.name).join(', '), others ? others + ' of other admins' : ''].filter(Boolean).join('; '))
      : el('p', { class: 'muted', text: 'No kept package holds this certificate.' }),
    el('label', { class: 'check' }, rev, 'Revoke the old certificate (takes effect with "Apply revocations"; devices with the old package must get the new one first)'),
    status],
    [{ text: 'Renew', primary: true, action: async ev => {
      ev.target.disabled = true; status.className = 'status'; status.textContent = 'Renewing...';
      try { done = await api('POST', '/api/certs/renew', { ref: f.ref, updatePackages: upd.checked, revokeOld: rev.checked }); }
      catch (e) { ev.target.disabled = false; status.className = 'status bad'; status.textContent = e.message; return false; }
    } }, { text: 'Cancel' }]);
  if (!done) return;
  takCerts = null; refreshTakUsers(true); loadTakCerts(true).then(refreshBatch).catch(() => {});
  dialog('Renewed', [el('p', { text: done.name + ' was renewed: ' + done.check.summary }), ...(done.notes || []).map(n => el('p', { text: n })),
    done.updated.length ? el('p', { text: 'Updated packages: ' + done.updated.map(p => p.name + (p.wasPublished ? ' (publish it again: TAK Server still has the old copy)' : '')).join(', ') }) : '',
    done.updatedOthers ? el('p', { text: done.updatedOthers + ' package' + (done.updatedOthers === 1 ? '' : 's') + ' of other admins got the new certificate too.' }) : '',
    el('p', { class: 'muted', text: 'Packages already handed out still hold the old certificate; send the updated ones (or a download link).' })]);
}

// ---------------- revoking certificate files ----------------

async function revokeDialog(f, u) {
  let used = [], others = 0;
  try { const r = await api('GET', '/api/certs/usage?ref=' + encodeURIComponent(f.ref)); used = r.packages; others = r.others || 0; } catch (_) {}
  const n = used.length + others;
  const ok = await dialog('Revoke ' + f.name, [
    n ? el('div', { class: 'errors' }, el('b', { text: n + ' kept package' + (n === 1 ? ' holds' : 's hold') + ' this certificate and stop working:' }),
      el('ul', {}, used.map(p => el('li', { text: p.name + ' (' + when(p.builtAt) + ')' })),
        others ? el('li', { text: others + ' package' + (others === 1 ? '' : 's') + ' of other admins' }) : '')) : el('p', { class: 'muted', text: 'No kept package holds this certificate.' }),
    el('p', { text: f.name + ' (' + u.name + ') goes on the revocation list of TAK Server\'s CA, and its files leave the certificate folder (they are kept in files/revoked).' + (u.inFile ? ' Its entry in TAK Server\'s user file is removed.' : '') }),
    el('p', { class: 'warn-text', text: 'TAK Server reads the revocation list when it starts: the device stays connected until you press "Apply revocations" (that restarts TAK Server; every device reconnects). Until then you can undo it.' }),
    el('p', { class: 'muted', text: 'Packages already built with this certificate (also ones handed out) stop working once it is applied.' })],
    [{ text: 'Revoke', primary: true, value: true }, { text: 'Cancel', value: false }]);
  if (!ok) return;
  try { revokeInfo = await api('POST', '/api/revoke', { ref: f.ref }); takCerts = null; refreshTakUsers(true); loadTakCerts(true).then(refreshBatch).catch(() => {}); }
  catch (e) { showErrors('Revoke ' + f.name, e); }
}

function fmtTime(t) { return t ? new Date(t * 1000).toLocaleString() : ''; }

function renderRevocations() {
  const bar = $('#tu-revoke'), box = $('#tu-revoked'), d = revokeInfo;
  if (!d) { bar.hidden = true; box.hidden = true; return; }
  const rs = d.restart || {}, st = rs.status || {};
  const busy = rs.requested || st.state === 'running';
  bar.hidden = !(d.pending.length || busy || st.state === 'failed');
  const parts = [];
  if (d.pending.length) parts.push(el('div', {}, el('b', { text: d.pending.length + ' certificate' + (d.pending.length === 1 ? '' : 's') + ' revoked, waiting for a TAK Server restart: ' }), d.pending.map(r => r.file).join(', ')));
  if (busy) parts.push(el('div', { class: 'status', text: 'TAK Server is restarting' + (st.message ? ': ' + st.message : '...') }));
  else if (st.state === 'failed') parts.push(el('div', { class: 'status bad', text: 'The last restart failed: ' + (st.message || '') }));
  if (d.pending.length && !busy) {
    if (rs.available) parts.push(el('div', { class: 'btnrow' }, el('button', { type: 'button', class: 'primary', text: 'Apply revocations (restart TAK Server)', onclick: async () => {
      const ok = await dialog('Apply revocations', [el('p', { text: 'TAK Server restarts now (about 1-2 minutes). Every device disconnects and reconnects; the revoked certificates cannot connect anymore.' })],
        [{ text: 'Restart TAK Server', primary: true, value: true }, { text: 'Cancel', value: false }]);
      if (!ok) return;
      try { revokeInfo = await api('POST', '/api/tak/restart', {}); renderRevocations(); }
      catch (e) { showErrors('Apply revocations', e); }
    } })));
    else parts.push(el('div', { class: 'muted', text: 'Restart TAK Server yourself to apply them (restarting it from here is not set up on this server).' }));
  }
  bar.replaceChildren(...parts);
  clearTimeout(revokePoll);
  if (busy) revokePoll = setTimeout(async () => { try { revokeInfo = await api('GET', '/api/revocations'); renderRevocations(); if (!(revokeInfo.restart.requested || (revokeInfo.restart.status || {}).state === 'running')) refreshTakUsers(true); } catch (_) {} }, 4000);
  box.hidden = !d.all.length;
  box.querySelector('summary').textContent = 'Revoked certificates (' + d.all.length + ')';
  $('#tu-revoked-body').replaceChildren(el('table', { class: 'list' },
    el('thead', {}, el('tr', {}, ['Certificate', 'User (CN)', 'Revoked', 'By', 'State', ''].map(h => el('th', { text: h })))),
    el('tbody', {}, d.all.map(r => el('tr', {},
      el('td', { text: r.file }), el('td', { text: r.cn }), el('td', { text: fmtTime(r.revokedAt) }), el('td', { text: r.by || '' }),
      el('td', { class: r.applied ? 'ok' : 'warn-text', text: r.applied ? 'applied ' + fmtTime(r.applied) : 'waiting for a restart' }),
      el('td', { class: 'num' }, r.applied ? '' : el('button', { type: 'button', class: 'small', text: 'Undo', onclick: async () => {
        try { revokeInfo = await api('POST', '/api/revoke/undo', { serial: r.serial }); takCerts = null; refreshTakUsers(true); loadTakCerts(true).then(refreshBatch).catch(() => {}); }
        catch (e) { showErrors('Undo', e); }
      } })))))));
}

async function refreshTakUsers(force) {
  const tb = $('#tu-table tbody'), empty = $('#tu-empty');
  if (!takUsers || force) {
    empty.hidden = false; empty.textContent = 'Loading...'; tb.replaceChildren();
    try { [takUsers, revokeInfo] = await Promise.all([api('GET', '/api/takusers'), api('GET', '/api/revocations').catch(() => null)]); }
    catch (e) { empty.textContent = e.message; return; }
    renderRevocations(); renderExpiry();
  }
  const d = takUsers;
  $('#tu-col-where').textContent = 'Groups kept in';
  $('#tu-missing').parentElement.hidden = d.mode !== 'authentik';
  $('#tu-notes').hidden = !(d.notes.length || !d.mode);
  $('#tu-notes').replaceChildren(...(d.mode ? d.notes : [d.reason, ...d.notes]).map(n => el('div', { text: n })));
  const q = $('#tu-search').value.trim().toLowerCase(), onlyMissing = $('#tu-missing').checked;
  const rows = d.users.filter(u => (!q || u.name.toLowerCase().includes(q) || (u.display || '').toLowerCase().includes(q) || u.groups.some(g => g.toLowerCase().includes(q)))
    && (!onlyMissing || (!u.inAuthentik && !u.protected)));
  tb.replaceChildren(...rows.map(u => {
    const known = u.inAuthentik || u.inFile;
    const files = u.certFiles || (u.certFile ? [{ ref: u.certFile, name: u.certFileName }] : []);
    const certCell = el('td', { class: 'muted' });
    const manage = revokeInfo && revokeInfo.available && !u.protected;
    files.forEach(f => certCell.append(el('div', { class: 'certline' }, f.name,
      f.days != null && f.days <= EXPIRY_DAYS ? el('span', { class: f.days < 0 ? 'bad' : 'warn-text', text: f.days < 0 ? ' expired' : ' expires in ' + f.days + ' day' + (f.days === 1 ? '' : 's') }) : '',
      el('button', { type: 'button', class: 'link small-link renew', text: 'Test', title: 'Sign in to TAK Server with this certificate and show its groups', onclick: () => testCert(f.ref, f.name) }),
      manage ? el('button', { type: 'button', class: 'link small-link renew', text: 'Renew', title: 'A new certificate file in its place, same name and groups', onclick: () => renewDialog(f, u) }) : '',
      manage ? el('button', { type: 'button', class: 'link small-link', text: 'Revoke', title: 'Revoke this certificate file', onclick: () => revokeDialog(f, u) }) : '')));
    if (u.issued) certCell.append(el('div', { text: (u.issuedCount > 1 ? u.issuedCount + ' issued, latest expires ' : 'issued, expires ') + u.issued }));
    if (!certCell.childNodes.length) certCell.textContent = '-';
    const acts = [];
    const edit = () => el('button', { type: 'button', class: 'small', text: 'Groups and role...', onclick: async () => { if (await userAccessDialog(u.name, u, false)) refreshTakUsers(true); } });
    if (u.protected) acts.push(el('span', { class: 'muted', text: 'system account' }));
    else {
      if (u.where) acts.push(edit());
      if (d.mode === 'authentik' && !u.inAuthentik) acts.push(' ', el('button', { type: 'button', class: 'small primary', text: 'Add to Authentik...', onclick: async () => { if (await userAccessDialog(u.name, u, true)) refreshTakUsers(true); } }));
    }
    if (!u.protected && (u.certFile || u.inAuthentik || u.inFile || u.issued)) acts.push(' ', el('button', { type: 'button', class: 'small', text: 'Use in package...', onclick: () => useUserInPackage(u) }));
    const whereText = u.inAuthentik ? (u.inFile ? 'Authentik + user file' : 'Authentik') : (u.inFile ? 'TAK user file' : (d.mode === 'authentik' ? 'Missing' : 'No entry'));
    const groupsCell = el('td', {}, known ? (groupText(u.groups, u.dirs) || '(none)') : '');
    if (u.conflict) groupsCell.append(el('div', { class: 'bad', text: 'The user file gives other groups: ' + groupText(u.fileGroups, u.fileDirs) }));
    if (u.live && u.live.length) groupsCell.append(el('div', { class: 'muted', text: 'Connected now (' + u.connected + '), TAK Server gives: ' + u.live.join(', ') }));
    return el('tr', {},
      el('td', {}, u.name, u.display && u.display !== u.name ? el('div', { class: 'muted', text: u.display }) : ''),
      groupsCell,
      el('td', { text: known ? (u.admin ? 'TAK Server admin' : 'User') : '' }),
      el('td', { class: known ? 'ok' : 'bad', text: whereText }),
      certCell,
      el('td', { class: 'num' }, ...acts));
  }));
  empty.hidden = rows.length > 0;
  empty.textContent = d.users.length ? 'No user matches.' : 'No users found.';
  $('#tu-count').textContent = rows.length + ' of ' + d.users.length + ' users' + (d.mode === 'authentik' ? ', ' + d.users.filter(u => !u.inAuthentik && !u.inFile).length + ' with no groups anywhere' : '');
}

// Putting a TAK user in the package: a certificate file the server already has for them, a new
// certificate file (with a device name when they have one already), or certificate enrollment. The
// certificates TAK Server issued through enrollment keep their private keys on the devices.
async function useUserInPackage(u) {
  if (!cfg.servers.length) { dialog('Use in package', el('p', { text: 'Add a server on the Servers tab first (for example "Add this TAK Server").' })); return; }
  const own = f => f.name.toLowerCase() === u.name.toLowerCase() + '.p12' ? 0 : 1;   // <user>.p12 first
  const files = (u.certFiles || (u.certFile ? [{ ref: u.certFile, name: u.certFileName, check: u.certCheck }] : []))
    .slice().sort((a, b) => own(a) - own(b) || a.name.localeCompare(b.name));
  const choices = [];
  const radio = (checked, disabled) => el('input', { type: 'radio', name: 'up-how', checked, disabled });
  const parts = [el('p', { text: 'Pick how this package connects as ' + u.name + ':' })];
  files.forEach((f, i) => {
    const r = radio(i === 0);
    choices.push({ r, kind: 'file', f });
    parts.push(el('label', { class: 'radio' }, r, el('b', { text: 'Certificate file ' + f.name }), f.check ? el('span', { class: 'muted', text: '  ' + f.check }) : ''));
  });
  const rMake = radio(!files.length && !(u.inAuthentik || u.issued) , !B.certCreate);
  const device = el('input', { type: 'text', class: 'w160', placeholder: files.length ? 'e.g. firestick' : '(optional)', maxlength: 32 });
  const life = lifetimeSelect();
  life.addEventListener('change', () => { if (B.certCreate) rMake.checked = true; });
  device.addEventListener('input', () => { if (B.certCreate) rMake.checked = true; });
  choices.push({ r: rMake, kind: 'make' });
  parts.push(el('label', { class: 'radio' }, rMake, el('b', { text: files.length ? 'Make another certificate file for ' + u.name : 'Make a certificate file for ' + u.name })),
    el('div', { class: 'muted', style: 'margin-left:24px' }, B.certCreate
      ? 'Made on the TAK Server like makeCert.sh client, for devices that cannot enroll (Fire Stick, drone controller...). The certificate says ' + u.name + ', so it gets ' + u.name + '\'s groups; nothing is changed. The file is named ' + u.name + '-<device>.p12 when you give a device name' + (files.length ? ' (needed here: ' + u.name + ' already has one).' : '.')
      : 'Not available: ' + B.certCreateReason),
    el('div', { class: 'row', style: 'margin-left:24px' }, el('span', { text: 'Device name: ' }), device, el('span', { text: '  Good for: ' }), life));
  const rEnroll = radio(!files.length && !!(u.inAuthentik || u.issued));
  const pw = el('input', { type: 'password', class: 'w200', autocomplete: 'new-password', placeholder: '(leave empty: ATAK asks)' });
  if (!rMake.checked && !files.length && !rEnroll.checked) rEnroll.checked = true;
  choices.push({ r: rEnroll, kind: 'enroll' });
  parts.push(el('label', { class: 'radio' }, rEnroll, el('b', { text: 'Certificate enrollment as ' + u.name })),
    el('div', { class: 'muted', style: 'margin-left:24px' }, 'The device asks TAK Server for its own certificate with ' + u.name + '\'s user name and password (accounts with a password, like TAK Portal users).'),
    el('div', { class: 'row', style: 'margin-left:24px' }, el('span', { text: 'Password: ' }), pw,
      el('span', { class: 'warn-text', text: ' a password typed here is stored in the package in plain text' })));
  pw.addEventListener('input', () => { rEnroll.checked = true; });
  const status = el('div', { class: 'status' }); parts.push(status);
  await dialog('Use in package: ' + u.name, parts, [{ text: 'Use in package', primary: true, action: async ev => {
    const s = cfg.servers[editing >= 0 ? editing : 0];
    const c = choices.find(x => x.r.checked);
    if (!c) return false;
    if (c.kind === 'file') {
      s.auth = 'cert'; s.client = { ref: c.f.ref, name: c.f.name }; s.clientPassword = B.tak.passwordSet ? B.takPassword : '';
    } else if (c.kind === 'enroll') {
      s.auth = 'enroll'; s.username = u.name; s.enrollPassword = pw.value;
    } else {
      ev.target.disabled = true; status.className = 'status'; status.textContent = 'Making the certificate...';
      try {
        const r = await api('POST', '/api/certs', { name: u.name, device: device.value.trim(), keepGroups: true, days: +life.value });
        s.auth = 'cert'; s.client = { ref: r.ref, name: r.name }; s.clientPassword = B.tak.passwordSet ? B.takPassword : '';
        takCerts = null; takUsers = null; loadTakCerts(true).then(refreshBatch).catch(() => {});
      } catch (e) { ev.target.disabled = false; status.className = 'status bad'; status.textContent = e.message; return false; }
    }
    accessRef = null; changed(); refreshServers(); showTab('servers');
  } }, { text: 'Cancel' }]);
}

// ---------------- restart TAK Server, activity log ----------------

let restartPoll = null;
async function showRestartState() {
  const msg = $('#tak-restart-msg'), btn = $('#tak-restart');
  let d;
  try { d = await api('GET', '/api/revocations'); } catch (_) { return; }
  revokeInfo = d;
  const rs = d.restart || {}, st = rs.status || {};
  btn.disabled = !rs.available;
  const busy = rs.requested || st.state === 'running';
  if (!rs.available) { msg.className = 'status'; msg.textContent = 'Not set up on this server (the installer adds it where TDCPC Web can make certificates).'; }
  else if (busy) { msg.className = 'status'; msg.textContent = 'Restarting: ' + (st.message || 'starting...'); }
  else if (st.state) { msg.className = 'status ' + (st.state === 'done' ? 'good' : 'bad'); msg.textContent = 'Last restart ' + fmtTime(st.at) + ': ' + (st.message || st.state); }
  else msg.textContent = '';
  btn.disabled = btn.disabled || busy;
  clearTimeout(restartPoll);
  if (busy) restartPoll = setTimeout(showRestartState, 4000);
}

let logLines = [];
async function refreshLog() {
  try { logLines = await api('GET', '/api/audit?limit=2000'); } catch (e) { logLines = []; }
  renderLog();
}
function renderLog() {
  const q = $('#log-q').value.trim().toLowerCase();
  const rows = logLines.filter(l => !q || (l.who + ' ' + l.what).toLowerCase().includes(q));
  $('#log-table tbody').replaceChildren(...rows.slice(0, 500).map(l => el('tr', {},
    el('td', { class: 'muted nowrap', text: new Date(l.at).toLocaleString() }), el('td', { class: 'nowrap', text: l.who }), el('td', { text: l.what }))));
  $('#log-count').textContent = rows.length + ' entr' + (rows.length === 1 ? 'y' : 'ies') + (rows.length > 500 ? ' (newest 500 shown)' : '');
}

function bindRestartAndLog() {
  $('#tak-restart').addEventListener('click', async () => {
    const ok = await dialog('Restart TAK Server', [el('p', { text: 'TAK Server restarts now (about 1-2 minutes). Every device disconnects and reconnects. Revoked certificates waiting for a restart are applied too.' })],
      [{ text: 'Restart TAK Server', primary: true, value: true }, { text: 'Cancel', value: false }]);
    if (!ok) return;
    try { await api('POST', '/api/tak/restart', { kind: 'restart' }); } catch (e) { showErrors('Restart TAK Server', e); }
    showRestartState();
  });
  $('#log-q').addEventListener('input', debounce(renderLog, 150));
  $('#log-refresh').addEventListener('click', refreshLog);
}


// ---------------- Onboard: certificate + package + link in one go ----------------

let obDone = [], obGroups = null, obKnown = new Map(), obLife = null, obInc = null;

async function loadOnboard() {
  if (!obLife) {
    obLife = lifetimeSelect(30); obLife.id = 'ob-days'; $('#ob-days-box').append(obLife);
    obInc = incidentInput(); obInc.id = 'ob-incident'; $('#ob-incident-box').append(obInc);
    $('#ob-team').replaceChildren(el('option', { value: '', text: '' }), ...B.teams.map(t => el('option', { value: t, text: t })));
    $('#ob-role').replaceChildren(el('option', { value: '', text: '' }), ...B.roles.map(t => el('option', { value: t, text: t })));
    $('#ob-uses').replaceChildren(...[1, 2, 3, 4, 5].map(n => el('option', { value: n, text: n + ' download' + (n === 1 ? '' : 's') })));
    $('#ob-hours').replaceChildren(...[[1, '1 hour'], [24, '24 hours'], [168, '7 days']].map(([v, t]) => el('option', { value: v, text: t, selected: v === 24 })));
  }
  if (!B.certCreate) { $('#ob-go').disabled = true; $('#ob-status').className = 'status bad'; $('#ob-status').textContent = 'Not available: ' + B.certCreateReason; }
  try {
    const d = takUsers || await api('GET', '/api/takusers');
    takUsers = d;
    obKnown = new Map(d.users.filter(u => !u.protected && (u.inAuthentik || u.inFile)).map(u => [u.name.toLowerCase(), u]));
    $('#user-list').replaceChildren(...[...obKnown.values()].map(u => el('option', { value: u.name, label: u.display || '' })));
  } catch (_) {}
  refreshIncidentList();
  loadPresets();
  obUserChanged();
}

async function obUserChanged() {
  const name = $('#ob-user').value.trim(), info = $('#ob-userinfo'), box = $('#ob-groups');
  const u = obKnown.get(name.toLowerCase());
  if (!name) { info.textContent = ''; box.hidden = true; return; }
  if (u) {
    info.className = 'muted';
    info.textContent = 'Known user: keeps their groups (' + (groupText(u.groups, u.dirs) || 'none') + ').' + ((u.certFiles || []).length ? ' Has ' + u.certFiles.length + ' certificate file' + (u.certFiles.length === 1 ? '' : 's') + ': give a device name.' : '');
    box.hidden = true; return;
  }
  info.className = 'warn-text'; info.textContent = 'New user: gets the groups picked below.';
  if (!obGroups) {
    let ch = { channels: [], variants: null };
    try { ch = await api('GET', '/api/access/channels'); } catch (_) {}
    obGroups = groupPicker(ch.channels || [], obPresetDirs || {}, ch.mode === 'authentik' ? ch.variants : null, true);
    box.replaceChildren(...obGroups.parts);
  }
  box.hidden = false;
}

function obShowResult(r) {
  const box = $('#ob-result');
  const l = r.link;
  const qr = el('div', { class: 'qr big' }); qr.innerHTML = l.qrAtak;
  const qr2 = el('div', { class: 'qr' }); qr2.innerHTML = l.qrUrl;
  const copyBtn = el('button', { type: 'button', class: 'small', text: 'Copy link' });
  copyBtn.addEventListener('click', () => copyText(l.url, copyBtn));
  box.replaceChildren(
    el('h3', { text: (r.package.callsign || r.cert) + ': scan with ATAK' }), qr,
    el('div', { class: 'muted', text: l.maxUses + ' download' + (l.maxUses === 1 ? '' : 's') + ', until ' + new Date(l.expiresAt * 1000).toLocaleString() }),
    el('div', { class: 'row' }, el('span', { text: 'Typed address: ' }), el('code', { class: 'short', text: l.short }), ' ', copyBtn),
    el('details', {}, el('summary', { text: 'Plain link QR (iTAK, WinTAK, browser)' }), qr2),
    ...(r.notes || []).map(n => el('div', { class: 'muted', text: n })),
    el('div', { class: 'btnrow' },
      el('button', { type: 'button', class: 'primary', text: 'Print card', onclick: () => printCards([cardOf(r)]) }),
      el('button', { type: 'button', text: 'Test', title: 'Sign in to TAK Server with this certificate and show its groups', onclick: () => testCert('tak:' + r.cert, r.cert) }),
      el('button', { type: 'button', text: 'Next person', onclick: obNext })));
}

function cardOf(r) {
  return { callsign: r.package.callsign || r.cert.replace(/\.p12$/, ''), team: r.package.team, role: r.package.role, user: r.user || '',
    cert: r.cert, incident: r.package.incident, link: r.link };
}

function obNext() {
  for (const id of ['#ob-user', '#ob-device', '#ob-callsign']) $(id).value = '';
  $('#ob-result').replaceChildren(el('div', { class: 'muted', text: 'The QR code to scan shows here.' }));
  obGroups = null; $('#ob-groups').hidden = true; $('#ob-userinfo').textContent = '';
  $('#ob-user').focus();
}

function renderObDone() {
  $('#ob-done tbody').replaceChildren(...obDone.map(r => el('tr', {},
    el('td', { text: r.package.callsign || '' }), el('td', { text: r.user }), el('td', { text: r.cert }),
    el('td', { class: 'muted', text: r.link.short }),
    el('td', { class: 'num' }, el('button', { type: 'button', class: 'small', text: 'Show QR', onclick: () => obShowResult(r) }),
      ' ', el('button', { type: 'button', class: 'small', text: 'Print card', onclick: () => printCards([cardOf(r)]) })))));
  $('#ob-print-all').disabled = !obDone.length;
}

async function obGo(ev) {
  const status = $('#ob-status');
  const user = $('#ob-user').value.trim();
  if (!user) { status.className = 'status bad'; status.textContent = 'Give the user name.'; return; }
  const body = { user, device: $('#ob-device').value.trim(), callsign: $('#ob-callsign').value.trim(), team: $('#ob-team').value, role: $('#ob-role').value,
    days: +obLife.value, incident: (lastIncident = obInc.value.trim()), base: $('input[name=ob-base]:checked').value,
    link: { uses: +$('#ob-uses').value, hours: +$('#ob-hours').value } };
  if (body.base === 'tabs') body.config = cfg;
  if (obGroups && !$('#ob-groups').hidden) body.dirs = obGroups.value();
  ev.target.disabled = true; status.className = 'status'; status.textContent = 'Making the certificate and the package...';
  try {
    const r = await api('POST', '/api/onboard', body);
    r.user = user;
    obDone.unshift(r); renderObDone(); obShowResult(r);
    status.className = 'status good'; status.textContent = 'Done: ' + r.cert;
    takUsers = null; takCerts = null; refreshIncidentList();
  } catch (e) { status.className = 'status bad'; status.textContent = e.message; }
  ev.target.disabled = false;
}

// ---------------- printable QR cards ----------------


function printCards(cards) {
  window.tdcpcCards = cards;   // print.html reads them from here
  const w = window.open('/static/print.html', '_blank');
  if (!w) dialog('Print cards', el('p', { text: 'The browser blocked the print window; allow pop-ups for this page.' }));
}


// ---------------- incidents ----------------

async function refreshIncidentList(withCheckin) {
  try {
    const list = await api('GET', '/api/incidents' + (withCheckin ? '?checkin=1' : ''));
    $('#incident-list').replaceChildren(...list.map(i => el('option', { value: i.name })));
    return list;
  } catch (_) { return []; }
}

async function refreshIncidents() {
  const box = $('#inc-list');
  box.replaceChildren(el('div', { class: 'muted', text: 'Loading...' }));
  const list = await refreshIncidentList(true);
  if (!list.length) { box.replaceChildren(el('p', { class: 'muted', text: 'No incidents yet. Give an incident name when you onboard someone, make a certificate or use a device list.' })); return; }
  box.replaceChildren(...list.map(i => {
    const live = i.certs.filter(c => c.present).length;
    const card = el('details', { class: 'incident' },
      el('summary', {}, el('b', { text: i.name }), el('span', { class: 'muted', text: '  ' + i.certs.length + ' certificate' + (i.certs.length === 1 ? '' : 's') + ' (' + live + ' still valid on the server), ' +
        i.packages.length + ' package' + (i.packages.length === 1 ? '' : 's') + ', ' + i.activeLinks + ' active link' + (i.activeLinks === 1 ? '' : 's') }),
        i.checkin ? el('span', { class: 'tag', text: i.connectedNow + ' connected now' }) : ''));
    card.append(
      el('table', { class: 'list' }, el('thead', {}, el('tr', {}, ['Certificate', 'User', 'Expires', 'Made by', 'State', 'On TAK'].map(h => el('th', { text: h })))),
        el('tbody', {}, i.certs.map(c => el('tr', {}, el('td', { text: c.file }), el('td', { text: c.cn }), el('td', { text: c.expires }),
          el('td', { text: c.by + ', ' + new Date(c.at * 1000).toLocaleDateString() }), el('td', { class: c.present ? 'ok' : 'muted', text: c.state }),
          el('td', { class: c.connected ? 'ok' : 'muted', text: !i.checkin ? '' : c.connected ? 'connected now' + (c.callsign ? ' (' + c.callsign + ')' : '') : c.lastSeen ? 'last seen ' + new Date(c.lastSeen).toLocaleString() : 'not seen yet' }))))),
      i.packages.length ? el('table', { class: 'list' }, el('thead', {}, el('tr', {}, ['Package', 'Built by', 'Links'].map(h => el('th', { text: h })))),
        el('tbody', {}, i.packages.map(p => el('tr', {}, el('td', { text: p.name }), el('td', { text: p.builtBy + ', ' + when(p.builtAt) }),
          el('td', { text: p.activeLinks + ' active of ' + p.links })))) ) : '',
      el('div', { class: 'btnrow' },
        i.packages.length ? el('button', { type: 'button', text: 'Print cards...', onclick: () => incidentCards(i) }) : '',
        el('button', { type: 'button', class: 'danger', text: 'Close incident...', onclick: () => closeIncident(i) })));
    return card;
  }));
}

async function incidentCards(i) {
  const uses = el('select', {}, [1, 2, 3, 4, 5].map(n => el('option', { value: n, text: n + ' download' + (n === 1 ? '' : 's') })));
  const hours = el('select', {}, [[1, '1 hour'], [24, '24 hours'], [168, '7 days']].map(([v, t]) => el('option', { value: v, text: t, selected: v === 24 })));
  const ok = await dialog('Print cards: ' + i.name, [el('p', { text: 'Makes a new download link for each of the ' + i.packages.length + ' packages and prints a card for each.' }),
    el('div', { class: 'btnrow' }, uses, el('span', { text: ' good for ' }), hours)],
    [{ text: 'Make links and print', primary: true, value: true }, { text: 'Cancel', value: false }]);
  if (!ok) return;
  const cards = [];
  for (const p of i.packages) {
    try {
      const l = await api('POST', '/api/packages/' + p.id + '/links', { uses: +uses.value, hours: +hours.value });
      const meta = (await api('GET', '/api/packages')).find(x => x.id === p.id) || {};
      cards.push({ callsign: meta.callsign || p.name, team: meta.team, role: meta.role, incident: i.name, link: l });
    } catch (e) { /* a package of another admin that is not shared: skipped */ }
  }
  if (cards.length) printCards(cards); else dialog('Print cards', el('p', { text: 'No package of this incident could be linked (packages of other admins must be shared with you).' }));
  refreshIncidents();
}

async function closeIncident(i) {
  const cLinks = el('input', { type: 'checkbox', checked: true }), cRev = el('input', { type: 'checkbox', checked: true }), cDel = el('input', { type: 'checkbox', checked: true });
  const live = i.certs.filter(c => c.present);
  const ok = await dialog('Close incident ' + i.name, [
    el('label', { class: 'check' }, cLinks, 'Cancel its ' + i.activeLinks + ' active download link' + (i.activeLinks === 1 ? '' : 's')),
    el('label', { class: 'check' }, cRev, 'Revoke its ' + live.length + ' certificate' + (live.length === 1 ? '' : 's') + ' still valid on the server (applied with "Apply revocations" on the TAK Users tab)'),
    el('label', { class: 'check' }, cDel, 'Delete its ' + i.packages.length + ' package' + (i.packages.length === 1 ? '' : 's') + ' from this server'),
    live.length ? el('div', { class: 'muted', text: live.map(c => c.file).join(', ') }) : ''],
    [{ text: 'Close incident', primary: true, value: true }, { text: 'Cancel', value: false }]);
  if (!ok) return;
  try {
    const r = await api('POST', '/api/incidents/close', { name: i.name, cancelLinks: cLinks.checked, revoke: cRev.checked, deletePackages: cDel.checked });
    await dialog('Incident ' + i.name, [el('p', { text: r.linksCancelled + ' link(s) cancelled, ' + r.revoked.length + ' certificate(s) revoked, ' + r.packagesDeleted + ' package(s) deleted.' }),
      r.revoked.length ? el('p', { class: 'warn-text', text: 'Press "Apply revocations" on the TAK Users tab (it restarts TAK Server) to cut the devices off.' }) : '',
      ...(r.problems || []).map(p => el('div', { class: 'bad', text: p }))]);
  } catch (e) { showErrors('Close incident', e); }
  takUsers = null; refreshIncidents();
}

// ---------------- TAK Server status strip ----------------

async function refreshStrip() {
  const strip = $('#tak-strip');
  let d;
  try { d = await api('GET', '/api/tak/status'); } catch (_) { return; }
  if (!d.available) { strip.hidden = true; return; }
  const parts = [];
  const cls = d.up === true ? 'up' : d.up === false ? 'down' : 'unknown';
  parts.push(el('span', {}, el('span', { class: 'dot ' + cls }), el('b', { text: 'TAK Server ' + (d.up === true ? 'up' : d.up === false ? 'NOT ANSWERING' : 'status unknown') }),
    d.version ? el('span', { class: 'muted', text: '  ' + d.version }) : ''));
  if (d.connected != null) parts.push(el('span', { text: d.connected + ' device' + (d.connected === 1 ? '' : 's') + ' connected' }));
  if (d.ca) parts.push(el('span', { class: d.ca.days <= 30 ? 'bad' : d.ca.days <= 180 ? 'warn-text' : '', text: 'CA ' + d.ca.name + ' good until ' + d.ca.expires + ' (' + d.ca.days + ' days)' }));
  if (d.pending) parts.push(el('span', { class: 'warn-text', text: d.pending + ' revocation' + (d.pending === 1 ? '' : 's') + ' waiting for a restart' }));
  strip.replaceChildren(...parts);
  strip.hidden = false;
}

function bindTheme() {
  const t = $('#theme-pick');
  if (!t || !window.tdcpcTheme) return;
  t.value = window.tdcpcTheme.get();
  t.addEventListener('change', () => window.tdcpcTheme.set(t.value));
}


// ---------------- presets, roster, kiosk ----------------

let presets = [];
async function loadPresets(select) {
  try { presets = await api('GET', '/api/presets'); } catch (_) { presets = []; }
  const sel = $('#ob-preset'), keep = select !== undefined ? select : sel.value;
  sel.replaceChildren(el('option', { value: '', text: '(none)' }), ...presets.map(p => el('option', { value: p.id, text: p.name })));
  sel.value = presets.some(p => p.id === keep) ? keep : '';
  $('#ob-preset-del').disabled = !sel.value;
}

function applyPreset(p) {
  if (!p) return;
  $('#ob-team').value = p.team || ''; $('#ob-role').value = p.role || '';
  obLife.value = String(p.days || 30); obInc.value = p.incident || '';
  $('#ob-uses').value = String(p.uses || 1); $('#ob-hours').value = String(p.hours || 24);
  for (const r of $$('input[name=ob-base]')) r.checked = r.value === (p.base || 'tak');
  obPresetDirs = p.dirs || {};
  obGroups = null; obUserChanged();
}
let obPresetDirs = {};

async function presetSave() {
  const name = el('input', { type: 'text', class: 'w200', maxlength: 60, placeholder: 'e.g. Mutual Aid EMS' });
  const cur = presets.find(p => p.id === $('#ob-preset').value);
  if (cur) name.value = cur.name;
  let dirs = obGroups && !$('#ob-groups').hidden ? obGroups.value() : (cur ? cur.dirs : {});
  let ch = { channels: [], variants: null };
  try { ch = await api('GET', '/api/access/channels'); } catch (_) {}
  const gp = groupPicker(ch.channels || [], dirs, ch.mode === 'authentik' ? ch.variants : null, true);
  const status = el('div', { class: 'status' });
  let saved = null;
  await dialog('Save onboarding preset', [
    el('p', { text: 'Saves the team, role, certificate lifetime, incident, package and link choices now on the Onboard tab, plus the groups below for new users.' }),
    el('div', { class: 'row' }, el('span', { text: 'Name: ' }), name), ...gp.parts, status],
    [{ text: 'Save preset', primary: true, action: async ev => {
      try {
        saved = await api('POST', '/api/presets', { name: name.value.trim(), dirs: gp.value(), team: $('#ob-team').value, role: $('#ob-role').value,
          days: +obLife.value, incident: obInc.value.trim(), uses: +$('#ob-uses').value, hours: +$('#ob-hours').value,
          base: $('input[name=ob-base]:checked').value });
      } catch (e) { status.className = 'status bad'; status.textContent = e.message; return false; }
    } }, { text: 'Cancel' }], 'wide');
  if (saved) { await loadPresets(saved.id); applyPreset(saved); }
}

async function rosterRun(file) {
  let rows;
  try { rows = await upload('/api/roster/csv', [file], 'file'); } catch (e) { showErrors('Roster', e); return; }
  if (!rows.length) { dialog('Roster', el('p', { text: 'The list has no rows.' })); return; }
  const pre = el('select', {}, el('option', { value: '', text: '(none)' }), presets.map(p => el('option', { value: p.id, text: p.name, selected: p.id === $('#ob-preset').value })));
  const status = el('div', { class: 'status' });
  let res = null;
  await dialog('Roster: ' + rows.length + ' people', [
    el('p', { text: 'One certificate, package and download link per row. New people get a user name made from their name (a number is added if it is taken) and the groups of their preset.' }),
    el('div', { class: 'row' }, el('span', { text: 'Preset for rows without one: ' }), pre),
    el('div', { class: 'scrollbox short' }, el('table', { class: 'list' },
      el('thead', {}, el('tr', {}, ['Name', 'Callsign', 'Team', 'Role', 'Preset', 'Device', 'User'].map(h => el('th', { text: h })))),
      el('tbody', {}, rows.map(r => el('tr', {}, ['name', 'callsign', 'team', 'role', 'preset', 'device', 'user'].map(k => el('td', { text: r[k] }))))))),
    status],
    [{ text: 'Onboard ' + rows.length, primary: true, action: async ev => {
      ev.target.disabled = true; status.className = 'status'; status.textContent = 'Working (a few seconds per person)...';
      try { res = await api('POST', '/api/roster', { rows, preset: pre.value, config: cfg }); }
      catch (e) { ev.target.disabled = false; status.className = 'status bad'; status.textContent = e.message; return false; }
    } }, { text: 'Cancel' }], 'wide');
  if (!res) return;
  for (const x of res) if (x.ok) obDone.unshift(x.result);
  renderObDone(); takUsers = null; refreshIncidentList();
  const good = res.filter(x => x.ok);
  await dialog('Roster done', [el('p', { text: good.length + ' of ' + res.length + ' onboarded.' }),
    el('table', { class: 'list' }, el('tbody', {}, res.map(x => el('tr', {}, el('td', { text: x.who }), el('td', { class: x.ok ? 'ok' : 'bad', text: x.ok ? x.result.cert : 'not done' }),
      el('td', { class: 'muted', text: x.ok ? (x.result.notes || []).join(' ') : (x.errors || []).join(' ') })))))],
    good.length ? [{ text: 'Print ' + good.length + ' cards', primary: true, action: () => { printCards(good.map(x => cardOf(x.result))); } }, { text: 'Close' }] : [{ text: 'Close' }]);
}

// tells the admin who started a kiosk when four fifths of its places are used
async function refreshKioskNote() {
  let near = [];
  try { near = (await api('GET', '/api/kiosks')).filter(k => k.near && !k.stopped && k.until * 1000 > Date.now()); } catch (_) { return; }
  const n = $('#ob-kiosk-note');
  n.hidden = !near.length;
  n.textContent = near.map(k => 'Kiosk "' + k.presetName + '" has checked in ' + k.used + ' of ' + k.max + ' people'
    + (k.live ? '.' : ' and has stopped.')).join(' ') + (near.length ? ' If that is more than you expect, stop it under Kiosk mode.' : '');
}

async function kioskDialog() {
  if (!presets.length) { dialog('Kiosk mode', el('p', { text: 'Save an onboarding preset first: the kiosk uses it for groups, team, lifetime and incident.' })); return; }
  const pre = el('select', {}, presets.map(p => el('option', { value: p.id, text: p.name, selected: p.id === $('#ob-preset').value })));
  const max = el('input', { type: 'number', class: 'port', min: 1, max: 200, value: 20 });
  const hrs = el('select', {}, [[2, '2 hours'], [8, '8 hours'], [24, '24 hours']].map(([v, t]) => el('option', { value: v, text: t, selected: v === 8 })));
  let list = [];
  try { list = (await api('GET', '/api/kiosks')).filter(k => k.live); } catch (_) {}
  let made = null;
  await dialog('Kiosk mode', [
    el('p', { text: 'Opens a full-screen page for a tablet on the check-in table. Each responder types their name and callsign and gets their own QR code. They always get a new user (never somebody else\'s account), with the preset\'s groups. The kiosk stops after the number of people or the time below, or when you stop it.' }),
    el('p', { class: 'small' }, el('b', { text: 'Caution: ' }), 'the kiosk opens on its own secret link, with nobody signed in, and can only check people in. Anyone who has the link can use it until it stops: open it only on the check-in tablet and do not share it.'),
    el('div', { class: 'grid2 small' }, el('label', { text: 'Preset:' }), pre, el('label', { text: 'Up to:' }), el('span', {}, max, ' people'), el('label', { text: 'For:' }), hrs),
    list.length ? el('div', {}, el('b', { text: 'Running kiosks' }), el('table', { class: 'list' }, el('tbody', {}, list.map(k => el('tr', {},
      el('td', { text: k.presetName }), el('td', { text: k.used + ' of ' + k.max + ', until ' + new Date(k.until * 1000).toLocaleString() }),
      el('td', { class: 'num' }, el('button', { type: 'button', class: 'small', text: 'Tablet link', onclick: () => kioskLink(k) }), ' ',
        el('button', { type: 'button', class: 'small danger', text: 'Stop', onclick: async ev => { await api('POST', '/api/kiosks/' + k.id + '/stop', {}); ev.target.closest('tr').remove(); } }))))))) : ''],
    [{ text: 'Start kiosk', primary: true, action: async () => {
      try { made = await api('POST', '/api/kiosks', { preset: pre.value, max: +max.value, hours: +hrs.value }); }
      catch (e) { showErrors('Kiosk', e); return false; }
    } }, { text: 'Close' }]);
  if (made) kioskLink(made);
}

function kioskLink(k) {
  const qr = el('div', { class: 'qr big' }); qr.innerHTML = k.qr;   // SVG made by TDCPC Web's server
  dialog('Kiosk link', [
    el('p', { text: 'Scan this with the check-in tablet\'s camera (or open the link there). The tablet needs no sign-in. Do not sign in to TDCPC Web on the tablet.' }),
    qr,
    el('p', { class: 'small muted' }, el('b', { text: 'Caution: ' }), 'this link checks people in until the kiosk stops. Do not share it.')],
    [{ text: 'Open on this device', href: k.url, newTab: true, close: true }, { text: 'Close', primary: true }]);
}

async function testCert(ref, name) {
  const status = el('div', { class: 'status', text: 'Signing in to TAK Server with ' + name + '...' });
  const p = dialog('Test ' + name, [status]);
  try {
    const r = await api('POST', '/api/certs/test', { ref });
    if (r.ok) {
      const g = Object.keys(r.groups || {});
      status.className = 'status good';
      status.textContent = 'TAK Server accepts ' + name + (g.length ? ' and gives it: ' + groupText(g, r.groups) : ', but gives it no groups: the device will see nothing.');
      if (!g.length) status.className = 'status warn';
    } else { status.className = 'status bad'; status.textContent = r.message; }
  } catch (e) { status.className = 'status bad'; status.textContent = e.message; }
  return p;
}

function bindOnboard() {
  bindTheme();
  refreshStrip(); setInterval(refreshStrip, 60000);
  refreshKioskNote(); setInterval(refreshKioskNote, 60000);
  $('#ob-user').addEventListener('input', debounce(obUserChanged, 250));
  $('#ob-go').addEventListener('click', obGo);
  $('#ob-preset').addEventListener('change', () => { $('#ob-preset-del').disabled = !$('#ob-preset').value; applyPreset(presets.find(p => p.id === $('#ob-preset').value)); });
  $('#ob-preset-save').addEventListener('click', presetSave);
  $('#ob-preset-del').addEventListener('click', async () => {
    const p = presets.find(x => x.id === $('#ob-preset').value);
    if (!p || !await confirmBox('Delete preset', 'Delete the preset "' + p.name + '"?', 'Delete')) return;
    await api('DELETE', '/api/presets/' + p.id); loadPresets('');
  });
  $('#ob-roster').addEventListener('click', () => $('#ob-roster-file').click());
  $('#ob-roster-file').addEventListener('change', e => { const f = e.target.files[0]; e.target.value = ''; if (f) rosterRun(f); });
  $('#ob-kiosk').addEventListener('click', kioskDialog);
  $('#ob-print-all').addEventListener('click', () => printCards(obDone.map(cardOf)));
  $('#ob-clear-list').addEventListener('click', () => { obDone = []; renderObDone(); });
  $('#inc-refresh').addEventListener('click', refreshIncidents);
}

function bindBackup() {
  $('#bk-make').addEventListener('click', async ev => {
    const msg = $('#bk-msg'), pw = $('#bk-pass').value;
    if (pw.length < 12) { msg.className = 'status bad'; msg.textContent = 'The backup password needs at least 12 characters.'; return; }
    ev.target.disabled = true; msg.className = 'status'; msg.textContent = 'Making the backup...';
    try {
      const r = await fetch('/api/backup', { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-TDCPC': '1' }, body: JSON.stringify({ password: pw, packages: $('#bk-pkgs').checked }) });
      if (!r.ok) throw new Error(((await r.json().catch(() => ({}))).errors || ['HTTP ' + r.status]).join(' '));
      const blob = await r.blob();
      const name = (/filename="?([^";]+)/.exec(r.headers.get('Content-Disposition') || '') || [])[1] || 'tdcpc-web.tdcpc-backup';
      const a = el('a', { href: URL.createObjectURL(blob), download: name }); document.body.append(a); a.click(); a.remove();
      msg.className = 'status good'; msg.textContent = 'Saved ' + name + ' (' + size(blob.size) + ').'; $('#bk-pass').value = '';
    } catch (e) { msg.className = 'status bad'; msg.textContent = e.message; }
    ev.target.disabled = false;
  });
  $('#bk-restore').addEventListener('click', () => $('#bk-file').click());
  $('#bk-file').addEventListener('change', async e => {
    const f = e.target.files[0]; e.target.value = '';
    if (!f) return;
    const pw = el('input', { type: 'password', class: 'w200', placeholder: 'Backup password', autocomplete: 'off' });
    const status = el('div', { class: 'status' });
    let info = null;
    await dialog('Restore ' + f.name, [el('p', { text: 'This replaces the saved profiles, settings, admin accounts, revocation records, download links and audit log here (and the packages, if the backup has them) with the ones in the backup. What is here now is kept in a pre-restore folder on the server for 14 days.' }),
      el('div', { class: 'row' }, el('span', { text: 'Password: ' }), pw), status],
      [{ text: 'Restore', primary: true, action: async ev => {
        ev.target.disabled = true; status.className = 'status'; status.textContent = 'Restoring...';
        const fd = new FormData(); fd.append('file', f); fd.append('password', pw.value);
        try {
          const r = await fetch('/api/restore', { method: 'POST', headers: { 'X-TDCPC': '1' }, body: fd });
          const d = await r.json().catch(() => ({ errors: ['HTTP ' + r.status] }));
          if (!r.ok) throw new Error((d.errors || []).join(' '));
          info = d;
        } catch (err) { ev.target.disabled = false; status.className = 'status bad'; status.textContent = err.message; return false; }
      } }, { text: 'Cancel' }]);
    if (info) { await dialog('Restored', el('p', { text: 'Restored the backup made ' + info.made + '. The page reloads now.' })); location.reload(); }
  });
}

function bindTakUsers() {
  $('#tu-search').addEventListener('input', debounce(() => refreshTakUsers(false), 150));
  $('#tu-missing').addEventListener('change', () => refreshTakUsers(false));
  $('#tu-refresh').addEventListener('click', () => refreshTakUsers(true));
}

// ---------------- Files ----------------

const fileSel = new Set();
function refreshFiles() {
  const tb = $('#files-table tbody');
  tb.replaceChildren(...cfg.files.map((f, i) => el('tr', { class: fileSel.has(i) ? 'sel' : '' },
    el('td', { class: 'cb' }, el('input', { type: 'checkbox', checked: fileSel.has(i), onchange: e => { e.target.checked ? fileSel.add(i) : fileSel.delete(i); } })),
    el('td', { text: f.name + (f.folder ? '   (' + f.folder + ')' : '') }),
    el('td', { class: 'num', text: size(f.size) }))));
  $('#files-empty').hidden = cfg.files.length > 0;
  const total = cfg.files.reduce((a, f) => a + (f.size || 0), 0);
  $('#files-progress').textContent = cfg.files.length ? cfg.files.length + ' file' + (cfg.files.length === 1 ? '' : 's') + ', ' + size(total) : '';
}
async function addFiles(list) {
  const files = Array.from(list).filter(f => f.size >= 0 && !f.name.startsWith('.'));
  if (!files.length) return;
  const prog = $('#files-progress');
  try {
    const up = await upload('/api/files', files, 'files', p => { prog.textContent = 'Uploading ' + Math.round(p * 100) + '%...'; });
    up.forEach((u, i) => {
      const rel = files[i].webkitRelativePath || '';
      const folder = rel.includes('/') ? rel.slice(0, rel.lastIndexOf('/')) : '';
      cfg.files.push({ ref: u.ref, name: u.name, size: u.size, folder });
    });
    fileSel.clear(); refreshFiles(); changed();
  } catch (e) { refreshFiles(); showErrors('Upload failed', e); }
}
function bindFiles() {
  $('#files-add').addEventListener('click', () => $('#files-input').click());
  $('#files-add-folder').addEventListener('click', () => $('#files-folder').click());
  for (const id of ['#files-input', '#files-folder']) $(id).addEventListener('change', e => { addFiles(e.target.files); e.target.value = ''; });
  $('#files-remove').addEventListener('click', () => { cfg.files = cfg.files.filter((_, i) => !fileSel.has(i)); fileSel.clear(); refreshFiles(); changed(); });
  $('#files-clear').addEventListener('click', () => { cfg.files = []; fileSel.clear(); refreshFiles(); changed(); });
  const drop = $('#files-drop');
  drop.addEventListener('dragover', e => { e.preventDefault(); drop.classList.add('over'); });
  drop.addEventListener('dragleave', () => drop.classList.remove('over'));
  drop.addEventListener('drop', async e => {
    e.preventDefault(); drop.classList.remove('over');
    const items = Array.from(e.dataTransfer.items || []).map(i => i.webkitGetAsEntry && i.webkitGetAsEntry()).filter(Boolean);
    if (!items.length) return addFiles(e.dataTransfer.files);
    const out = [];
    const walk = (entry, path) => new Promise(res => {
      if (entry.isFile) entry.file(f => { Object.defineProperty(f, 'webkitRelativePath', { value: path + f.name }); out.push(f); res(); }, () => res());
      else if (entry.isDirectory) {
        const r = entry.createReader(); const all = [];
        const read = () => r.readEntries(async ents => {
          if (!ents.length) { for (const x of all) await walk(x, path + entry.name + '/'); res(); }
          else { all.push(...ents); read(); }
        }, () => res());
        read();
      } else res();
    });
    for (const it of items) await walk(it, '');
    addFiles(out);
  });
}

// ---------------- Quick Settings ----------------

// Quick Settings: nothing is set unless "Set ATAK settings from this tab" is on AND the row's Include is ticked.
function loadQuick() {
  const tb = $('#quick-table tbody');
  const anySet = B.quickKeys.some(k => getSetting(k));
  const on = $('#quick-on');
  on.checked = anySet || quickOn;
  quickOn = on.checked;
  $('#quick-table').classList.toggle('off', !on.checked);
  tb.replaceChildren();
  for (const key of B.quickKeys) {
    const p = pref(key); if (!p) continue;
    const st = getSetting(key);
    const inc = el('input', { type: 'checkbox', checked: !!st, disabled: !on.checked, title: 'Put this setting in the package' });
    let input;
    if (p.kind === 'text') {
      input = el('input', { type: 'text', value: st && st.value !== null ? st.value : '', placeholder: p.key === 'locationCallsign' ? 'e.g. ALPHA-1' : '' });
    } else {
      input = el('select');
      const opts = p.kind === 'bool' ? [['true', 'On'], ['false', 'Off']] : p.values.map((v, i) => [v, p.entries[i]]);
      for (const [v, t] of opts) input.append(el('option', { value: v, text: t }));
      const def = st && st.value !== null ? st.value : (p.default !== null && opts.some(o => o[0] === p.default) ? p.default : opts[0][0]);
      if (!opts.some(o => o[0] === def)) input.append(el('option', { value: def, text: def }));
      input.value = def;
    }
    const lock = el('input', { type: 'checkbox', checked: !!(st && st.lock), disabled: !p.canLock });
    const hide = el('input', { type: 'checkbox', checked: !!(st && st.hide), disabled: !p.canLock });
    const sync = () => {
      const included = on.checked && inc.checked;
      input.disabled = !included;
      lock.disabled = hide.disabled = !included || !p.canLock;
      const cur = getSetting(key);
      if (!included) { if (cur) cfg.settings = cfg.settings.filter(x => x.key !== key); }
      else {
        const s = ensureSetting(key);
        s.value = p.kind === 'text' ? (input.value.trim() || null) : input.value;
        s.lock = lock.checked; s.hide = hide.checked;
      }
      prune(); changed();
    };
    inc.addEventListener('change', () => { sync(); if (inc.checked && p.kind === 'text') input.focus(); });
    input.addEventListener(p.kind === 'text' ? 'input' : 'change', sync);
    lock.addEventListener('change', sync); hide.addEventListener('change', sync);
    input.disabled = !(on.checked && inc.checked);
    lock.disabled = hide.disabled = !(on.checked && inc.checked) || !p.canLock;
    tb.append(el('tr', {}, el('td', { class: 'cb' }, inc), el('td', { text: p.title }), el('td', {}, input), el('td', { class: 'cb' }, lock), el('td', { class: 'cb' }, hide)));
  }
}
let quickOn = false;
function bindQuick() {
  $('#quick-on').addEventListener('change', async e => {
    const set = B.quickKeys.filter(k => getSetting(k));
    if (!e.target.checked && set.length) {
      if (!await confirmBox('Quick Settings', 'Take the ' + set.length + ' Quick Setting(s) out of this package? They stay as they are on the device.', 'Take out')) { e.target.checked = true; return; }
      cfg.settings = cfg.settings.filter(x => !B.quickKeys.includes(x.key)); changed();
    }
    quickOn = e.target.checked;
    loadQuick();
  });
}

// ---------------- All Settings ----------------

function display(p, v) {
  if (v === null || v === undefined) return '';
  if (p && p.kind === 'list' && p.values) { const i = p.values.indexOf(v); if (i >= 0) return p.entries[i]; }
  if (p && p.kind === 'bool') return v === 'true' ? 'On' : 'Off';
  return v;
}

function refreshAll() {
  const q = $('#all-search').value.trim().toLowerCase();
  const cat = $('#all-cat').value;
  const only = $('#all-only').checked;
  const rows = [];
  const known = new Set();
  for (const p of B.prefs) {
    known.add(p.key);
    if (B.managedKeys.includes(p.key) && !p.canLock) continue;
    rows.push([p, getSetting(p.key)]);
  }
  for (const st of cfg.settings) if (!known.has(st.key)) rows.push([null, st]);
  const tb = $('#all-table tbody');
  const out = [];
  for (const [p, st] of rows) {
    const title = p ? p.title : st.key, category = p ? p.category : 'Custom', key = p ? p.key : st.key;
    if (cat && category !== cat) continue;
    if (only && !st) continue;
    if (q && !title.toLowerCase().includes(q) && !key.toLowerCase().includes(q) && !category.toLowerCase().includes(q)) continue;
    let val = st && st.value !== null ? (p ? display(p, st.value) : st.value) : '';
    if (B.managedKeys.includes(key)) val = '(Servers tab)';
    const tr = el('tr', { class: (st ? 'set ' : '') + (key === edKey ? 'sel' : ''), 'data-key': key },
      el('td', { text: title }), el('td', { text: val }), el('td', { class: 'cb', text: st && st.lock ? 'Yes' : '' }),
      el('td', { class: 'cb', text: st && st.hide ? 'Yes' : '' }), el('td', { text: category }), el('td', { class: 'mono', text: key }));
    tr.addEventListener('click', () => { edKey = key; for (const r of $$('tr.sel', tb)) r.classList.remove('sel'); tr.classList.add('sel'); showEditor(); });
    out.push(tr);
  }
  tb.replaceChildren(...out);
  $('#all-count').textContent = out.length + ' shown, ' + cfg.settings.length + ' set in this package';
  showEditor();
}

function showEditor() {
  const combo = $('#ed-combo'), text = $('#ed-text');
  combo.hidden = true; text.hidden = true;
  const has = !!edKey;
  $('#ed-lock').disabled = $('#ed-hide').disabled = $('#ed-clear').disabled = !has;
  if (!has) {
    $('#ed-title').textContent = 'Pick a setting from the list.'; $('#ed-key').textContent = ''; $('#ed-note').textContent = '';
    $('#ed-lock').checked = $('#ed-hide').checked = false; $('#ed-value-wrap').hidden = true;
    return;
  }
  loading = true;
  const p = pref(edKey), st = getSetting(edKey);
  $('#ed-title').textContent = p ? p.title : edKey;
  $('#ed-key').textContent = 'key: ' + edKey + (p && p.default !== null ? '    ATAK default: ' + display(p, p.default) : '');
  $('#ed-lock').checked = !!(st && st.lock);
  $('#ed-hide').checked = !!(st && st.hide);
  $('#ed-lock').disabled = $('#ed-hide').disabled = !(p === undefined || p === null || p.canLock);
  $('#ed-value-wrap').hidden = false;
  const managed = B.managedKeys.includes(edKey);
  let note = '';
  if (managed) { note = 'Set on the Servers tab. You can still lock or hide it here.'; $('#ed-value-wrap').hidden = true; }
  else if (!p) { text.hidden = false; text.value = st && st.value !== null ? st.value : ''; note = 'Custom setting (' + (st && st.javaClass ? st.javaClass : 'String') + ').'; }
  else if (p.kind === 'menu') { note = "This is a menu or screen in ATAK's settings. It has no value, but it can be locked or hidden."; $('#ed-value-wrap').hidden = true; }
  else if (p.kind === 'text') { text.hidden = false; text.value = st && st.value !== null ? st.value : ''; note = 'Leave empty to not change it.' + (p.canLock ? '' : ' (ATAK cannot lock or hide this one.)'); }
  else {
    combo.hidden = false;
    combo.replaceChildren(el('option', { value: '', text: NOT_SET }));
    const opts = p.kind === 'bool' ? [['true', 'On'], ['false', 'Off']] : p.values.map((v, i) => [v, p.entries[i]]);
    for (const [v, t] of opts) combo.append(el('option', { value: v, text: t }));
    combo.value = st && st.value !== null ? st.value : '';
    if (combo.value === '' && st && st.value) combo.append(el('option', { value: st.value, text: st.value, selected: true }));
    if (!p.canLock) note = 'ATAK cannot lock or hide this one.';
  }
  $('#ed-note').textContent = note;
  loading = false;
}

function applyEditor() {
  if (loading || !edKey) return;
  const p = pref(edKey);
  const st = ensureSetting(edKey);
  if (!$('#ed-combo').hidden) st.value = $('#ed-combo').value === '' ? null : $('#ed-combo').value;
  else if (!$('#ed-text').hidden) st.value = $('#ed-text').value.trim() === '' && p ? null : ($('#ed-text').value === '' ? null : $('#ed-text').value);
  st.lock = $('#ed-lock').checked; st.hide = $('#ed-hide').checked;
  prune(); changed();
  refreshAllRow();
}
const refreshAllRow = debounce(() => {
  const active = document.activeElement;
  refreshAll();
  if (active && active.id === 'ed-text') { $('#ed-text').focus(); }
}, 250);

function bindAll() {
  const cat = $('#all-cat');
  cat.append(el('option', { value: '', text: 'All categories' }));
  for (const c of [...new Set(B.prefs.map(p => p.category))].sort()) cat.append(el('option', { value: c, text: c }));
  cat.append(el('option', { value: 'Custom', text: 'Custom' }));
  $('#all-search').addEventListener('input', debounce(refreshAll, 150));
  cat.addEventListener('change', refreshAll);
  $('#all-only').addEventListener('change', refreshAll);
  $('#ed-combo').addEventListener('change', applyEditor);
  $('#ed-text').addEventListener('input', applyEditor);
  $('#ed-lock').addEventListener('change', applyEditor);
  $('#ed-hide').addEventListener('change', applyEditor);
  $('#ed-clear').addEventListener('click', () => {
    if (!edKey) return;
    const st = getSetting(edKey); if (st) { st.value = null; st.lock = false; st.hide = false; }
    prune(); changed(); refreshAll();
  });
  $('#cu-add').addEventListener('click', () => {
    const key = $('#cu-key').value.trim();
    if (!key) { dialog('Add a setting', el('p', { text: 'Enter the setting key.' })); return; }
    if (/\s/.test(key)) { dialog('Add a setting', el('p', { text: 'A setting key has no spaces.' })); return; }
    if (B.managedKeys.includes(key)) { dialog('Add a setting', el('p', { text: key + ' is set on the Servers tab.' })); return; }
    const st = ensureSetting(key);
    st.value = $('#cu-value').value;
    const known = pref(key);
    st.javaClass = !known || $('#cu-type').value !== 'String' ? $('#cu-type').value : '';
    if (known && known.kind === 'bool') st.javaClass = '';
    $('#cu-key').value = ''; $('#cu-value').value = '';
    edKey = key; prune(); changed(); refreshAll();
  });
}

// ---------------- Batch ----------------

const batchSel = new Set();
function certOptions(current) {
  const pool = [];
  const seen = new Set();
  const add = (x, label) => { if (x && !seen.has(x.ref)) { seen.add(x.ref); pool.push([x, label || x.name]); } };
  for (const x of batchPool) add(x);
  for (const r of cfg.batch) add(r.cert);
  if (takCerts) for (const x of takCerts.clientCerts) add({ ref: x.ref, name: x.name }, x.name + '  (TAK Server)');
  add(current);
  return pool;
}
function refreshBatch() {
  const tb = $('#batch-table tbody');
  tb.replaceChildren(...cfg.batch.map((r, i) => {
    const sel = el('select', {}, el('option', { value: '', text: r.pending ? 'MISSING: ' + r.pending : '(none - enrollment)' }));
    for (const [x, label] of certOptions(r.cert)) sel.append(el('option', { value: x.ref, text: label, selected: r.cert && r.cert.ref === x.ref }));
    sel.addEventListener('change', () => {
      const found = certOptions(null).find(([x]) => x.ref === sel.value);
      r.cert = found ? { ref: found[0].ref, name: found[0].name } : null; delete r.pending; changed();
    });
    if (r.pending && !r.cert) sel.classList.add('bad');
    const team = el('select', {}, el('option', { value: '', text: '' }), B.teams.map(t => el('option', { value: t, text: t, selected: r.team === t })));
    if (r.team && !B.teams.includes(r.team)) team.append(el('option', { value: r.team, text: r.team, selected: true }));
    const role = el('select', {}, el('option', { value: '', text: '' }), B.roles.map(t => el('option', { value: t, text: t, selected: r.role === t })));
    if (r.role && !B.roles.includes(r.role)) role.append(el('option', { value: r.role, text: r.role, selected: true }));
    const cs = el('input', { type: 'text', value: r.callsign });
    const pw = el('input', { type: 'password', value: r.password === B.takPassword ? '' : r.password, autocomplete: 'new-password', placeholder: r.password === B.takPassword ? '(TAK Server password)' : '' });
    team.addEventListener('change', () => { r.team = team.value; changed(); });
    role.addEventListener('change', () => { r.role = role.value; changed(); });
    cs.addEventListener('input', () => { r.callsign = cs.value; changed(); });
    pw.addEventListener('input', () => { r.password = pw.value; changed(); });
    return el('tr', {}, el('td', { class: 'cb' }, el('input', { type: 'checkbox', checked: batchSel.has(i), onchange: e => { e.target.checked ? batchSel.add(i) : batchSel.delete(i); } })),
      el('td', {}, sel), el('td', {}, cs), el('td', {}, team), el('td', {}, role), el('td', {}, pw));
  }));
  $('#batch-empty').hidden = cfg.batch.length > 0;
}
function callsignFrom(name) { return name.replace(/\.(p12|pfx)$/i, ''); }
function attachCerts(items) {
  for (const it of items) {
    const pend = cfg.batch.find(r => r.pending && !r.cert && r.pending.toLowerCase() === it.name.toLowerCase());
    if (pend) { pend.cert = { ref: it.ref, name: it.name }; delete pend.pending; continue; }
    if (cfg.batch.some(r => r.cert && r.cert.ref === it.ref)) continue;
    cfg.batch.push({ cert: { ref: it.ref, name: it.name }, callsign: callsignFrom(it.name), team: '', role: '', password: '' });
  }
}
function bindBatch() {
  $('#batch-add').addEventListener('click', () => $('#batch-certs').click());
  $('#batch-certs').addEventListener('change', async e => {
    const files = Array.from(e.target.files); e.target.value = '';
    if (!files.length) return;
    try {
      const up = await upload('/api/files', files);
      batchPool.push(...up.map(u => ({ ref: u.ref, name: u.name })));
      attachCerts(up); refreshBatch(); changed();
    } catch (err) { showErrors('Upload failed', err); }
  });
  $('#batch-add-tak').addEventListener('click', async () => {
    const c = await loadTakCerts(true);
    if (!c.clientCerts.length) { dialog('From TAK Server', el('p', { text: 'No user certificates found on the TAK Server.' })); return; }
    const boxes = c.clientCerts.map(x => [x, el('input', { type: 'checkbox' })]);
    const filter = el('input', { type: 'search', placeholder: 'Filter' });
    const rows = boxes.map(([x, cb]) => el('tr', {}, el('td', { class: 'cb' }, cb), el('td', { text: x.name }), el('td', { class: 'muted', text: x.check.summary })));
    filter.addEventListener('input', () => { const q = filter.value.toLowerCase(); rows.forEach((r, i) => { r.hidden = !boxes[i][0].name.toLowerCase().includes(q); }); });
    const ok = await dialog('Pick user certificates from the TAK Server', [filter, el('div', { class: 'pickgrid' }, el('table', { class: 'list' }, el('tbody', {}, rows)))],
      [{ text: 'Add selected', primary: true, value: true }, { text: 'Cancel', value: false }]);
    if (!ok) return;
    const picked = boxes.filter(([, cb]) => cb.checked).map(([x]) => ({ ref: x.ref, name: x.name }));
    attachCerts(picked);
    if (B.tak.passwordSet) for (const r of cfg.batch) if (r.cert && r.cert.ref.startsWith('tak:') && !r.password) r.password = B.takPassword;
    refreshBatch(); changed();
  });
  $('#batch-devices').addEventListener('click', () => {
    if (!B.certCreate) { dialog('Device certificates', el('p', { text: 'Making certificates is not available here: ' + B.certCreateReason })); return; }
    $('#batch-devfile').click();
  });
  $('#batch-devfile').addEventListener('change', async e => {
    const f = e.target.files[0]; e.target.value = '';
    if (!f) return;
    let rows;
    try { rows = await upload('/api/batch/devices/csv', [f], 'file'); } catch (err) { showErrors('Device list', err); return; }
    if (!rows.length) { dialog('Device list', el('p', { text: 'The list has no rows.' })); return; }
    const status = el('div', { class: 'status' });
    const life = lifetimeSelect(), inc = incidentInput();
    let res = null;
    await dialog('Device certificates from a list', [
      el('div', { class: 'grid2 small' }, el('label', { text: 'Good for:' }), life, el('label', { text: 'Incident:' }), inc,
        el('span', {}), el('span', { class: 'muted', text: 'Used for rows that leave days / incident empty.' })),
      el('p', { text: 'Makes one certificate file per row on the TAK Server (user-device.p12; the certificate says the user name, so it gets that user\'s groups) and adds each one to the batch below. Files that are already there are used as they are. Then press Build All Packages.' }),
      el('div', { class: 'scrollbox short' }, el('table', { class: 'list' },
        el('thead', {}, el('tr', {}, ['User', 'Device', 'File', 'Callsign', 'Team', 'Role', 'Days', 'Incident'].map(h => el('th', { text: h })))),
        el('tbody', {}, rows.map(r => el('tr', {}, el('td', { text: r.user }), el('td', { text: r.device }),
          el('td', { class: 'muted', text: r.user ? r.user + (r.device ? '-' + r.device : '') + '.p12' : '' }),
          el('td', { text: r.callsign }), el('td', { text: r.team }), el('td', { text: r.role }), el('td', { text: r.days }), el('td', { text: r.incident })))))),
      status],
      [{ text: 'Make ' + rows.length + ' certificate' + (rows.length === 1 ? '' : 's'), primary: true, action: async ev => {
        ev.target.disabled = true; status.className = 'status'; status.textContent = 'Making certificates...';
        try { res = await api('POST', '/api/batch/devices', { rows, days: +life.value, incident: (lastIncident = inc.value.trim()) }); }
        catch (err) { ev.target.disabled = false; status.className = 'status bad'; status.textContent = err.message; return false; }
      } }, { text: 'Cancel' }]);
    if (!res) return;
    cfg.batch.push(...res.rows); takCerts = null; takUsers = null;
    await loadTakCerts(true).catch(() => {});
    refreshBatch(); changed();
    dialog('Device certificates', [el('p', { text: res.rows.length + ' added to the batch. Check the servers on the Servers tab use "Client certificate", then press Build All Packages.' }),
      el('table', { class: 'list' }, el('tbody', {}, res.report.map(r => el('tr', {}, el('td', { text: r.who }),
        el('td', { class: r.status === 'ok' ? 'ok' : 'bad', text: r.status }), el('td', { class: 'muted', text: (r.notes || []).join('; ') })))))]);
  });
  $('#batch-row').addEventListener('click', () => { cfg.batch.push({ cert: null, callsign: '', team: '', role: '', password: '' }); refreshBatch(); changed(); });
  $('#batch-csv').addEventListener('click', () => $('#batch-csvfile').click());
  $('#batch-csvfile').addEventListener('change', async e => {
    const f = e.target.files[0]; e.target.value = '';
    if (!f) return;
    try {
      const rows = await upload('/api/batch/csv', [f], 'file');
      if (B.tak.available) await loadTakCerts();
      const pool = certOptions(null);
      const missing = [];
      for (const r of rows) {
        const row = { cert: null, callsign: r.callsign, team: r.team, role: r.role, password: r.password };
        if (r.certFile) {
          const base = r.certFile.replace(/\\/g, '/').split('/').pop();
          const hit = pool.find(([x]) => x.name.toLowerCase() === base.toLowerCase());
          if (hit) row.cert = { ref: hit[0].ref, name: hit[0].name }; else { row.pending = base; missing.push(base); }
        }
        cfg.batch.push(row);
      }
      refreshBatch(); changed();
      if (missing.length) dialog('Certificates to upload', [el('p', { text: 'The list names ' + missing.length + ' certificate file(s) that have not been uploaded yet. Click "Add certificates..." and pick them; they are matched to their rows by file name:' }),
        el('ul', {}, missing.map(m => el('li', { class: 'mono', text: m })))]);
    } catch (err) { showErrors('Import list', err); }
  });
  $('#batch-remove').addEventListener('click', () => { cfg.batch = cfg.batch.filter((_, i) => !batchSel.has(i)); batchSel.clear(); refreshBatch(); changed(); });
  $('#batch-clear').addEventListener('click', () => { cfg.batch = []; batchSel.clear(); refreshBatch(); changed(); });
  $('#batch-build').addEventListener('click', buildBatch);
}

function batchReport(report) {
  const label = { ok: 'Built', skipped: 'SKIPPED', failed: 'FAILED' };
  return el('table', { class: 'list' }, el('thead', {}, el('tr', {}, el('th', { text: 'Person' }), el('th', { text: 'Result' }), el('th', { text: 'File / notes' }))),
    el('tbody', {}, (report || []).map(x => el('tr', {},
      el('td', { text: x.who }),
      el('td', { class: x.status === 'ok' ? 'ok' : 'bad', text: label[x.status] || x.status }),
      el('td', {}, x.file ? el('a', { href: '/api/packages/' + x.id + '/download', download: '', text: x.file }) : '',
        (x.notes || []).length ? el('div', { class: x.status === 'ok' ? 'warn-text' : 'bad-text', text: x.notes.join('; ') }) : '')))));
}

async function buildBatch() {
  let r;
  try { r = await api('POST', '/api/batch', { config: cfg }); }
  catch (e) {
    if (e.body && e.body.report) return dialog('No packages built', [errorList(e.errors), batchReport(e.body.report)]);
    return showErrors('Batch not built', e);
  }
  const pubBtn = B.tak.canPublish ? [{ text: 'Publish all to TAK Server', action: async ev => {
    ev.target.disabled = true; ev.target.textContent = 'Publishing...';
    const fails = [];
    for (const p of r.packages) { try { await api('POST', '/api/packages/' + p.id + '/publish'); } catch (e) { fails.push(p.name + ': ' + e.message); } }
    ev.target.textContent = fails.length ? 'Published with errors' : 'Published';
    if (fails.length) $('#modal-body').append(errorList(fails));
    return false;
  } }] : [];
  const skipped = r.report.filter(x => x.status !== 'ok').length;
  dialog('Built ' + r.packages.length + ' package' + (r.packages.length === 1 ? '' : 's') + (skipped ? ', ' + skipped + ' skipped' : ''),
    [keepNote(), batchReport(r.report)],
    [{ text: 'Download all (.zip)', primary: true, href: '/api/packages/' + r.combined.id + '/download' }, ...pubBtn, { text: 'Close' }]);
}

// ---------------- Preview ----------------

async function refreshPreview() {
  previewDirty = false;
  let r;
  try { r = await api('POST', '/api/preview', { config: cfg }); }
  catch (e) { $('#pv-errors').hidden = false; $('#pv-errors').replaceChildren(errorList(e.errors)); return; }
  $('#pv-errors').hidden = !r.errors.length && !r.warnings.length;
  if (r.errors.length) $('#pv-errors').replaceChildren(el('b', { text: 'Fix these before building:' }), errorList(r.errors).firstChild);
  else $('#pv-errors').replaceChildren(el('b', { text: 'Check these before you hand the package out:' }), errorList(r.warnings).firstChild);
  $('#pv-entries tbody').replaceChildren(...r.entries.map(e => el('tr', {}, el('td', { class: 'mono', text: e.zip }), el('td', { text: e.source }), el('td', { class: 'num', text: size(e.size) }))));
  $('#pv-manifest').textContent = r.manifest;
  const show = $('#pv-showpw').checked;
  let p = r.pref || '(no preferences file: this package has no servers or settings)';
  if (!show) p = p.replace(/(key="[A-Za-z]*[Pp]assword\d*" class="[^"]*">)([^<]*)(<)/g, (m, a, v, c) => a + (v ? '********' : '') + c);
  $('#pv-pref').textContent = p;
}

// ---------------- QR ----------------

function refreshQrList() {
  const sel = $('#qr-server'); const keep = sel.value;
  sel.replaceChildren(...cfg.servers.map((s, i) => el('option', { value: i, text: serverLabel(s) })));
  if (keep !== '' && keep < cfg.servers.length) sel.value = keep;
  if (currentTab === 'qr') refreshQr();
}
const refreshQr = debounce(async () => {
  const i = parseInt($('#qr-server').value, 10);
  const it = $('#qr-itak'), at = $('#qr-atak');
  it.hidden = at.hidden = true;
  $('#qr-atak-text').textContent = '';
  if (isNaN(i) || !cfg.servers[i]) { $('#qr-itak-text').textContent = 'Add a server on the Servers tab first.'; return; }
  const s = cfg.servers[i];
  if (!s.host.trim()) { $('#qr-itak-text').textContent = 'This server has no address yet.'; return; }
  let r;
  try { r = await api('POST', '/api/qr', { server: qrServer(s), user: $('#qr-user').value, password: $('#qr-pass').value }); }
  catch (e) { $('#qr-itak-text').textContent = e.message; return; }
  it.src = 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(r.itak.svg); it.hidden = false;
  $('#qr-itak-text').textContent = r.itak.text;
  if (r.atak) { at.src = 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(r.atak.svg); at.hidden = false; $('#qr-atak-text').textContent = r.atak.text; }
  else $('#qr-atak-text').textContent = 'Enter a user name and password to make the ATAK code.';
}, 250);
function qrServer(s) { return { description: s.description, host: s.host, port: s.port, protocol: s.protocol }; }
async function saveQrPng(kind) {
  const i = parseInt($('#qr-server').value, 10); const s = cfg.servers[i];
  if (!s || !s.host.trim()) return;
  if (kind === 'atak' && (!$('#qr-user').value.trim() || !$('#qr-pass').value)) return;
  const r = await fetch('/api/qr.png', { method: 'POST', headers: { 'X-TDCPC': '1', 'Content-Type': 'application/json' },
    body: JSON.stringify({ kind, server: qrServer(s), user: $('#qr-user').value.trim(), password: $('#qr-pass').value }) });
  const blob = await r.blob();
  const a = el('a', { href: URL.createObjectURL(blob), download: (kind === 'atak' ? 'ATAK' : 'iTAK') + '-' + (s.description.replace(/[^\w.-]+/g, '_') || 'server') + '.png' });
  document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 5000);
}

// ---------------- build ----------------

function keepNote() {
  const s = B.settings;
  if (s.retention === 'none') return el('p', { class: 'note', text: 'Packages are not kept on this server: download now (they are removed after one hour).' });
  if (s.retention === 'days') return el('p', { class: 'note', text: 'Also kept on the Packages tab for ' + s.retentionDays + ' day' + (s.retentionDays === 1 ? '' : 's') + '.' });
  return el('p', { class: 'note', text: 'Also kept on the Packages tab until deleted.' });
}

async function buildPackage(force) {
  let r;
  try { r = await api('POST', '/api/build', { config: cfg, force: !!force }); }
  catch (e) {
    if (e.status === 409 && e.body && e.body.warnings) {
      const go = await dialog('Check the certificates', [el('p', { text: 'Check these before you hand the package out:' }),
        el('ul', {}, e.body.warnings.map(w => el('li', { text: w }))),
        el('p', { text: 'A wrong password means ATAK cannot import the certificate.' })],
        [{ text: 'Build anyway', primary: true, value: true }, { text: 'Cancel', value: false }]);
      if (go) return buildPackage(true);
      return;
    }
    return showErrors('Package not built', e);
  }
  const status = el('div', { class: 'status' });
  const buttons = [{ text: 'Download', primary: true, href: '/api/packages/' + r.id + '/download' }];
  if (B.tak.canPublish) buttons.push({ text: 'Publish to TAK Server', action: ev => publish(r, ev.target, status) });
  buttons.push({ text: 'Close' });
  dialog('Package built', [el('p', {}, el('b', { text: r.name }), ' (' + r.fileName + ', ' + size(r.size) + ')'), keepNote(), status], buttons);
}

async function publish(meta, btn, status) {
  btn.disabled = true; btn.textContent = 'Publishing...';
  try {
    await api('POST', '/api/packages/' + meta.id + '/publish');
    btn.textContent = 'Published';
    status.className = 'status good';
    status.textContent = 'On TAK Server: ATAK users find it under the server\'s data packages.';
  } catch (e) {
    btn.disabled = false; btn.textContent = 'Publish to TAK Server';
    status.className = 'status bad'; status.textContent = e.message;
  }
  return false;
}

// ---------------- Packages tab ----------------

async function refreshPackages() {
  const s = B.settings;
  $('#pk-keep').textContent = s.retention === 'none' ? '(not kept: see Settings)' : s.retention === 'days' ? '(kept ' + s.retentionDays + ' days)' : '(kept until deleted)';
  let list = [];
  try { list = await api('GET', '/api/packages'); } catch (e) { /* shown empty */ }
  $('#pk-table tbody').replaceChildren(...list.map(p => {
    const status = el('span', { class: 'status' });
    const pub = p.published ? el('span', { class: 'tag', title: 'by ' + (p.published.by || '') + ', ' + when(p.published.at), text: 'Published' }) : '';
    return el('tr', {},
      el('td', {}, p.name, p.kind === 'batch-all' ? el('span', { class: 'muted', text: '  (all packages of a batch)' }) : '',
        sharedText(p) ? el('div', { class: 'muted', text: sharedText(p) }) : '',
        (p.certs || []).map(c => el('div', { class: 'muted' }, 'Certificate ' + c.file + (c.cn && c.file.toLowerCase() !== c.cn.toLowerCase() + '.p12' ? ' (' + c.cn + ')' : '') + ', expires ' + c.expires + ' ',
          c.status ? el('span', { class: 'tag bad', text: { revoked: 'REVOKED', revoking: 'REVOKED (waiting for restart)', expired: 'EXPIRED' }[c.status] }) : ''))),
      el('td', { text: p.builtBy }), el('td', { text: when(p.builtAt) }), el('td', { class: 'num', text: size(p.size) }),
      el('td', {}, pub, status),
      el('td', { class: 'num' },
        el('a', { class: 'button small', href: '/api/packages/' + p.id + '/download', download: '', text: 'Download' }), ' ',
        p.kind !== 'batch-all' ? el('button', { type: 'button', class: 'small primary', text: 'Link / QR...', onclick: () => linkDialog(p) }) : '', ' ',
        B.tak.canPublish && p.kind !== 'batch-all' && !p.published ? el('button', { type: 'button', class: 'small', text: 'Publish', onclick: async ev => { await publish(p, ev.target, status); } }) : '', ' ',
        p.mine ? el('button', { type: 'button', class: 'small', text: 'Share...', onclick: async () => {
          if (await shareDialog('package', p, '/api/packages/' + p.id + '/share')) refreshPackages();
        } }) : '', ' ',
        p.mine ? el('button', { type: 'button', class: 'small danger', text: 'Delete', onclick: async () => {
          if (!await confirmBox('Delete package', 'Delete "' + p.name + '" from this server? A copy already published to TAK Server stays there.', 'Delete')) return;
          await api('DELETE', '/api/packages/' + p.id); refreshPackages();
        } }) : ''));
  }));
  $('#pk-empty').hidden = list.length > 0;
  if (B.tak.canPublish) refreshTakPackages();
}

// ---------------- download links and QR codes (onboarding) ----------------

function copyText(t, btn) {
  const done = () => { const o = btn.textContent; btn.textContent = 'Copied'; setTimeout(() => { btn.textContent = o; }, 1500); };
  if (navigator.clipboard && window.isSecureContext) navigator.clipboard.writeText(t).then(done, () => {});
  else { const a = el('textarea', {}); a.value = t; document.body.append(a); a.select(); try { document.execCommand('copy'); done(); } catch (_) {} a.remove(); }
}

function linkCard(l, p, onChange) {
  const left = Math.max(0, l.maxUses - l.uses);
  const state = l.cancelled ? 'cancelled' : !l.active ? (l.uses >= l.maxUses ? 'used up' : 'expired')
    : left + ' of ' + l.maxUses + ' download' + (l.maxUses === 1 ? '' : 's') + ' left, until ' + new Date(l.expiresAt * 1000).toLocaleString();
  const qrA = el('div', { class: 'qr' }), qrU = el('div', { class: 'qr' });
  qrA.innerHTML = l.qrAtak; qrU.innerHTML = l.qrUrl;
  const copyBtn = el('button', { type: 'button', class: 'small', text: 'Copy link' });
  copyBtn.addEventListener('click', () => copyText(l.url, copyBtn));
  const card = el('div', { class: 'linkcard' + (l.active ? '' : ' dead') },
    el('div', { class: 'linkhead' }, el('b', { text: state }), el('span', { class: 'muted', text: '  made by ' + l.createdBy + ' ' + new Date(l.createdAt * 1000).toLocaleString() }),
      l.active ? el('button', { type: 'button', class: 'small danger', text: 'Cancel link', onclick: async () => {
        try { await api('POST', '/api/packages/' + p.id + '/links/' + l.code + '/cancel', {}); onChange(); } catch (e) { showErrors('Cancel link', e); }
      } }) : ''));
  if (l.active) card.append(
    el('div', { class: 'qrrow' },
      el('figure', {}, qrA, el('figcaption', { text: 'ATAK: scan with ATAK (5.1 or newer); it asks, then imports the package' })),
      el('figure', {}, qrU, el('figcaption', { text: 'Any phone or browser: downloads the .zip (iTAK, WinTAK, a computer)' }))),
    el('div', { class: 'row' }, el('span', { text: 'Typed address (Fire Stick, no camera): ' }), el('code', { class: 'short', text: l.short }), ' ', copyBtn, ' ',
      el('button', { type: 'button', class: 'small', text: 'Print card', onclick: () => printCards([{ callsign: p.callsign || p.name, team: p.team, role: p.role, incident: p.incident, link: l }]) })));
  if (l.downloads.length) card.append(el('div', { class: 'muted', text: 'Downloads: ' + l.downloads.map(d => new Date(d.at * 1000).toLocaleString() + ' from ' + d.from).join('; ') }));
  return card;
}

async function linkDialog(p) {
  const body = el('div', {});
  const uses = el('select', {}, [1, 2, 3, 4, 5].map(n => el('option', { value: n, text: n + ' download' + (n === 1 ? '' : 's') })));
  const hours = el('select', {}, [[1, '1 hour'], [24, '24 hours'], [168, '7 days']].map(([v, t]) => el('option', { value: v, text: t, selected: v === 24 })));
  const status = el('span', { class: 'status' });
  const list = el('div', {});
  const load = async () => {
    let ls = [];
    try { ls = await api('GET', '/api/packages/' + p.id + '/links'); } catch (e) { status.className = 'status bad'; status.textContent = e.message; }
    list.replaceChildren(...(ls.length ? ls.map(l => linkCard(l, p, load)) : [el('p', { class: 'muted', text: 'No links yet.' })]));
  };
  body.append(
    el('p', { class: 'muted', text: 'A link works only for the number of downloads and the time you pick, then stops. Anyone with the link or QR code can download the package while it works, so hand it only to the person it is for.' }),
    el('div', { class: 'btnrow' }, el('span', { text: 'New link: ' }), uses, el('span', { text: ' good for ' }), hours,
      el('button', { type: 'button', class: 'primary', text: 'Make link', onclick: async ev => {
        ev.target.disabled = true;
        try { await api('POST', '/api/packages/' + p.id + '/links', { uses: +uses.value, hours: +hours.value }); status.textContent = ''; await load(); }
        catch (e) { status.className = 'status bad'; status.textContent = e.message; }
        ev.target.disabled = false;
      } }), status),
    list);
  load();
  await dialog('Download link / QR code: ' + p.name, body, [{ text: 'Close' }], 'wide');
}

async function refreshTakPackages() {
  const tb = $('#pk-tak tbody'), empty = $('#pk-tak-empty');
  empty.hidden = false; empty.textContent = 'Loading...';
  let list;
  try { list = await api('GET', '/api/tak/published'); }
  catch (e) { tb.replaceChildren(); empty.textContent = 'Could not read the list from TAK Server: ' + e.message; return; }
  tb.replaceChildren(...list.map(p => el('tr', {},
    el('td', { text: p.name }), el('td', { text: p.creatorUid || p.by }), el('td', { text: when(p.when) }), el('td', { class: 'num', text: size(p.size) }),
    el('td', { class: 'num' }, el('button', { type: 'button', class: 'small danger', text: 'Delete from server', onclick: async () => {
      if (!await confirmBox('Delete from TAK Server', 'Delete "' + p.name + '" from TAK Server? ATAK users can no longer download it. This cannot be undone.', 'Delete')) return;
      try { await api('DELETE', '/api/tak/published/' + p.hash); } catch (e) { return showErrors('Not deleted', e); }
      refreshTakPackages();
    } })))));
  empty.hidden = list.length > 0;
  empty.textContent = 'No public data packages on TAK Server.';
}

// ---------------- Settings tab ----------------

function refreshSettingsTab() {
  const s = B.settings;
  for (const r of $$('input[name=ret]')) r.checked = r.value === s.retention;
  $('#ret-days').value = s.retentionDays;
  $('#ret-saved').textContent = '';
  const t = B.tak, p = t.ports || {};
  const row = (k, v) => el('tr', {}, el('td', { text: k }), el('td', { text: v }));
  $('#tak-info').replaceChildren(
    row('TAK Server files', t.available ? 'found' : 'not found (auto-fill and publishing are off)'),
    row('Connection name', t.name || '-'), row('Address for clients', t.host || '-'),
    row('Ports', Object.entries(p).map(([k, v]) => k + ' ' + v).join(',  ') || '-'),
    row('Certificate password', t.passwordSet ? 'set (kept on the server only)' : 'not set'),
    row('Publish to TAK Server', t.canPublish ? 'ready (admin certificate)' : 'not available'),
    row('Sign-in', B.auth === 'authentik' ? 'Authentik (authentik Admins group)' : 'TDCPC Web admin accounts'),
    row('Certificate groups and role', B.access === 'authentik' ? 'edited in Authentik (tak_ groups)' : B.access === 'file' ? "edited in TAK Server's user file" : 'not available'));
}
function bindSettings() {
  $('#ret-save').addEventListener('click', async () => {
    const r = $$('input[name=ret]').find(x => x.checked);
    try {
      B.settings = await api('POST', '/api/settings', { retention: r ? r.value : 'days', retentionDays: $('#ret-days').value });
      refreshSettingsTab(); $('#ret-saved').textContent = 'Saved.';
    } catch (e) { showErrors('Not saved', e); }
  });
  $('#ret-days').addEventListener('focus', () => { $$('input[name=ret]').forEach(x => { x.checked = x.value === 'days'; }); });
}

// ---------------- sharing ----------------

// Share one profile or package with other admins. Only people who have opened TDCPC Web are listed.
async function shareDialog(kind, item, path) {
  let users = [];
  try { users = await api('GET', '/api/users'); } catch (_) {}
  const current = new Set(item.sharedWith || []);
  for (const u of current) if (!users.includes(u)) users.push(u);
  if (!users.length) {
    await dialog('Share ' + kind, el('p', { text: 'No other admins have opened TDCPC Web yet. Once they sign in here, they show up in this list.' }));
    return null;
  }
  const boxes = users.map(u => [u, el('input', { type: 'checkbox', checked: current.has(u) })]);
  const ok = await dialog('Share ' + kind + ': ' + item.name, [
    el('p', { class: 'note', text: kind === 'package'
      ? 'They can download it and publish it to TAK Server. The package holds certificate passwords: share it only with admins who should have them. Only you can share or delete it.'
      : 'They can load it and build packages from it. Profiles never hold passwords. Only you can change, share or delete it.' }),
    el('div', { class: 'pickgrid' }, el('table', { class: 'list' }, el('tbody', {}, boxes.map(([u, cb]) =>
      el('tr', {}, el('td', { class: 'cb' }, cb), el('td', { text: u })))))),
    el('p', { class: 'note', text: 'Only admins who have opened TDCPC Web at least once are listed.' })],
    [{ text: 'Save', primary: true, value: true }, { text: 'Cancel', value: false }]);
  if (!ok) return null;
  try { return await api('POST', path, { users: boxes.filter(([, cb]) => cb.checked).map(([u]) => u) }); }
  catch (e) { showErrors('Not shared', e); return null; }
}
function sharedText(x) { return x.mine ? (x.sharedWith && x.sharedWith.length ? 'Shared with ' + x.sharedWith.join(', ') : '') : 'Shared by ' + (x.savedBy || x.builtBy); }

// ---------------- own admins (no Authentik) ----------------

async function refreshAdmins() {
  if (B.auth !== 'local') return;
  const list = await api('GET', '/api/admins');
  $('#admins-table tbody').replaceChildren(...list.map(n => el('tr', {}, el('td', {}, n, n === B.user ? el('span', { class: 'muted', text: '  (you)' }) : ''),
    el('td', { class: 'num' }, n === B.user ? '' : el('button', { type: 'button', class: 'small', text: 'Set password...', onclick: async () => {
      const pw = el('input', { type: 'password', autocomplete: 'new-password' });
      if (!await dialog('New password for ' + n, [el('p', { text: 'At least 10 characters.' }), pw], [{ text: 'Save', primary: true, value: true }, { text: 'Cancel', value: false }])) return;
      try { await api('POST', '/api/admins/password', { user: n, password: pw.value }); $('#ad-msg').textContent = 'Password changed for ' + n + '.'; }
      catch (e) { showErrors('Not changed', e); }
    } }), ' ', n === B.user ? '' : el('button', { type: 'button', class: 'small danger', text: 'Remove', onclick: async () => {
      if (!await confirmBox('Remove admin', 'Remove ' + n + '? They can no longer sign in.', 'Remove')) return;
      try { await api('DELETE', '/api/admins/' + encodeURIComponent(n)); refreshAdmins(); } catch (e) { showErrors('Not removed', e); }
    } })))));
}
function bindAdmins() {
  if (B.auth !== 'local') return;
  $('#admins-box').hidden = false;
  $('#logout-wrap').hidden = false;
  $('#btn-logout').addEventListener('click', async () => { await api('POST', '/api/logout'); location.href = '/login'; });
  $('#ad-add').addEventListener('click', async () => {
    try { await api('POST', '/api/admins', { user: $('#ad-user').value, password: $('#ad-pass').value });
      $('#ad-user').value = ''; $('#ad-pass').value = ''; $('#ad-msg').textContent = 'Admin added.'; refreshAdmins(); }
    catch (e) { showErrors('Not added', e); }
  });
  $('#ad-mypass-save').addEventListener('click', async () => {
    try { await api('POST', '/api/admins/password', { current: $('#ad-curpass').value, password: $('#ad-mypass').value }); $('#ad-curpass').value = ''; $('#ad-mypass').value = ''; $('#ad-msg').textContent = 'Your password is changed.'; }
    catch (e) { showErrors('Not changed', e); }
  });
}

// ---------------- profiles / open / new / about ----------------

async function profilesDialog() {
  let list = await api('GET', '/api/profiles');
  const name = el('input', { type: 'text', class: 'w200', value: cfg.packageName, placeholder: 'Profile name' });
  const tb = el('tbody');
  const reload = async () => { list = await api('GET', '/api/profiles'); fill(); };
  const fill = () => {
    const mine = list.filter(p => p.mine), shared = list.filter(p => !p.mine);
    const row = p => el('tr', {},
      el('td', { text: p.name }),
      el('td', { class: 'muted', text: when(p.savedAt) + (sharedText(p) ? '  ·  ' + sharedText(p) : '') }),
      el('td', { class: 'num' },
        el('button', { type: 'button', class: 'small', text: 'Load', onclick: async () => {
          const full = await api('GET', '/api/profiles/' + p.id);
          loadConfig(full.config); $('#modal').hidden = true;
          dialog('Profile loaded', el('p', { text: '"' + p.name + '" is loaded. Profiles never hold passwords: enter them again before building (TAK Server certificates keep the server password).' }));
        } }), ' ',
        p.mine ? el('button', { type: 'button', class: 'small', text: 'Share...', onclick: async () => {
          $('#modal').hidden = true;
          await shareDialog('profile', p, '/api/profiles/' + p.id + '/share');
          profilesDialog();
        } }) : '', ' ',
        p.mine ? el('button', { type: 'button', class: 'small danger', text: 'Delete', onclick: async () => {
          await api('DELETE', '/api/profiles/' + p.id); reload();
        } }) : ''));
    const head = t => el('tr', {}, el('th', { colspan: 3, text: t }));
    tb.replaceChildren(head('My profiles'), ...(mine.length ? mine.map(row) : [el('tr', {}, el('td', { colspan: 3, class: 'muted', text: 'None saved yet.' }))]),
      ...(shared.length ? [head('Shared with me'), ...shared.map(row)] : []));
  };
  fill();
  await dialog('Profiles', [
    el('p', { class: 'note', text: 'A profile saves the whole setup: servers, certificates, files, settings and the batch list. Passwords are never saved. Your profiles are yours; use Share to give one to another admin.' }),
    el('div', { class: 'btnrow' }, 'Save this setup as: ', name, el('button', { type: 'button', class: 'primary', text: 'Save', onclick: async () => {
      try { await api('POST', '/api/profiles', { name: name.value, config: cfg }); reload(); }
      catch (e) { showErrors('Not saved', e); }
    } })),
    el('div', { class: 'pickgrid' }, el('table', { class: 'list' }, tb))], [{ text: 'Close' }]);
}

async function openPackage(file) {
  try {
    const r = await upload('/api/open', [file], 'file');
    loadConfig(r.config);
    const msg = [el('p', { text: 'Opened "' + r.config.packageName + '": ' + r.config.servers.length + ' server(s), ' + r.config.files.length + ' file(s), ' + r.config.settings.length + ' setting(s).' })];
    if (r.notes.length) msg.push(el('ul', {}, r.notes.map(n => el('li', { text: n }))));
    dialog('Package opened', msg);
  } catch (e) { showErrors('Could not open the package', e); }
}

function about() {
  dialog('About TDCPC Web', el('div', { class: 'about' },
    el('img', { src: '/static/patch-420.png', alt: 'TDCPC' }),
    el('div', {},
      el('div', { class: 'big', text: 'TDCPC' }),
      el('div', { class: 'sub', text: 'TAK DATA CONNECTION PACKAGE CREATOR' }),
      el('div', { class: 'sub', text: '> Web v' + B.version + '_' }),
      el('p', { text: 'Builds TAK data packages: server connections, certificates, ATAK settings, maps and files, for ATAK, WinTAK and iTAK. Runs on your TAK Server and can publish packages to it.' }),
      el('p', { text: 'Copyright (c) 2026 SECT0101. GNU Affero General Public License v3.0 or later.' }),
      el('p', { class: 'note', text: 'QR encoder: segno (BSD). ATAK settings list from the ATAK-CIV source. Not affiliated with or endorsed by the TAK Product Center.' }))));
}

// ---------------- start ----------------

async function start() {
  try { B = await api('GET', '/api/bootstrap'); }
  catch (e) {
    if (e.status === 401 && !String(e.message).includes('Authentik')) { location.href = '/login'; return; }
    document.body.replaceChildren(el('p', { class: 'errors', text: 'TDCPC Web could not start: ' + e.message })); return;
  }
  B.prefsByKey = {};
  for (const p of B.prefs) if (!B.prefsByKey[p.key]) B.prefsByKey[p.key] = p;
  $('#version').textContent = B.version;
  $('#user').textContent = B.user;
  for (const e of $$('.tak-only')) e.hidden = !B.tak.available;
  $('#sv-tak-note').textContent = B.tak.available ? 'Fills in ' + (B.tak.host || 'this server') + ', its streaming port and CA trust store.' : '';
  if (!B.tak.canPublish) for (const e of $$('#tab-packages .tak-only')) e.hidden = true;

  for (const b of $$('#tabs button')) b.addEventListener('click', () => showTab(b.dataset.tab));
  $('#pkg-name').addEventListener('input', e => { cfg.packageName = e.target.value; changed(); });
  $('#pkg-delete').addEventListener('change', e => { cfg.deleteAfterImport = e.target.checked; changed(); });
  $('#pkg-widget').addEventListener('change', e => { cfg.showConnectionWidget = e.target.checked; changed(); });
  $('#btn-new').addEventListener('click', async () => { if (await confirmBox('New package', 'Clear everything and start a new package?', 'Clear')) loadConfig(newConfig()); });
  $('#btn-open').addEventListener('click', () => $('#open-file').click());
  $('#open-file').addEventListener('change', e => { const f = e.target.files[0]; e.target.value = ''; if (f) openPackage(f); });
  $('#btn-profiles').addEventListener('click', profilesDialog);
  $('#btn-build').addEventListener('click', () => buildPackage(false));
  $('#btn-about').addEventListener('click', about);
  $('#pv-refresh').addEventListener('click', refreshPreview);
  $('#pv-showpw').addEventListener('change', refreshPreview);
  $('#qr-server').addEventListener('change', refreshQr);
  $('#qr-user').addEventListener('input', refreshQr);
  $('#qr-pass').addEventListener('input', refreshQr);
  $('#qr-itak-png').addEventListener('click', () => saveQrPng('itak'));
  $('#qr-atak-png').addEventListener('click', () => saveQrPng('atak'));
  $('#pk-tak-refresh').addEventListener('click', refreshTakPackages);
  bindServerForm(); bindTakUsers(); bindBackup(); bindRestartAndLog(); bindOnboard(); bindFiles(); bindQuick(); bindAll(); bindBatch(); bindSettings(); bindAdmins();

  let last = null;
  try { last = JSON.parse(localStorage.getItem(LAST_KEY) || 'null'); } catch (_) {}
  loadConfig(last || newConfig());
  if (B.tak.available) loadTakCerts().then(refreshBatch).catch(() => {});
}

document.addEventListener('DOMContentLoaded', start);

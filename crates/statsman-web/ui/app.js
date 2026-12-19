// Stream titles, user agents and the like come from strangers: they are only
// ever inserted as text, never as HTML.
import { lineChart } from '/chart.js';

const $ = selector => document.querySelector(selector);
const number = new Intl.NumberFormat();

function el(tag, options = {}, ...children) {
  const node = Object.assign(document.createElement(tag), options);
  node.append(...children.filter(c => c !== null && c !== undefined));
  return node;
}

// An icon from ui/icons.
function icon(name, className = 'icon') {
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  const use = document.createElementNS('http://www.w3.org/2000/svg', 'use');
  use.setAttribute('href', `#i-${name}`);
  svg.setAttribute('class', className);
  svg.setAttribute('aria-hidden', 'true');
  svg.append(use);
  return svg;
}

// options: {icon, onclick, ...}
function button(text, { icon: name, ...options }) {
  return el('button', options, icon(name), text);
}

// Row buttons show only their icon; the label is the tooltip.
function actions(...buttons) {
  return actionsFor('actions', buttons);
}
// The same, but only administrators see them.
function adminActions(...buttons) {
  return actionsFor('actions admin', buttons);
}
function actionsFor(className, buttons) {
  return el('span', { className }, ...buttons.filter(Boolean).map(([text, { icon: name, ...options }]) => {
    const node = el('button', { title: text, ...options }, icon(name));
    node.setAttribute('aria-label', text);
    return node;
  }));
}

async function api(path, { method = 'GET', body } = {}) {
  const options = { method };
  if (body) {
    options.headers = { 'Content-Type': 'application/json' };
    options.body = JSON.stringify(body);
  }
  const response = await fetch(`/api${path}`, options);
  const data = await response.json().catch(() => ({ error: `HTTP ${response.status}` }));
  if (response.status === 401 && path !== '/login' && !path.startsWith('/passkey/')) showLogin();
  if (data.confirm) {
    await confirmIdentity();
    return api(path, { method, body });
  }
  if (!response.ok) throw new Error(data.error);
  return data;
}

const when = t => t ? new Date(t * 1000).toLocaleString(undefined, { dateStyle: 'short', timeStyle: 'medium' }) : '';
// Just the time for today, with the date only when it matters.
const clock = t => t && new Date(t * 1000).toDateString() === new Date().toDateString()
  ? new Date(t * 1000).toLocaleTimeString(undefined, { timeStyle: 'medium' }) : when(t);
const count = n => n === null || n === undefined ? '–' : number.format(n);

function duration(seconds) {
  const [d, h, m] = [Math.floor(seconds / 86400), Math.floor(seconds / 3600) % 24, Math.floor(seconds / 60) % 60];
  return d ? `${d}d ${h}h` : h ? `${h}h ${m}m` : m ? `${m}m ${Math.floor(seconds) % 60}s` : `${Math.floor(seconds)}s`;
}

// columns: [heading, cell(row) -> string or node, class]
function table(target, columns, rows, empty, rowClass = () => '') {
  target.replaceChildren(
    el('thead', {}, el('tr', {}, ...columns.map(([name, , cls]) => el('th', { textContent: name, className: cls ?? '' })))),
    el('tbody', {}, ...rows.map(row => el('tr', { className: rowClass(row) },
      ...columns.map(([, cell, cls]) => el('td', { className: cls ?? '' }, cell(row)))))));
  if (!rows.length) target.tBodies[0].append(el('tr', {}, el('td', { colSpan: columns.length, className: 'muted', textContent: empty })));
}

// Asks before something that can't be undone, or shows a problem.
function ask(title, text, action) {
  const dialog = $('#ask');
  dialog.querySelector('h2').textContent = title;
  dialog.querySelector('p').textContent = text;
  dialog.querySelector('[value=yes]').textContent = action ?? '';
  dialog.querySelector('[value=yes]').hidden = !action;
  dialog.querySelector('[value=no]').textContent = action ? 'Cancel' : 'Close';
  dialog.returnValue = 'no';
  dialog.showModal();
  return new Promise(done => dialog.addEventListener('close', () => done(dialog.returnValue === 'yes'), { once: true }));
}
const showProblem = problem => ask('That did not work', problem.message);

// ---- login ----

function showLogin() {
  watching++;
  for (const dialog of document.querySelectorAll('dialog[open]')) dialog.close();
  $('#app').hidden = true;
  $('#login').hidden = false;
  const name = $('#login').elements.username;
  name.value ||= localStorage.getItem('user') ?? '';
  (name.value ? $('#login').elements.password : name).focus();
}

// Runs a form's action and shows any problem inside that form.
function onSubmit(form, action) {
  form.addEventListener('submit', async e => {
    e.preventDefault();
    const error = form.querySelector('.error');
    const button = form.querySelector('button.primary');
    error.textContent = '';
    button.disabled = true;
    try {
      await action(Object.fromEntries(new FormData(form)));
    } catch (problem) {
      error.textContent = problem.message;
    } finally {
      button.disabled = false;
    }
  });
}

onSubmit($('#login'), async form => {
  const code = $('#login-code');
  if (code.hidden) delete form.code;
  const { need_code } = await api('/login', { method: 'POST', body: form });
  if (need_code) {
    code.hidden = false;
    code.querySelector('input').focus();
    return;
  }
  await loggedIn();
});

async function loggedIn() {
  localStorage.setItem('user', $('#login').elements.username.value);
  $('#login').elements.password.value = '';
  $('#login').elements.code.value = '';
  $('#login-code').hidden = true;
  await start();
}

$('#passkey-login').addEventListener('click', async () => {
  const form = $('#login');
  const error = form.querySelector('.error');
  error.textContent = '';
  if (!form.elements.username.reportValidity()) return;
  try {
    const { id, options } = await api('/passkey/start', { method: 'POST', body: { username: form.elements.username.value } });
    const credential = await passkey('get', options);
    await api('/passkey/finish', { method: 'POST', body: { id, credential } });
    await loggedIn();
  } catch (problem) {
    error.textContent = problem.message;
  }
});

async function logOut() {
  await api('/logout', { method: 'POST', body: {} }).catch(() => {});
  showLogin();
}

// ---- passkeys and security keys ----

const toBytes = text => Uint8Array.from(atob(text.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
const toText = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

// Asks the browser to make ('create') or use ('get') a passkey.
async function passkey(action, { publicKey }) {
  if (!window.PublicKeyCredential) throw new Error('This browser cannot use passkeys here. Open the page over HTTPS in a current browser.');
  const withIds = list => list?.map(c => ({ ...c, id: toBytes(c.id) }));
  publicKey.challenge = toBytes(publicKey.challenge);
  if (publicKey.user) publicKey.user.id = toBytes(publicKey.user.id);
  publicKey.excludeCredentials = withIds(publicKey.excludeCredentials) ?? [];
  if (publicKey.allowCredentials) publicKey.allowCredentials = withIds(publicKey.allowCredentials);
  let result;
  try {
    result = await navigator.credentials[action]({ publicKey });
  } catch (problem) {
    if (problem.name === 'InvalidStateError') throw new Error('This passkey or security key is already added.');
    if (/certificate/i.test(problem.message)) throw new Error('The browser only allows passkeys on sites with a trusted certificate. Set your own certificate in Settings, or use https://localhost on this computer.');
    if (problem.name === 'NotAllowedError') throw new Error('Cancelled, or it took too long. Please try again.');
    throw problem;
  }
  const { response } = result;
  const parts = ['clientDataJSON', 'attestationObject', 'authenticatorData', 'signature', 'userHandle'];
  return {
    id: result.id, rawId: toText(result.rawId), type: result.type, extensions: {},
    response: Object.fromEntries(parts.filter(p => response[p]).map(p => [p, toText(response[p])])),
  };
}

// ---- confirming a sensitive change ----

// Asks for the password, code or passkey again. Throws if that is cancelled.
async function confirmIdentity() {
  const account = await api('/account');
  const dialog = $('#confirm'), form = $('#confirm-form'), key = $('#confirm-passkey');
  const here = account.passkeys.some(k => k.site === location.hostname);
  form.reset();
  form.querySelector('.error').textContent = '';
  form.querySelector('.with-password').hidden = !account.password;
  form.elements.password.required = account.password;
  $('#confirm-code').hidden = !account.totp || !account.password;
  form.elements.code.required = account.totp && account.password;
  form.querySelector('button.primary').hidden = !account.password;
  key.hidden = !here;
  let confirmed = false;
  const done = () => { confirmed = true; dialog.close(); };
  confirmWith = async body => {
    await api('/account/confirm', { method: 'POST', body });
    done();
  };
  key.onclick = async () => {
    try {
      const { id, options } = await api('/account/confirm/start', { method: 'POST', body: {} });
      await api('/account/confirm/finish', { method: 'POST', body: { id, credential: await passkey('get', options) } });
      done();
    } catch (problem) {
      form.querySelector('.error').textContent = problem.message;
    }
  };
  dialog.showModal();
  await new Promise(closed => dialog.addEventListener('close', closed, { once: true }));
  if (!confirmed) throw new Error('Not changed: you did not confirm that it is you.');
}
let confirmWith = null;
onSubmit($('#confirm-form'), form => confirmWith({ password: form.password, code: form.code || null }));
$('#confirm-cancel').addEventListener('click', () => $('#confirm').close());

// ---- first login ----

async function chooseFirstPassword() {
  const account = await api('/account');
  $('#first-form').reset();
  $('#first-email').hidden = Boolean(account.email);
  $('#first-email input').required = !account.email;
  // The login page stays behind the dialog as its background.
  $('#login').hidden = false;
  $('#first').showModal();
}
$('#first').addEventListener('cancel', e => e.preventDefault());
$('#first-logout').addEventListener('click', logOut);
onSubmit($('#first-form'), async form => {
  if (form.password !== form.again) throw new Error('The two passwords are not the same.');
  await api('/account/password', { method: 'POST', body: { password: form.password, email: form.email || null } });
  $('#first-form').reset();
  $('#first').close();
  await start();
});

// ---- my account ----

async function loadAccount() {
  const a = await api('/account');
  $('#account-title span').textContent = a.user;
  $('#account-who').textContent = `${a.email ?? 'No email'} · ${a.role === 'admin' ? 'Administrator' : 'Staff'}`;
  table($('#passkeys'), [
    ['Name', k => el('span', { className: 'with-icon' }, icon('key', 'icon kind'), k.name)],
    ['Works on', k => k.site],
    ['Added', k => when(k.created), 'nowrap'],
    ['Last used', k => k.last_used ? when(k.last_used) : 'never', 'nowrap'],
    ['', k => actions(['Remove', { icon: 'delete', type: 'button', className: 'risky', onclick: () => removePasskey(k) }]), 'nowrap'],
  ], a.passkeys, 'No passkeys yet.');
  $('#passkey-problem').textContent = a.passkey_problem ?? '';
  $('#passkey-problem').hidden = !a.passkey_problem;
  $('#passkey-form').hidden = Boolean(a.passkey_problem);
  $('#passwordless').checked = !a.password;
  $('#passwordless').disabled = a.password && !a.passkeys.length;
  $('#totp-state').textContent = a.totp ? 'On' : 'Off';
  $('#totp-state').classList.toggle('good', a.totp);
  $('#totp-switch').replaceChildren(icon(a.totp ? 'close' : 'phone'), a.totp ? 'Turn off' : 'Set up');
  $('#totp-switch').onclick = a.totp ? removeTotp : startTotp;
  $('#totp-switch').hidden = false;
  $('#totp-form').hidden = true;
  $('#current-password').hidden = !a.password;
  $('#current-password input').required = a.password;
}

$('#open-account').addEventListener('click', async () => {
  try {
    await loadAccount();
    $('#password-form').reset();
    $('#passkey-form').reset();
    $('#password-saved').textContent = '';
    for (const error of $('#account').querySelectorAll('.error')) error.textContent = '';
    $('#account').showModal();
    $('#account').scrollTop = 0;
  } catch (problem) {
    showProblem(problem);
  }
});
$('#close-account').addEventListener('click', () => $('#account').close());

onSubmit($('#passkey-form'), async form => {
  const { id, options } = await api('/account/passkeys/start', { method: 'POST', body: {} });
  const credential = await passkey('create', options);
  await api('/account/passkeys/finish', { method: 'POST', body: { id, name: form.name, credential } });
  $('#passkey-form').reset();
  await loadAccount();
});

async function removePasskey(key) {
  if (!await ask(`Remove ${key.name}?`, 'You cannot log in with it any more. It may still be listed in your password manager or on the key.', 'Remove')) return;
  await api(`/account/passkeys/${key.id}`, { method: 'DELETE' }).catch(showProblem);
  await loadAccount();
}

$('#passwordless').addEventListener('change', async e => {
  const on = e.target.checked;
  if (!on || await ask('Turn off your password?', 'From now on only your passkeys and security keys can log you in. Add a second one in case you lose the first. If you lose them all, an administrator can reset your login, also from the desktop app.', 'Turn off password')) {
    await api('/account/passwordless', { method: 'POST', body: { on } }).catch(showProblem);
  }
  await loadAccount();
});

let totpId = null;

async function startTotp() {
  try {
    const { id, secret, qr } = await api('/account/totp/start', { method: 'POST', body: {} });
    totpId = id;
    const form = $('#totp-form');
    form.reset();
    form.querySelector('.error').textContent = '';
    form.querySelector('img').src = `data:image/svg+xml,${encodeURIComponent(qr)}`;
    form.querySelector('code').textContent = secret.match(/.{1,4}/g).join(' ');
    form.hidden = false;
    $('#totp-switch').hidden = true;
    form.elements.code.focus();
  } catch (problem) {
    showProblem(problem);
  }
}

onSubmit($('#totp-form'), async form => {
  const result = await api('/account/totp/finish', { method: 'POST', body: { id: totpId, code: form.code } });
  if (!result.ok) {
    totpId = result.id;
    throw new Error('That code is not right. Check that the phone shows the correct time, and try the next code.');
  }
  await loadAccount();
});

async function removeTotp() {
  if (!await ask('Turn off the authenticator app?', 'Your password alone will be enough to log in.', 'Turn off')) return;
  await api('/account/totp', { method: 'DELETE' }).catch(showProblem);
  await loadAccount();
}

onSubmit($('#password-form'), async form => {
  $('#password-saved').textContent = '';
  if (form.password !== form.again) throw new Error('The two passwords are not the same.');
  await api('/account/password', { method: 'POST', body: { current: form.current || null, password: form.password } });
  $('#password-form').reset();
  $('#password-saved').textContent = 'Password changed. Your other devices are logged out.';
});

$('#logout').addEventListener('click', logOut);

// ---- overview ----

let state = null;
let selected = null; // {kind: 'servers' | 'mounts', id}
let hours = 6;
let asTable = false;

const TYPES = { dnas: 'Mcaster1DNAS', icecast2: 'Icecast2', shoutcast2: 'SHOUTcast v2', steamcast: 'Steamcast' };

// Which software a server runs, at a glance.
function serverLabel(server, content) {
  const badge = icon(`server-${server.type}`, content ? 'badge' : 'badge small');
  content ??= server.name;
  return el('span', { className: 'with-icon', title: TYPES[server.type] }, badge, content);
}

function serverByName(name) {
  const server = state.servers.find(s => s.name === name);
  return server ? serverLabel(server) : name ?? '';
}

function status(server) {
  const [cls, text] = !server.enabled ? ['', 'Disabled']
    : server.error ? ['bad', 'Down']
    : server.last_ok ? ['good', 'Up'] : ['', 'Waiting'];
  return el('span', { className: `status ${cls}`, textContent: text, title: server.error ?? '' });
}

function pick(kind, row, text) {
  return el('button', { className: 'link', textContent: text, onclick: () => { selected = { kind, id: row.id }; render(); loadHistory(); } });
}

const isSelected = kind => row => selected?.kind === kind && selected.id === row.id ? 'selected' : '';

function render() {
  const up = state.servers.filter(s => s.enabled && !s.error && s.last_ok);
  const live = up.flatMap(s => s.mounts.filter(m => m.live));
  $('#tiles').replaceChildren(...[
    ['listeners', 'Listeners now', count(up.reduce((sum, s) => sum + (s.listeners ?? 0), 0))],
    ['mount', 'Live mounts', count(live.length)],
    ['servers', 'Servers up', `${up.length} of ${state.servers.filter(s => s.enabled).length}`],
  ].map(([name, label, value]) => el('div', { className: 'tile' }, el('b', { textContent: value }), el('span', {}, icon(name), label))));

  $('#collect').replaceChildren(icon(state.collecting ? 'stop' : 'play'), state.collecting ? 'Stop collecting' : 'Start collecting');
  table($('#servers'), [
    ['Server', s => serverLabel(s, el('span', { className: 'stack' }, pick('servers', s, s.name), el('small', { className: 'muted', textContent: TYPES[s.type] })))],
    ['Status', status, 'nowrap'],
    ['Listeners', s => count(s.error ? null : s.listeners), 'num'],
    ['Live mounts', s => count(s.error ? null : s.mounts.filter(m => m.live).length), 'num'],
    ['Address', s => el('span', { textContent: s.url.replace(/^https:\/\//, ''), title: s.url })],
    ['Every', s => `${s.interval_s}s`, 'num'],
    ['Listener IPs', s => s.type === 'steamcast' ? 'Not available' : s.admin_user ? 'Collected' : 'Needs login'],
    ['Last answer', s => el('span', { textContent: clock(s.last_ok), title: when(s.last_ok) }), 'nowrap'],
    ['', s => adminActions(
      ['Edit', { icon: 'edit', onclick: () => openServerForm(s) }],
      [s.enabled ? 'Disable' : 'Enable', { icon: s.enabled ? 'pause' : 'play', onclick: () => change(`/servers/${s.id}`, 'PATCH', { enabled: !s.enabled }) }],
      ['Delete', { icon: 'delete', className: 'risky', onclick: () => deleteServer(s) }],
    ), 'nowrap'],
  ], state.servers, 'No servers yet. Add one to start collecting.', isSelected('servers'));

  const many = state.servers.length > 1;
  const mounts = state.servers.flatMap(s => s.mounts.map(m => ({ ...m, server: s })))
    .sort((a, b) => b.live - a.live || (b.listeners ?? 0) - (a.listeners ?? 0) || a.mount.localeCompare(b.mount));
  table($('#mounts'), [
    ['Mount', m => el('span', { className: 'with-icon' }, icon(m.type?.startsWith('video') ? 'video' : 'mount', 'icon kind'), pick('mounts', m, m.mount))],
    ...(many ? [['Server', m => serverLabel(m.server)]] : []),
    ['Status', m => el('span', { className: `status ${m.live && !m.server.error ? 'good' : ''}`, textContent: m.server.error ? 'Unknown' : m.live ? 'Live' : 'Idle' }), 'nowrap'],
    ['Listeners', m => count(m.server.error ? null : m.listeners), 'num'],
    ['Peak', m => count(m.peak), 'num'],
    ['kbps', m => count(m.bitrate_kbps), 'num'],
    ['Type', m => m.type],
    ['Now playing', m => m.title ? el('span', { className: 'with-icon' }, icon('song', 'icon kind'), m.title) : ''],
  ], mounts, 'No mounts seen yet.', isSelected('mounts'));
}

async function deleteServer(server) {
  const sure = await ask(`Delete ${server.name}?`,
    `This permanently deletes all its history: samples, songs, listener sessions and events. Uploads, bans and reserved slots set only for this server go too.\n\nTo stop collecting but keep the history, use Disable instead.`,
    'Delete server and history');
  if (!sure) return;
  if (editing?.id === server.id) serverForm.hidden = true;
  if (selected && (selected.kind === 'servers' ? selected.id === server.id : server.mounts.some(m => m.id === selected.id))) clearSelection();
  await change(`/servers/${server.id}`, 'DELETE');
}

function clearSelection() {
  selected = null;
  historyRequest++;
  historyLoaded = 0;
  $('#history-title').textContent = 'History';
  for (const part of ['#charts', '#details', '#songs']) $(part).replaceChildren();
}

async function change(path, method, body) {
  try {
    await api(path, { method, body });
    await refresh();
  } catch (problem) {
    showProblem(problem);
  }
}

$('#collect').addEventListener('click', () => change('/collector', 'POST', { running: !state.collecting }));
const serverForm = $('#server-form');
let editing = null; // the server being changed, or null when adding one

function openServerForm(server) {
  editing = server;
  serverForm.reset();
  serverForm.hidden = false;
  serverForm.querySelector('.error').textContent = '';
  const { name, type, url, admin_password } = serverForm.elements;
  for (const field of [name, type, url]) field.disabled = server !== null;
  admin_password.placeholder = server?.admin_user ? 'unchanged' : '';
  if (server) {
    for (const key of ['name', 'type', 'url', 'interval_s', 'admin_user', 'ban_file']) {
      serverForm.elements[key].value = server[key] ?? '';
    }
  }
  updateBanField();
  updateHttpNotice();
  serverForm.scrollIntoView({ block: 'nearest' });
}

function updateHttpNotice() {
  const { url, admin_password } = serverForm.elements;
  $('#http-notice').hidden = !(url.value.trim().toLowerCase().startsWith('http://') && (admin_password.value || editing?.admin_user));
}
serverForm.addEventListener('input', updateHttpNotice);

function updateBanField() {
  const { type, ban_file } = serverForm.elements;
  ban_file.closest('label').hidden = !['dnas', 'icecast2'].includes(type.value);
}

serverForm.elements.type.addEventListener('change', updateBanField);
$('#add').addEventListener('click', () => openServerForm(null));
$('#cancel').addEventListener('click', () => { serverForm.hidden = true; });
onSubmit(serverForm, async form => {
  form.interval_s = Number(form.interval_s);
  if (editing && !form.admin_password) {
    // Changing only the user name needs the password too.
    if (form.admin_user === (editing.admin_user ?? '')) delete form.admin_user;
    delete form.admin_password;
  }
  if (editing && !['dnas', 'icecast2'].includes(editing.type)) delete form.ban_file;
  if (editing) await api(`/servers/${editing.id}`, { method: 'PATCH', body: form });
  else await api('/servers', { method: 'POST', body: form });
  serverForm.hidden = true;
  await refresh();
});

// ---- history ----

let historyLoaded = 0;
let historyRequest = 0;

async function loadHistory() {
  if (!selected) return;
  const target = selected, request = ++historyRequest, now = Date.now() / 1000;
  $('#charts').classList.add('loading');
  try {
    const [history, songs, report] = await Promise.all([
      api(`/${target.kind}/${target.id}/history?hours=${hours}`),
      target.kind === 'mounts' ? api(`/mounts/${target.id}/songs`) : null,
      api('/report'),
    ]);
    if (request !== historyRequest) return; // something else was picked meanwhile
    historyLoaded = now;
    const server = state.servers.find(s => target.kind === 'servers' ? s.id === target.id : s.mounts.some(m => m.id === target.id));
    const mount = server?.mounts.find(m => target.kind === 'mounts' && m.id === target.id);
    $('#history-title').textContent = `History: ${mount?.mount ?? server?.name ?? ''}`;
    drawHistory(history, now, server?.interval_s ?? 30);
    drawDetails(report, target);
    drawSongs(songs);
  } finally {
    if (request === historyRequest) $('#charts').classList.remove('loading');
  }
}

function drawHistory({ bucket_s, points }, now, interval) {
  const decimal = new Intl.NumberFormat(undefined, { maximumFractionDigits: 1 });
  const step = bucket_s ?? interval;
  const rows = points.map(([t, avg, peak, , sent], i) => {
    const seconds = bucket_s ?? (i ? t - points[i - 1][0] : 0);
    return { t, avg, peak, kbps: sent === null || !seconds ? null : sent * 8 / 1000 / seconds };
  });
  if (asTable) {
    const list = el('table');
    table(list, [
      ['Time', r => when(r.t), 'nowrap'],
      ...(bucket_s ? [['Average listeners', r => r.avg === null ? '–' : decimal.format(r.avg), 'num'], ['Peak listeners', r => count(r.peak), 'num']]
        : [['Listeners', r => count(r.peak), 'num']]),
      ['Sent to listeners (kbps)', r => r.kbps === null ? '–' : decimal.format(r.kbps), 'num'],
    ], [...rows].reverse(), 'No data for this period yet');
    $('#charts').replaceChildren(el('div', { className: 'scroll' }, list));
    return;
  }
  const common = { from: now - hours * 3600, to: now, maxGap: step * 3 };
  const charts = [
    lineChart({
      ...common, whole: true, title: bucket_s ? 'Listeners (average)' : 'Listeners',
      points: rows.map(r => ({ t: r.t, y: r.avg, tip: bucket_s ? [`${decimal.format(r.avg ?? 0)} average`, `peak ${count(r.peak)}`] : [count(r.peak), 'listeners'] })),
    }),
    lineChart({
      ...common, title: 'Sent to listeners (kbps)',
      points: rows.map(r => ({ t: r.t, y: r.kbps, tip: [`${decimal.format(r.kbps ?? 0)} kbps`, 'sent'] })),
    }),
  ];
  $('#charts').replaceChildren(...charts);
}

const label = key => key.replace(/[_-]/g, ' ');

// Everything the server reported about the selected server or mount.
function drawDetails(report, target) {
  const all = target.kind === 'servers' ? report.servers : [...report.mounts, ...report.idle_mounts];
  const item = all.find(i => i.id === target.id);
  const open = $('#details details')?.open ?? false;
  $('#details').replaceChildren();
  if (!item) return;
  const { raw, songs, ...known } = item;
  const times = ['started', 'last_ok', 'first_seen'];
  const rows = Object.entries({ ...raw, ...known }).filter(([, v]) => v !== null && v !== '');
  const list = el('table');
  table(list, [
    ['Field', ([key]) => label(key), 'nowrap'],
    ['Value', ([key, v]) => times.includes(key) ? when(v) : typeof v === 'object' ? JSON.stringify(v) : String(v)],
  ], rows, 'Nothing reported yet.');
  $('#details').append(el('details', { open }, el('summary', { textContent: `All details (${rows.length})` }), el('div', { className: 'scroll' }, list)));
}

function drawSongs(songs) {
  $('#songs').replaceChildren();
  if (!songs) return;
  const list = el('table');
  table(list, [
    ['Started', s => when(s.start), 'nowrap'],
    ['Song', s => s.title],
    ['Played for', s => s.end ? duration(s.end - s.start) : 'playing now', 'nowrap'],
    ['Listeners at start', s => count(s.listeners), 'num'],
  ], songs, 'No songs recorded yet.');
  $('#songs').append(el('h2', {}, icon('song'), 'Songs'), el('div', { className: 'scroll' }, list));
}

$('#ranges').addEventListener('click', e => {
  if (!e.target.dataset.hours) return;
  hours = Number(e.target.dataset.hours);
  for (const b of $('#ranges').children) b.setAttribute('aria-pressed', b === e.target);
  loadHistory();
});
$('#as-table').addEventListener('click', e => {
  asTable = !asTable;
  e.target.setAttribute('aria-pressed', asTable);
  loadHistory();
});

// ---- listeners and log ----

onSubmit($('#search'), searchListeners);

async function searchListeners() {
  const form = new FormData($('#search'));
  const rows = await api(`/listeners?${new URLSearchParams({ ip: form.get('ip'), online: form.has('online') })}`);
  const noLogin = state.servers.filter(s => !s.admin_user && s.type !== 'steamcast').map(s => s.name);
  $('#listener-note').textContent = [
    rows.length === 500 ? 'Showing the newest 500.' : `${number.format(rows.length)} found.`,
    noLogin.length ? `Not collected without an admin login: ${noLogin.join(', ')}.` : '',
  ].join(' ');
  table($('#sessions'), [
    ['IP', r => r.ip, 'nowrap'],
    ['', r => actions(
      ['Ban', { icon: 'ban', className: 'risky', onclick: () => startRule('ban', r.ip) }],
      ['Reserve a slot', { icon: 'reserve', onclick: () => startRule('reserve', r.ip) }],
    ), 'nowrap'],
    ['Mount', r => r.mount],
    ['Server', r => serverByName(r.server)],
    ['Connected', r => when(r.connected), 'nowrap'],
    ['Stayed', r => duration((r.disconnected ?? r.last_seen) - r.connected) + (r.disconnected ? '' : ' (online)'), 'nowrap'],
    ['Player', r => r.user_agent],
    ['Referer', r => r.referer],
    ['User', r => r.username],
    ['Client ID', r => String(r.client_id), 'num'],
    ['Last seen', r => when(r.last_seen), 'nowrap'],
    ['Lag (bytes)', r => count(r.lag), 'num'],
  ], rows, 'No listeners found.');
}

async function loadRules() {
  const select = $('#rule-form').elements.server_id;
  const chosen = select.value;
  select.replaceChildren(new Option('All servers', ''), ...state.servers.map(s => new Option(s.name, s.id)));
  select.value = chosen;
  const names = Object.fromEntries(state.servers.map(s => [s.id, s.name]));
  table($('#rules'), [
    ['Address', r => r.address, 'nowrap'],
    ['Rule', r => el('span', { className: 'with-icon' }, icon(r.kind), r.kind === 'ban' ? 'Banned' : 'Reserved slot'), 'nowrap'],
    ['Server', r => r.server_id ? names[r.server_id] : 'All servers'],
    ['State', r => el('div', {}, ...r.state.map(s => el('div', {},
      el('span', { className: `status ${s.active ? 'good' : ''}`, textContent: `${s.server}: ${s.active ? 'active' : s.problem ? 'not active' : 'waiting'}` }),
      s.problem ? el('div', { className: 'muted', textContent: s.problem }) : null)))],
    ['Note', r => r.note],
    ['Added', r => when(r.created), 'nowrap'],
    ['', r => button('Remove', { icon: 'delete', onclick: async () => { await change(`/rules/${r.id}`, 'DELETE'); await loadRules(); } })],
  ], await api('/rules'), 'No bans or reserved slots yet.');
}

function startRule(kind, address) {
  showView('access');
  const { elements } = $('#rule-form');
  elements.kind.value = kind;
  elements.address.value = address;
  elements.note.focus();
}

onSubmit($('#rule-form'), async form => {
  await api('/rules', { method: 'POST', body: { ...form, server_id: form.server_id ? Number(form.server_id) : null } });
  $('#rule-form').elements.address.value = '';
  $('#rule-form').elements.note.value = '';
  await loadRules();
});

async function fillUploadForm() {
  const { template, server_id } = $('#upload-form').elements;
  const chosen = [template.value, server_id.value];
  const list = await api('/templates');
  template.replaceChildren(...list.map(t => new Option(`${t.name}: ${t.purpose}`, t.name)), new Option('Database backup', ''));
  server_id.replaceChildren(new Option('All servers', ''), ...state.servers.map(s => new Option(s.name, s.id)));
  if (chosen[0] || template.dataset.filled) template.value = chosen[0];
  template.dataset.filled = 'yes';
  server_id.value = chosen[1];
}

// Backups go to a folder, cover everything, and run much less often.
$('#upload-form').elements.template.addEventListener('change', e => {
  const { target, server_id, every } = $('#upload-form').elements;
  const backup = e.target.value === '';
  target.placeholder = backup ? 'host:/backup/folder' : 'host:/path/stats.html';
  server_id.closest('label').hidden = backup;
  every.value = backup ? 1440 : 5;
});

onSubmit($('#upload-form'), async form => {
  const backup = form.template === '';
  await api('/uploads', { method: 'POST', body: {
    name: form.name, target: form.target, method: form.method, interval_s: Number(form.every) * 60,
    template: backup ? null : form.template,
    server_id: backup || !form.server_id ? null : Number(form.server_id),
  } });
  $('#upload-form').elements.name.value = '';
  $('#upload-form').elements.target.value = '';
  await loadUploads();
});

async function deleteUpload(upload) {
  if (!await ask(`Delete ${upload.name}?`, 'It will not be sent any more. Files already sent stay where they are.', 'Delete upload')) return;
  await api(`/uploads/${upload.id}`, { method: 'DELETE' }).catch(showProblem);
  await loadUploads();
}

async function loadUploads() {
  const update = (u, body) => async () => {
    try {
      await api(`/uploads/${u.id}`, { method: 'PATCH', body });
      await loadUploads();
    } catch (problem) {
      showProblem(problem);
    }
  };
  table($('#upload-list'), [
    ['Name', u => u.name],
    ['What', u => el('span', { className: 'with-icon' }, icon(u.kind === 'backup' ? 'database' : 'page', 'icon kind'), u.kind === 'backup' ? 'Database backup'
      : el('a', { href: `/api/uploads/${u.id}/preview`, target: '_blank', rel: 'noopener', textContent: u.template, title: 'Preview' }))],
    ['To', u => u.target],
    ['By', u => u.method],
    ['Every', u => duration(u.interval_s), 'nowrap'],
    ['Status', u => {
      const [cls, text] = !u.enabled ? ['', 'Disabled'] : u.waiting ? ['', 'Waiting']
        : u.error ? ['bad', 'Failed'] : ['good', 'OK'];
      return el('div', {}, el('span', { className: `status ${cls}`, textContent: text }),
        u.enabled && u.error ? el('div', { className: 'muted', textContent: u.error }) : null);
    }],
    ['Last sent', u => when(u.last_ok), 'nowrap'],
    ['', u => adminActions(
      u.enabled && ['Send now', { icon: 'send', onclick: update(u, { run_now: true }) }],
      [u.enabled ? 'Disable' : 'Enable', { icon: u.enabled ? 'pause' : 'play', onclick: update(u, { enabled: !u.enabled }) }],
      ['Delete', { icon: 'delete', className: 'risky', onclick: () => deleteUpload(u) }],
    ), 'nowrap'],
  ], await api('/uploads'), 'No uploads yet.');
}

const EVENT_ICONS = {
  down: 'down', up: 'up', restart: 'restart', kicked: 'kick', ban_error: 'down', listener_error: 'down',
  upload_failed: 'down', upload_works: 'up',
};

async function loadEvents() {
  table($('#events'), [
    ['Time', e => when(e.ts), 'nowrap'],
    ['Server', e => serverByName(e.server)],
    ['Event', e => {
      const name = EVENT_ICONS[e.kind] ?? 'details';
      return el('span', { className: `with-icon event ${name}` }, icon(name), e.kind.replace('_', ' '));
    }, 'nowrap'],
    ['Details', e => e.message],
  ], await api('/events'), 'Nothing has happened yet.');
}

function showView(view) {
  for (const b of $('nav').children) b.dataset.view === view ? b.setAttribute('aria-current', 'page') : b.removeAttribute('aria-current');
  for (const m of document.querySelectorAll('main')) m.hidden = m.id !== view;
  ({ listeners: searchListeners, access: loadRules, uploads: () => { if (me.admin) fillUploadForm(); loadUploads(); }, staff: loadStaff, log: loadEvents })[view]?.();
}

$('nav').addEventListener('click', e => {
  const view = e.target.closest('button')?.dataset.view;
  if (view) showView(view);
});

// ---- settings ----

const settingsForm = $('#settings-form');
let webEnabled = true;

$('#open-settings').addEventListener('click', async () => {
  try {
    const { file, settings: s } = await api('/settings');
    const values = {
      web_remote: s.web.remote ? 'yes' : 'no', web_port: s.web.port,
      web_names: s.web.names.join(', '), web_cert: s.web.cert, web_key: s.web.key,
      db_host: s.database.host, db_port: s.database.port, db_socket: s.database.socket,
      db_user: s.database.user, db_password: '', db_no_password: !s.database.has_password, db_name: s.database.name,
      raw_days: s.raw_days, five_minute_days: s.five_minute_days, listener_days: s.listener_days, ssh_config: s.ssh_config,
      backup_passphrase: '', backup_again: '',
    };
    showPassphraseState(s.has_backup_passphrase);
    for (const [name, value] of Object.entries(values)) {
      const field = settingsForm.elements[name];
      if (field.type === 'checkbox') field.checked = value; else field.value = value;
    }
    settingsForm.elements.db_password.placeholder = s.database.has_password ? 'unchanged' : '';
    updatePasswordField();
    settingsForm.querySelector('.error').textContent = '';
    $('#settings-file').textContent = file;
    $('#version').textContent = state.version;
    $('#settings-saved').textContent = '';
    $('#restart').hidden = true;
    webEnabled = s.web.enabled;
    await loadWebState();
    $('#settings').showModal();
    $('#settings').scrollTop = 0;
  } catch (problem) {
    showProblem(problem);
  }
});
$('#close-settings').addEventListener('click', () => $('#settings').close());

function showPassphraseState(set) {
  $('#passphrase-state').textContent = set ? 'Passphrase set' : 'Not set: no backups yet';
  $('#passphrase-state').classList.toggle('good', set);
}

function updatePasswordField() {
  const { db_password, db_no_password } = settingsForm.elements;
  db_password.disabled = db_no_password.checked;
  if (db_no_password.checked) db_password.value = '';
}
settingsForm.elements.db_no_password.addEventListener('change', updatePasswordField);

onSubmit(settingsForm, async f => {
  $('#settings-saved').textContent = '';
  // Start and Stop may have been used since the dialog was opened.
  webEnabled = (await api('/web')).enabled;
  if (f.backup_passphrase !== f.backup_again) throw new Error('The two backup passphrases are not the same.');
  const database = { host: f.db_host, port: Number(f.db_port), socket: f.db_socket, user: f.db_user, name: f.db_name };
  // Left out means: keep the password as it is.
  if (f.db_no_password) database.password = '';
  else if (f.db_password) database.password = f.db_password;
  const { restart } = await api('/settings', { method: 'PUT', body: {
    database,
    web: {
      enabled: webEnabled, remote: f.web_remote === 'yes', port: Number(f.web_port),
      names: f.web_names.split(',').map(n => n.trim()).filter(Boolean), cert: f.web_cert, key: f.web_key,
    },
    ssh_config: f.ssh_config, raw_days: Number(f.raw_days), five_minute_days: Number(f.five_minute_days), listener_days: Number(f.listener_days),
    ...(f.backup_passphrase ? { backup_passphrase: f.backup_passphrase } : {}),
  } });
  $('#settings-saved').textContent = restart ? 'Saved. Restart StatsMan to use the changes.' : 'Saved.';
  $('#restart').hidden = !restart;
  if (f.backup_passphrase) showPassphraseState(true);
  settingsForm.elements.backup_passphrase.value = settingsForm.elements.backup_again.value = '';
  const port = location.port || '443';
  if (!me.local && webEnabled && port !== f.web_port) {
    $('#settings-saved').textContent = `Saved. The page moves to https://${location.hostname}:${f.web_port} now.`;
  } else {
    setTimeout(() => loadWebState().catch(() => {}), 1800);
  }
});

$('#restart').addEventListener('click', async () => {
  $('#restart').hidden = true;
  await api('/restart', { method: 'POST', body: {} }).catch(showProblem);
  $('#settings-saved').textContent = 'Restarting…';
  setTimeout(() => $('#settings').close(), 1500);
});

async function loadWebState() {
  const w = await api('/web');
  const on = w.state === 'on', failed = w.state.startsWith('error');
  const settled = on === w.enabled || failed;
  $('#web-state').textContent = !settled ? 'Changing…' : on ? 'Running' : failed ? 'Not running' : 'Stopped';
  $('#web-state').className = `status ${on ? 'good' : failed ? 'bad' : ''}`;
  $('#web-url').textContent = on ? w.url : failed ? '' : 'Nobody can open it in a browser.';
  if (on) $('#web-url').href = w.url; else $('#web-url').removeAttribute('href');
  if (failed) $('#web-url').textContent = w.state.replace('error: ', '');
  $('#web-switch').replaceChildren(icon(w.enabled ? 'stop' : 'play'), w.enabled ? 'Stop' : 'Start');
  $('#web-switch').onclick = () => switchWeb(!w.enabled);
  $('#web-default').hidden = !w.default_password;
  $('#web-default').textContent = `First login: user ${w.default_user}, password ${w.default_pass}. StatsMan then asks for a new password. Until that is done, the page cannot be opened to other computers.`;
  return settled;
}

async function switchWeb(running) {
  if (!running && !me.local && !await ask('Stop the web interface?', 'This page stops working for everyone. Collecting goes on. Start it again from the desktop app or with "statsmand web start".', 'Stop')) return;
  try {
    await api('/web', { method: 'POST', body: { running } });
    for (let i = 0; i < 12 && !await loadWebState(); i++) await new Promise(done => setTimeout(done, 400));
  } catch (problem) {
    if (me.local || running) showProblem(problem);
  }
}

// ---- staff ----

const personForm = $('#person-form');
let editingPerson = null;

async function loadStaff() {
  table($('#people'), [
    ['Name', p => el('span', { className: 'with-icon' }, icon('user', 'icon kind'), el('span', { className: 'stack' }, p.username, p.username === me.user && !me.local ? el('small', { className: 'muted', textContent: 'you' }) : null))],
    ['Email', p => p.email ?? ''],
    ['Role', p => p.role === 'admin' ? 'Administrator' : 'Staff', 'nowrap'],
    ['Status', p => el('span', { className: `status ${p.active && !p.must_change ? 'good' : ''}`, textContent: !p.active ? 'Disabled' : p.must_change ? 'Must set password' : 'Active' }), 'nowrap'],
    ['Logs in with', p => [p.password && 'password', p.totp && 'app code', p.passkeys && `${p.passkeys} passkey${p.passkeys > 1 ? 's' : ''}`].filter(Boolean).join(', ')],
    ['Last login', p => p.last_login ? when(p.last_login) : 'never', 'nowrap'],
    ['', p => actions(
      ['Edit', { icon: 'edit', onclick: () => openPersonForm(p) }],
      ['Reset login', { icon: 'lock', onclick: () => resetPerson(p) }],
      [p.active ? 'Disable' : 'Enable', { icon: p.active ? 'pause' : 'play', onclick: () => changePerson(p, 'PATCH', { active: !p.active }) }],
      ['Delete', { icon: 'delete', className: 'risky', onclick: () => deletePerson(p) }],
    ), 'nowrap'],
  ], await api('/staff'), 'Nobody yet. Starting the web interface creates the first administrator.');
}

function openPersonForm(person, resetting = false) {
  editingPerson = person && { ...person, resetting };
  personForm.reset();
  personForm.hidden = false;
  personForm.querySelector('.error').textContent = '';
  const { username, email, role, password } = personForm.elements;
  username.disabled = Boolean(person);
  email.disabled = role.disabled = resetting;
  const needsPassword = !person || resetting;
  password.required = needsPassword;
  password.closest('label').hidden = !needsPassword;
  personForm.querySelector('.hint').hidden = !needsPassword;
  if (person) {
    username.value = person.username;
    email.value = person.email ?? '';
    role.value = person.role;
  }
  (resetting ? password : person ? email : username).focus();
}
$('#add-person').addEventListener('click', () => openPersonForm(null));
$('#cancel-person').addEventListener('click', () => { personForm.hidden = true; });

onSubmit(personForm, async form => {
  if (editingPerson?.resetting) await api(`/staff/${editingPerson.id}/reset`, { method: 'POST', body: { password: form.password } });
  else if (editingPerson) await api(`/staff/${editingPerson.id}`, { method: 'PATCH', body: { email: form.email, role: form.role } });
  else await api('/staff', { method: 'POST', body: form });
  personForm.hidden = true;
  await loadStaff();
});

async function changePerson(person, method, body) {
  await api(`/staff/${person.id}`, { method, body }).catch(showProblem);
  await loadStaff();
}

async function resetPerson(person) {
  if (await ask(`Reset the login of ${person.username}?`, 'For someone who lost their password, phone or key. Their passkeys and authenticator app are removed, they are logged out everywhere, and you give them a temporary password.', 'Continue')) openPersonForm(person, true);
}

async function deletePerson(person) {
  if (await ask(`Delete ${person.username}?`, 'They are logged out at once and cannot log in any more. Use Disable to block them for a while instead.', 'Delete')) await changePerson(person, 'DELETE');
}

// ---- live updates ----

async function refresh() {
  state = await api('/overview');
  if (!selected && state.servers.length) selected = { kind: 'servers', id: state.servers[0].id };
  render();
  if (!$('#uploads').hidden) loadUploads().catch(() => {});
  if (!$('#access').hidden) loadRules().catch(() => {});
  // Redrawing under the pointer is annoying, and long ranges barely change.
  const every = hours <= 6 ? 25 : 300;
  if (Date.now() / 1000 - historyLoaded > every && !$('#charts').matches(':hover')) await loadHistory();
}

let watching = 0;

function showLive(on) {
  $('#live').textContent = on ? 'Live' : 'Reconnecting…';
  $('#live').classList.toggle('on', on);
}

// Asks the server to answer when something changes, over and over.
async function watch() {
  const mine = ++watching;
  let since = 0, delay = 0;
  while (mine === watching) {
    try {
      const { now } = await api(`/wait?since=${since}`);
      if (mine !== watching) return;
      if (now !== since) await refresh();
      since = now;
      showLive(true);
      delay = 300; // several servers often finish together
    } catch {
      if (mine !== watching) return;
      showLive(false);
      delay = 5000;
    }
    await new Promise(done => setTimeout(done, delay));
  }
}

let me = { local: false, admin: false };

async function start() {
  me = await api('/me');
  document.body.classList.toggle('admin', me.admin);
  if (me.must_change) return chooseFirstPassword();
  $('#open-account').hidden = me.local;
  $('#account-name').textContent = me.user;
  await refresh();
  $('#login').hidden = true;
  $('#app').hidden = false;
  $('#footer-version').textContent = state.version;
  if (document.querySelector('nav [aria-current]').hasAttribute('data-admin') && !me.admin) showView('overview');
  watch();
}

start().catch(problem => { if ($('#login').hidden) { showLogin(); $('#login .error').textContent = problem.message; } });

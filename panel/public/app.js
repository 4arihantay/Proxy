'use strict';

// ATProxy 4.0 Control Panel PWA Frontend
// Zero dependencies, pure ES2022 DOM API, talks exclusively to /api/*

const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => Array.from(document.querySelectorAll(sel));
const defer = window.requestAnimationFrame || ((fn) => setTimeout(fn, 0));

// Card-wall sizing. Declared before `state` because the state object reads the
// saved size while it is being built.
const FILTER_DECK_SIZES = [8, 16];
const FILTER_DECK_CHIPS = { 8: 8, 16: 5 };
const FILTER_DECK_DEFAULT = 8;


const state = {
  view: 'dashboard',
  authenticated: false,
  mustChangePassword: false,
  overview: null,
  hostInfo: null,
  engineStatus: null,
  lists: [],
  currentList: null,
  listPage: 0,
  listLimit: 100,
  filters: [],
  filterLists: [],
  filterDeck: readFilterDeck(),
  filterAccounts: [],
  filterActivity: [],
  accountDeck: readAccountDeck(),
  gateways: [],
  defaultGatewayId: 0,
  accounts: [],
  accountPortsDraft: '80,443,8080,8443',
  pools: [],
  poolsLoaded: false,
  adapters: [],
  adapterFilters: [],
  firewall: null,
  settings: null,
  requestEpoch: 0, // Advances on auth transitions; view changes use viewEpoch.
  viewEpoch: 0,
  generations: {},
  loads: {},
  dirtyForms: new Set(),
  editorFocus: {},
  enginePending: false,
  adapterResetPending: false,
  loggingOut: false,
  dashboardTimer: null,
  swUpdateWaiting: null,
  swRegistration: null
};

const pendingRequests = new Set();
const VIEW_LABELS = {
  dashboard: 'dashboard',
  lists: 'domain lists',
  filters: 'web filters',
  accounts: 'accounts',
  network: 'gateways & network',
  settings: 'engine settings',
  maintenance: 'system information',
  monitor: 'live traffic monitor'
};
const PASSWORD_PATH = '/api/settings/password';
const AUTH_PATHS = new Set(['/api/login', '/api/ping']);

const REASON_LABELS = {
  'allowed': 'Allowed',
  'global_block': 'Global Block (Block.txt)',
  'global-block': 'Global Block (Block.txt)',
  'filter_blocked': 'Filter Block Rule',
  'filter-block': 'Filter Block Rule',
  'cache_no_lease': 'Blocked (No Active Lease)',
  'cache-no-lease': 'Blocked (No Active Lease)',
  'cache_lease': 'Allowed (Active Lease)',
  'cache-lease': 'Allowed (Active Lease)',
  'filter_not_allowed': 'Not in Allow List',
  'not-in-allow-list': 'Not in Allow List',
  'filter_missing': 'Missing Filter Policy',
  'filter_invalid': 'Invalid Filter Mode',
  'port_blocked': 'Port Restricted',
  'port-blocked': 'Port Restricted',
  'private_destination': 'Private IP (SSRF)',
  'private_ip': 'Private IP (SSRF)',
  'private-ip': 'Private IP (SSRF)',
  'protocol_disabled': 'Protocol Disabled',
  'protocol-disabled': 'Protocol Disabled',
  'auth_required': 'Auth Required (407)',
  'auth-required': 'Auth Required (407)',
  'auth_failed': 'Bad Password / IP Denied',
  'auth-failed': 'Bad Password / IP Denied',
  'socks_auth_failed': 'SOCKS5 Auth Failed',
  'access_denied': 'Client IP Not Authorized',
  'access-denied': 'Client IP Not Authorized',
  'invalid_host': 'Invalid Host',
  'invalid-host': 'Invalid Host',
  'invalid_request': 'Malformed Request',
  'invalid-request': 'Malformed Request',
  'upgrade_rejected': 'Upgrade Blocked',
  'upgrade-rejected': 'Upgrade Blocked',
  'upstream_dial_failed': 'Gateway / Upstream Dial Failed',
  'upstream-dial-failed': 'Gateway / Upstream Dial Failed',
  'upstream_failed': 'Upstream Error (502)',
  'upstream-failed': 'Upstream Error (502)',
  // The bound adapter could not carry the destination, so the engine drops it
  // instead of escaping through another adapter.
  'egress_unreachable': 'Egress Unreachable — the bound interface could not carry this destination and no fallback is allowed',
  'egress-unreachable': 'Egress Unreachable — the bound interface could not carry this destination and no fallback is allowed',
  'egress_unreachable_pool': 'Egress Unreachable — no pool member could carry this destination',
  'egress_unreachable_pool_empty': 'Egress Unreachable — the egress pool has no usable member'
};

// Turn any engine deny reason into a human-readable label. Unknown reasons are
// humanised instead of rendered blank, so a new engine reason never disappears
// from the activity table.
function reasonLabel(reason, blocked) {
  const raw = String(reason == null ? '' : reason).trim();
  if (!raw) return blocked ? 'Blocked (no reason reported)' : 'Allowed';
  const snake = raw.replace(/[-\s]+/g, '_').toLowerCase();
  const kebab = raw.replace(/[_\s]+/g, '-').toLowerCase();
  const mapped = REASON_LABELS[raw] || REASON_LABELS[snake] || REASON_LABELS[kebab];
  if (mapped) return mapped;
  const human = snake.replace(/_/g, ' ').replace(/\b[a-z]/g, (ch) => ch.toUpperCase());
  return human;
}

class ApiError extends Error {
  constructor(message, kind, status, code) {    super(message);
    this.name = 'ApiError';
    this.kind = kind || 'server';
    this.status = status || 0;
    this.code = code || '';
  }
}

// ------------------------------------------------------------------ utils

function toast(msg, isError) {
  const el = $('#toast');
  el.textContent = msg;
  el.className = 'toast' + (isError ? ' error' : '');
  el.classList.remove('hidden');
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => el.classList.add('hidden'), 3600);
}

function formatBytes(bytes) {
  const n = Number(bytes) || 0;
  if (n < 1024) return n + ' B';
  if (n < 1048576) return (n / 1024).toFixed(1) + ' KB';
  if (n < 1073741824) return (n / 1048576).toFixed(1) + ' MB';
  return (n / 1073741824).toFixed(2) + ' GB';
}

function formatUptime(sec) {
  const s = Number(sec) || 0;
  if (s < 60) return s + 's';
  if (s < 3600) return Math.floor(s / 60) + 'm ' + (s % 60) + 's';
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  return h + 'h ' + m + 'm';
}

function formatDurationMs(ms) {
  const n = Number(ms) || 0;
  if (n <= 0) return '—';
  if (n < 1000) return n + 'ms';
  if (n < 60000) return (n / 1000).toFixed(1) + 's';
  return Math.floor(n / 60000) + 'm ' + Math.floor((n % 60000) / 1000) + 's';
}

// Dashboard counters cover the current calendar day: the panel keeps a per-day
// baseline for the engine's lifetime totals and rolls it over at local midnight.
// Say so in the tile tooltip so the numbers do not read as lifetime totals.
function counterWindowText(status) {
  const window = status && status.counterWindow;
  const since = window && window.startedAt ? 'Today since ' + formatShortTime(window.startedAt) : 'Today';
  return since + ' — counters reset automatically at midnight';
}

function formatShortTime(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso).slice(11, 19) || '—';
  return d.toLocaleTimeString([], { hour12: false });
}

function esc(s) {
  return String(s == null ? '' : s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function cssEscape(value) {
  if (window.CSS && typeof window.CSS.escape === 'function') return window.CSS.escape(value);
  const text = String(value == null ? '' : value);
  let out = '';
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    const code = text.charCodeAt(i);
    if (code === 0) out += '\uFFFD';
    else if ((i === 0 && /[0-9]/.test(ch)) || (i === 1 && /[0-9]/.test(ch) && text[0] === '-') ||
      (code >= 1 && code <= 31) || code === 127 || (code >= 128 && code <= 255)) {
      out += '\\' + code.toString(16) + ' ';
    } else if (!/[a-zA-Z0-9_-]/.test(ch)) out += '\\' + ch;
    else out += ch;
  }
  return out;
}

function isAbortError(err) {
  return !!err && (err.name === 'AbortError' || err.kind === 'aborted');
}

function restartRequiredMessage() {
  return 'Listener changes require a full engine restart. Restart the engine to apply them, then refresh this view.';
}

function requireOperationOk(result, fallback) {
  if (result && result.ok === false) {
    const code = result.code || '';
    const restartRequired = code === 'restart_required';
    throw new ApiError(
      restartRequired ? restartRequiredMessage() : (result.error || result.message || fallback || 'The operation failed'),
      restartRequired ? 'restart' : 'operation',
      result.status || 200,
      code
    );
  }
  return result;
}

function advanceAuthEpoch() {
  state.requestEpoch += 1;
}

function invalidateViewRequests() {
  state.viewEpoch += 1;
  clearTimeout(selectList.timer);
  for (const request of Array.from(pendingRequests)) {
    if (request.preserve) continue;
    if (request.controller) request.controller.abort();
    pendingRequests.delete(request);
  }
}

function stopAllPolling() {
  stopDashboardPolling();
  stopMonitor();
}

function nextGeneration(key) {
  state.generations[key] = (state.generations[key] || 0) + 1;
  return state.generations[key];
}

// A finished fetch is only stale when a NEWER fetch for the same key has started.
// This deliberately does not look at state.view: every list paints into its own
// per-view container (#filtersList, #accountsList, …), which stays correct while
// hidden, and discarding a completed load just because the operator clicked away
// mid-flight is what left views rendered empty.
function loadIsFresh(key, generation) {
  return state.authenticated && !state.loggingOut && !state.mustChangePassword && state.generations[key] === generation;
}

// Same freshness rule, plus "this key is the view currently on screen" — used only
// for things that must not act cross-view (polling continuations, focus returns).
function loadIsCurrent(key, generation) {
  return loadIsFresh(key, generation) && state.view === key;
}

function beginLoad(key) {
  const generation = nextGeneration(key);
  state.loads[key] = { loading: true, error: null, stale: false, lastUpdated: state.loads[key] ? state.loads[key].lastUpdated : 0 };
  renderLoadStatus();
  return generation;
}

function finishLoad(key, generation, error) {
  if (!loadIsFresh(key, generation)) return;
  const record = state.loads[key] || (state.loads[key] = { loading: true, error: null, stale: false, lastUpdated: 0 });
  record.loading = false;
  record.error = error || null;
  record.stale = !!error;
  if (!error) record.lastUpdated = Date.now();
  renderLoadStatus();
}

async function api(pathname, options) {
  const opts = Object.assign({ method: 'GET', headers: {} }, options || {});
  const method = String(opts.method || 'GET').toUpperCase();
  const token = { epoch: state.requestEpoch, view: state.viewEpoch };
  const passwordChange = pathname === PASSWORD_PATH;
  const passwordGateExempt = passwordChange || pathname === '/api/logout' || pathname === '/api/ping';
  if (state.loggingOut && pathname !== '/api/logout') {
    throw new ApiError('Sign-out in progress', 'aborted');
  }
  if (state.mustChangePassword && !passwordGateExempt) {
    throw new ApiError('Change your password before continuing.', 'password', 403, 'password_change_required');
  }

  const controller = typeof AbortController === 'function' ? new AbortController() : null;
  const request = { controller, token, preserve: opts.preserve === true };
  pendingRequests.add(request);
  const timeoutMs = Math.max(1000, Number(opts.timeout) || 20000);
  let timedOut = false;
  let timeoutId;
  const externalAbort = () => { if (controller) controller.abort(); };
  if (opts.signal && controller) {
    if (opts.signal.aborted) controller.abort();
    else if (typeof opts.signal.addEventListener === 'function') opts.signal.addEventListener('abort', externalAbort, { once: true });
  }

  const headers = typeof Headers === 'function' ? new Headers(opts.headers || {}) : Object.assign({}, opts.headers || {});
  let body = opts.body;
  if (body !== undefined && body !== null && typeof body === 'object' && (typeof FormData !== 'function' || !(body instanceof FormData))) {
    if (typeof headers.set === 'function') headers.set('Content-Type', 'application/json');
    else headers['Content-Type'] = 'application/json';
    body = JSON.stringify(body);
  }
  const fetchOptions = { method, headers, credentials: 'same-origin', cache: 'no-store' };
  if (body !== undefined && method !== 'GET' && method !== 'HEAD') fetchOptions.body = body;
  if (controller) fetchOptions.signal = controller.signal;

  const timeout = new Promise((_resolve, reject) => {
    timeoutId = setTimeout(() => {
      timedOut = true;
      if (controller) controller.abort();
      reject(new ApiError('The panel did not respond in time. Check the connection and try again.', 'timeout'));
    }, timeoutMs);
  });

  const operation = (async () => {
    let res;
    try {
      res = await fetch(pathname, fetchOptions);
    } catch (err) {
      if (timedOut) throw new ApiError('The panel did not respond in time. Check the connection and try again.', 'timeout');
      if ((controller && controller.signal.aborted) || isAbortError(err)) throw new ApiError('Request cancelled', 'aborted');
      throw new ApiError(navigator.onLine === false
        ? 'You are offline. Reconnect to the panel and try again.'
        : 'Cannot reach the panel. Check that it is running and try again.', navigator.onLine === false ? 'offline' : 'network');
    }

    let text = '';
    try {
      text = await res.text();
    } catch (err) {
      if ((controller && controller.signal.aborted) || isAbortError(err)) throw new ApiError('Request cancelled', 'aborted');
      throw new ApiError('The panel connection was interrupted.', 'network');
    }
    let data;
    if (res.status === 204) data = {};
    else {
      try {
        data = JSON.parse(text);
      } catch (err) {
        throw new ApiError('The panel returned an invalid response. Try refreshing the page.', 'response', res.status);
      }
      if (!data || typeof data !== 'object' || Array.isArray(data)) {
        throw new ApiError('The panel returned an invalid response. Try refreshing the page.', 'response', res.status);
      }
    }

    if (token.epoch !== state.requestEpoch || (!request.preserve && token.view !== state.viewEpoch) || (state.mustChangePassword && !passwordGateExempt)) {
      throw new ApiError('Request superseded', 'aborted');
    }
    const invalidCurrentPassword = res.status === 401 && passwordChange &&
      (data.code === 'invalid_current_password' || (!data.code && data.error === 'Current password is incorrect'));
    if (res.status === 401 && !AUTH_PATHS.has(pathname) && !invalidCurrentPassword) {
      handleAuthLoss('Your session expired. Sign in again.');
      throw new ApiError('Session expired. Sign in again.', 'auth', 401);
    }
    if (res.status === 403 && (data.code === 'password_change_required' || data.mustChangePassword === true)) {
      showPasswordChange();
      throw new ApiError(data.error || 'Change your password before continuing.', 'password', 403, 'password_change_required');
    }
    if (!res.ok) {
      if (res.status === 409 && data.code === 'restart_required') {
        throw new ApiError(restartRequiredMessage(), 'restart', 409, 'restart_required');
      }
      const kind = res.status === 401 ? 'auth' : res.status === 403 ? 'forbidden' : res.status >= 500 ? 'server' : 'request';
      throw new ApiError(data.error || data.message || ('Request failed (' + res.status + ')'), kind, res.status, data.code);
    }
    return data;
  })();

  try {
    return await Promise.race([operation, timeout]);
  } finally {
    clearTimeout(timeoutId);
    if (opts.signal && controller && typeof opts.signal.removeEventListener === 'function') opts.signal.removeEventListener('abort', externalAbort);
    pendingRequests.delete(request);
  }
}

function renderLoadStatus() {
  const el = $('#dataStatus');
  if (!el) return;
  const record = state.loads[state.view] || {};
  const view = $('#view-' + state.view);
  if (view) view.setAttribute('aria-busy', record.loading ? 'true' : 'false');
  let message = 'Ready';
  let mode = 'ready';
  const online = navigator.onLine !== false;
  const updated = record.lastUpdated ? 'Last updated ' + new Date(record.lastUpdated).toLocaleTimeString() : '';
  if (!online) {
    mode = 'offline';
    message = 'Offline — showing saved data; reconnecting is required for changes.';
  } else if (state.view === 'monitor' && monitor.paused) {
    mode = 'stale';
    message = 'Live Monitor paused — click Resume to continue streaming.' + (updated ? ' · ' + updated : '');
  } else if (record.loading) {
    mode = 'loading';
    message = 'Refreshing ' + (VIEW_LABELS[state.view] || state.view) + '…' + (updated ? ' · ' + updated : '');
  } else if (record.error) {
    mode = 'error';
    message = 'Unable to refresh — data may be stale.' + (updated ? ' · ' + updated : '');
    el.title = record.error.message;
  } else if (record.stale) {
    mode = 'stale';
    message = 'Updates paused — data may be stale.' + (updated ? ' · ' + updated : '');
  } else if (record.lastUpdated) {
    const liveSuffix = state.view === 'dashboard'
      ? ' · Live, every 5 seconds'
      : state.view === 'monitor'
        ? ' · Streaming live'
        : '';
    message = updated + liveSuffix;
  }
  el.textContent = message;
  el.dataset.state = mode;
  if (!record.error) el.removeAttribute('title');
}

function markDataStale() {
  Object.keys(state.loads).forEach((key) => { state.loads[key].stale = true; });
  renderLoadStatus();
}

// ------------------------------------------------------------------ auth & nav

function clearPasswordInputs() {
  $$('input[type="password"]').forEach((input) => { input.value = ''; });
}

function clearApplicationState() {
  state.overview = null;
  state.engineStatus = null;
  state.lists = [];
  state.currentList = null;
  state.listPage = 0;
  state.filters = [];
  state.filterLists = [];
  state.gateways = [];
  state.defaultGatewayId = 0;
  state.accounts = [];
  state.adapters = [];
  state.pools = [];
  state.poolsLoaded = false;
  state.adapterFilters = [];
  state.firewall = null;
  state.settings = null;
  state.loads = {};
  state.editorFocus = {};
  monitor.rows = [];
  discardAllEditors();
  $$('form').forEach((form) => form.reset());
  clearPasswordInputs();
  $('#newListName').value = '';
  $('#bulkInput').value = '';
  $('#listSearch').value = '';
  $('#renameListName').value = '';
  $('#filterListPicker').innerHTML = '';
  $('#filterBlockListPicker').innerHTML = '';
  $('#gwListPicker').innerHTML = '';
  $('#filterMapList').innerHTML = '';
  $('#bulkReport').innerHTML = '';
  $('#bulkReport').classList.add('hidden');
  $('#listDetail').classList.add('hidden');
}

function focusOnce(field) {
  if (field && document.activeElement !== field) defer(() => {
    if (!field.closest('.hidden') && document.activeElement !== field) field.focus();
  });
}

function showLogin(options) {
  const opts = options || {};
  const entering = $('#login').classList.contains('hidden') || !$('#shell').classList.contains('hidden') || !$('#passwordChange').classList.contains('hidden');
  advanceAuthEpoch();
  state.authenticated = false;
  state.mustChangePassword = false;
  invalidateViewRequests();
  stopAllPolling();
  clearApplicationState();
  $('#login').classList.remove('hidden');
  $('#shell').classList.add('hidden');
  $('#shell').setAttribute('aria-hidden', 'true');
  $('#passwordChange').classList.add('hidden');
  $('#password').value = '';
  $('#loginErr').textContent = opts.message || '';
  if (opts.focus !== false && entering) focusOnce($('#password'));
}

function showPasswordChange() {
  const entering = $('#passwordChange').classList.contains('hidden') || !$('#shell').classList.contains('hidden') || !$('#login').classList.contains('hidden');
  advanceAuthEpoch();
  state.authenticated = true;
  state.mustChangePassword = true;
  invalidateViewRequests();
  stopAllPolling();
  state.lists = [];
  state.filters = [];
  state.gateways = [];
  state.accounts = [];
  state.settings = null;
  $('#accountPassword').value = '';
  $('#currentPanelPassword').value = '';
  $('#newPanelPassword').value = '';
  $('#login').classList.add('hidden');
  $('#shell').classList.add('hidden');
  $('#shell').setAttribute('aria-hidden', 'true');
  $('#passwordChange').classList.remove('hidden');
  $$('.navbtn').forEach((btn) => { btn.disabled = true; });
  if (entering) {
    clearPasswordInputs();
    $('#forcedCurrentPassword').value = '';
    $('#forcedNewPassword').value = '';
    $('#forcedConfirmPassword').value = '';
    $('#passwordChangeErr').textContent = '';
    focusOnce($('#forcedCurrentPassword'));
  }
}

function showShell() {
  if (state.mustChangePassword) return;
  const entering = $('#shell').classList.contains('hidden') || !$('#login').classList.contains('hidden') || !$('#passwordChange').classList.contains('hidden');
  advanceAuthEpoch();
  state.authenticated = true;
  if (entering) clearPasswordInputs();
  $('#login').classList.add('hidden');
  $('#passwordChange').classList.add('hidden');
  $('#shell').classList.remove('hidden');
  $('#shell').setAttribute('aria-hidden', 'false');
  $$('.navbtn').forEach((btn) => { btn.disabled = false; });
}

function applyAuthResult(result) {
  if (result.version) $('#versionLabel').textContent = result.version;
  if (result.host) renderHostIdentity(result.host);
  if (result.mustChangePassword === true) {
    showPasswordChange();
    return;
  }
  state.mustChangePassword = false;
  showShell();
  switchView('dashboard');
}

function handleAuthLoss(message) {
  showLogin({ message: message || 'Your session expired. Sign in again.', focus: true });
}

async function boot() {
  try {
    const ping = requireOperationOk(await api('/api/ping'), 'Unable to verify the session');
    if (ping.version) $('#versionLabel').textContent = ping.version;
    if (ping.host) renderHostIdentity(ping.host);
    if (!ping.signedIn) return showLogin({ focus: true });
    state.authenticated = true;
    applyAuthResult(ping);
  } catch (err) {
    showLogin({ message: isAbortError(err) ? '' : err.message, focus: true });
  }
}

$('#loginForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  $('#loginErr').textContent = '';
  await withPending($('#loginBtn'), 'Signing in…', async () => {
    try {
      const result = requireOperationOk(await api('/api/login', { method: 'POST', body: { password: $('#password').value } }), 'Sign-in failed');
      applyAuthResult(result);
      return true;
    } catch (err) {
      if (!isAbortError(err)) $('#loginErr').textContent = err.message;
      return false;
    }
  });
});

$('#passwordChangeForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const errEl = $('#passwordChangeErr');
  errEl.textContent = '';
  const currentPassword = $('#forcedCurrentPassword').value;
  const newPassword = $('#forcedNewPassword').value;
  const confirmation = $('#forcedConfirmPassword').value;
  if (!currentPassword || !newPassword || !confirmation) {
    errEl.textContent = 'Enter your current password, new password, and confirmation.';
    return;
  }
  if (newPassword.length < 8) {
    errEl.textContent = 'The new password must be at least 8 characters.';
    $('#forcedNewPassword').focus();
    return;
  }
  if (newPassword !== confirmation) {
    errEl.textContent = 'The new password and confirmation do not match.';
    $('#forcedConfirmPassword').focus();
    return;
  }
  if (newPassword === currentPassword) {
    errEl.textContent = 'Choose a new password different from the current password.';
    $('#forcedNewPassword').focus();
    return;
  }
  await withPending($('#forcedPasswordBtn'), 'Saving password…', async () => {
    try {
      const result = await api('/api/settings/password', { method: 'POST', body: { currentPassword, newPassword } });
      requireOperationOk(result, 'Password change failed');
      state.mustChangePassword = false;
      $('#forcedCurrentPassword').value = '';
      $('#forcedNewPassword').value = '';
      $('#forcedConfirmPassword').value = '';
      showShell();
      switchView('dashboard');
      toast('Password changed. Welcome to the control panel.');
      return true;
    } catch (err) {
      if (!isAbortError(err)) errEl.textContent = err.message;
      return false;
    }
  });
});

async function logout() {
  if (state.loggingOut) return false;
  advanceAuthEpoch();
  state.loggingOut = true;
  stopAllPolling();
  invalidateViewRequests();
  try {
    await withPending($('#logoutBtn'), 'Signing out…', async () => {
      let failure = null;
      try {
        requireOperationOk(await api('/api/logout', { method: 'POST' }), 'Server sign-out failed');
      } catch (err) {
        failure = err;
      }
      const warning = failure
        ? 'Local panel data was cleared, but server sign-out failed: ' + failure.message + ' This session may still be active; sign in again to retry.'
        : '';
      showLogin({ message: warning, focus: true });
      if (warning) toast(warning, true);
      return true;
    });
  } finally {
    state.loggingOut = false;
  }
}

$('#logoutBtn').addEventListener('click', logout);
$('#passwordChangeLogout').addEventListener('click', logout);
$('#refreshBtn').addEventListener('click', refreshCurrentView);

const mobileDrawer = $('#mobileDrawer');
const drawerBackdrop = $('#drawerBackdrop');

function openDrawer() {
  if (!mobileDrawer || !drawerBackdrop) return;
  mobileDrawer.classList.remove('hidden');
  drawerBackdrop.classList.remove('hidden');
  requestAnimationFrame(() => {
    mobileDrawer.classList.add('open');
    drawerBackdrop.classList.add('open');
  });
}

function closeDrawer() {
  if (!mobileDrawer || !drawerBackdrop) return;
  mobileDrawer.classList.remove('open');
  drawerBackdrop.classList.remove('open');
  setTimeout(() => {
    mobileDrawer.classList.add('hidden');
    drawerBackdrop.classList.add('hidden');
  }, 220);
}

$('#mobileMenuBtn')?.addEventListener('click', openDrawer);
$('#btnBottomMore')?.addEventListener('click', openDrawer);
$('#drawerCloseBtn')?.addEventListener('click', closeDrawer);
drawerBackdrop?.addEventListener('click', closeDrawer);
$('#drawerLogoutBtn')?.addEventListener('click', () => {
  closeDrawer();
  $('#logoutBtn')?.click();
});

$$('.navbtn').forEach((btn) => {
  btn.addEventListener('click', () => {
    if (btn.dataset.view) switchView(btn.dataset.view);
  });
});

function hasUnsavedChanges() {
  return state.dirtyForms.size > 0;
}

function confirmDiscardChanges() {
  return !hasUnsavedChanges() || window.confirm('Discard unsaved changes and leave this editor?');
}

// Both editors are modal dialogs on this page.
function closeFilterEditor() {
  const editor = $('#filterEditor');
  if (editor && editor.open) editor.close();
}

// Closing the account dialog also drops the typed password.
function closeAccountEditor() {
  const editor = $('#accountEditor');
  if (editor && editor.open) editor.close();
}

function discardAllEditors() {
  closeFilterEditor();
  closeAccountEditor();
  $('#gatewayEditor').classList.add('hidden');
  $('#gatewayEditor').open = false;
  $('#poolEditor')?.classList.add('hidden');
  $('#poolEditor') && ($('#poolEditor').open = false);
  $('#renameListForm').classList.add('hidden');
  $('#accountPassword').value = '';
  $('#gwPassword').value = '';
  state.dirtyForms.clear();
}

function switchView(name) {
  closeDrawer();
  if (state.mustChangePassword || !state.authenticated || state.loggingOut) return;
  if (!VIEW_LABELS[name]) return;
  if (!confirmDiscardChanges()) return;
  discardAllEditors();
  invalidateViewRequests();
  stopAllPolling();
  state.view = name;
  $$('.navbtn').forEach((b) => {
    const active = b.dataset.view === name;
    b.classList.toggle('active', active);
    if (active) b.setAttribute('aria-current', 'page');
    else b.removeAttribute('aria-current');
  });
  $$('.view').forEach((v) => {
    const active = v.id === 'view-' + name;
    v.classList.toggle('hidden', !active);
    v.setAttribute('aria-hidden', active ? 'false' : 'true');
  });
  const heading = $('#view-' + name + ' h2');
  if (heading) {
    heading.setAttribute('tabindex', '-1');
    defer(() => heading.focus({ preventScroll: true }));
  }
  renderLoadStatus();
  loadCurrentView(true);
}

function refreshCurrentView() {
  if (state.mustChangePassword || !state.authenticated || state.loggingOut) return;
  if (state.enginePending) return toast('Wait for the engine action to finish.', true);
  if (!confirmDiscardChanges()) return;
  discardAllEditors();
  invalidateViewRequests();
  stopAllPolling();
  loadCurrentView(false);
}

function loadCurrentView(resetMonitor) {
  if (state.enginePending) return;
  if (state.view === 'dashboard') {
    loadMonitor({ reset: resetMonitor !== false });
    return loadDashboard();
  }
  if (state.view === 'lists') return loadLists();
  if (state.view === 'filters') return loadFilters();
  if (state.view === 'accounts') return loadAccounts();
  if (state.view === 'network') return loadNetwork();
  if (state.view === 'settings') {
    // Backups live in Settings now, so refresh them with the engine form.
    Promise.resolve(loadMaintenance()).catch(() => {});
    return loadSettings();
  }
  if (state.view === 'maintenance') return loadMaintenance();
  if (state.view === 'monitor') return loadMonitor({ reset: resetMonitor !== false });
}

async function withPending(button, pendingText, action) {
  if (!button || button.disabled) return false;
  const originalText = button.textContent;
  const wasDisabled = button.disabled;
  button.disabled = true;
  button.classList.add('is-pending');
  button.setAttribute('aria-busy', 'true');
  if (pendingText) button.textContent = pendingText;
  try {
    return await action();
  } finally {
    button.disabled = wasDisabled;
    button.classList.remove('is-pending');
    button.removeAttribute('aria-busy');
    button.textContent = originalText;
  }
}

window.addEventListener('beforeunload', (e) => {
  if (!hasUnsavedChanges() && !state.enginePending && !state.loggingOut) return;
  e.preventDefault();
  e.returnValue = '';
});

// ------------------------------------------------------------------ dashboard

function stopDashboardPolling() {
  clearTimeout(state.dashboardTimer);
  state.dashboardTimer = null;
}

function scheduleDashboardPolling() {
  stopDashboardPolling();
  if (!state.authenticated || state.loggingOut || state.mustChangePassword || state.view !== 'dashboard' || document.hidden || navigator.onLine === false || state.enginePending) return;
  state.dashboardTimer = setTimeout(() => loadDashboard({ quiet: true }), 5000);
}

function renderOpsBanner(data) {
  const banner = $('#opsBanner');
  if (!banner) return;
  if (state.opsDismissedAt && Date.now() - state.opsDismissedAt < 10 * 60 * 1000) return;
  const msg = $('#opsMessage');
  const notes = [];
  const wd = data.watchdog || {};
  if (wd.lastAction && /failed/i.test(wd.lastAction)) notes.push('Watchdog: ' + wd.lastAction);
  const s = data.status || {};
  if (s.engineVersionDrift) notes.push('Engine version (' + s.engineVersion + ') differs from the panel build - redeploy both together.');
  const pre = (data.preflight && Array.isArray(data.preflight.warnings)) ? data.preflight.warnings : [];
  for (const w of pre) notes.push('Check: ' + w.name + (w.detail ? ' (' + w.detail + ')' : ''));
  if (!notes.length) { banner.classList.add('hidden'); return; }
  if (msg) msg.textContent = notes.join('  •  ');
  banner.classList.remove('hidden');
}

function renderEnginePill(status) {
  const s = status || {};
  if (s.host) renderHostIdentity(s.host);
  $('#engineDot').className = 'dot ' + (s.running ? 'on' : 'off');
  const txt = $('#enginePillText');
  if (txt) {
    txt.textContent = s.running ? 'Running' : 'Stopped';
  }
  $('#enginePill').dataset.state = s.running ? 'running' : 'stopped';
}

function listenPort(value, fallback) {
  const part = String(value == null ? '' : value).trim().split(':').pop();
  return /^\d{1,5}$/.test(part) ? Number(part) : fallback;
}

function listenHost(value) {
  const raw = String(value == null ? '' : value).trim();
  if (!raw) return '';
  if (raw.startsWith('[')) {
    const end = raw.indexOf(']');
    return end > 1 ? raw.slice(1, end) : raw.replace(/[[\]]/g, '');
  }
  const head = raw.split(':')[0];
  return head && head !== '0.0.0.0' && head !== '::' ? head : '';
}

// Derive the client-facing proxy address from what the API actually reports:
// the saved listener settings, then the operator-set PAC host, then the engine
// status. No baked-in LAN IP address — when nothing is known yet the pill says so.
function proxyEndpoints() {
  const eng = (state.settings && state.settings.engine) || {};
  const host = state.hostInfo || {};
  const status = state.engineStatus || {};
  const httpListenPort = listenPort(eng.httpListen, null);
  const socksListenPort = listenPort(eng.socksListen, null);
  const hostHttp = listenHost(host.httpProxy);
  const ipCandidates = [
    listenHost(eng.httpListen),
    (state.settings && state.settings.pacProxyHost) || '',
    hostHttp,
    host.primaryIp
  ];
  const rawIps = Array.isArray(host.ips) && host.ips.length ? host.ips : (host.primaryIp ? [host.primaryIp] : []);
  const lanIps = rawIps.filter((ip) => ip && typeof ip === 'string' && ip.toLowerCase() !== 'localhost' && !ip.startsWith('127.'));
  const explicit = ipCandidates.map((ip) => String(ip || '').trim()).find((ip) => ip && ip !== '0.0.0.0' && ip !== '::' && !ip.startsWith('127.'));
  const locHost = typeof window !== 'undefined' && window.location && window.location.hostname
    && window.location.hostname !== 'localhost' && !window.location.hostname.startsWith('127.') ? window.location.hostname : '';
  const ipLabel = explicit || lanIps[0] || locHost || '';
  return {
    ip: ipLabel,
    httpPort: httpListenPort || listenPort(host.httpProxy, Number(status.httpPort) || 8080),
    socksPort: socksListenPort || listenPort(host.socksProxy, Number(status.socksPort) || 1080),
    httpEnabled: eng.httpEnabled !== false,
    socksEnabled: eng.socksEnabled !== false,
    hostname: (host.hostname && host.hostname.toLowerCase() !== 'localhost') ? host.hostname : 'APP',
    ipSource: explicit ? 'listener settings / reported host' : (lanIps.length ? 'detected NIC' : (locHost ? 'panel address' : 'unknown'))
  };
}

function renderHostIdentity(host) {
  if (!host || typeof host !== 'object') return;
  state.hostInfo = host;
  const e = proxyEndpoints();
  const addr = e.ip ? `${e.ip}:${e.httpPort}` : 'no LAN address reported';

  const pillTextEl = $('#serverHostText');
  if (pillTextEl) {
    pillTextEl.textContent = e.httpEnabled ? addr : 'HTTP listener disabled';
  }
  const socksTextEl = $('#serverSocksText');
  if (socksTextEl) socksTextEl.textContent = e.socksEnabled && e.ip ? ` · SOCKS :${e.socksPort}` : '';
  const pillEl = $('#serverHostPill');
  if (pillEl) {
    pillEl.title = 'Host: ' + e.hostname +
      ' | HTTP proxy: ' + (e.httpEnabled ? (e.ip ? e.ip + ':' + e.httpPort : 'no LAN address reported') : 'disabled by settings') +
      ' | SOCKS5: ' + (e.socksEnabled ? (e.ip ? e.ip + ':' + e.socksPort : 'no LAN address reported') : 'disabled by settings') +
      ' | address source: ' + e.ipSource;
  }
  const brandSub = $('#brandHostSub');
  if (brandSub) brandSub.textContent = '';
  const badge = e.httpEnabled ? ('Proxy: ' + addr) : 'HTTP listener is disabled in Engine Settings';
  const loginBadge = $('#loginServerBadge');
  if (loginBadge) loginBadge.textContent = badge;
  const pwBadge = $('#pwServerBadge');
  if (pwBadge) pwBadge.textContent = badge;
  document.title = 'ATProxy 4.0 [' + addr + ']';
}

async function loadDashboard(options) {
  const opts = options || {};
  const generation = beginLoad('dashboard');
  try {
    const data = requireOperationOk(await api('/api/overview'), 'Unable to load dashboard');
    if (!loadIsFresh('dashboard', generation)) return false;
    state.overview = data;
    const s = data.status || {};
    const c = data.counts || {};
    state.engineStatus = s;
    state.gateways = data.gateways || [];
    state.defaultGatewayId = Number(data.defaultGatewayId) || 0;

    if (data.version) $('#versionLabel').textContent = data.version;
    if (data.host) renderHostIdentity(data.host);
    const h = data.host || state.hostInfo || {};
    const primaryIp = h.primaryIp || '0.0.0.0';
    const allIps = Array.isArray(h.ips) && h.ips.length ? h.ips.join(', ') : primaryIp;
    renderEnginePill(s);
    renderOpsBanner(data);
    // The engine status card was removed from the dashboard: its state already
    // lives in the top bar pill, so these elements may not exist anymore.
    const heroDot = $('#heroDot');
    if (heroDot) heroDot.className = 'dot ' + (s.running ? 'on' : 'off');
    const heroStatus = $('#heroStatus');
    if (heroStatus) heroStatus.textContent = s.running ? 'Proxy Engine Running' : 'Proxy Engine Stopped';
    const heroMeta = $('#heroMeta');
    if (heroMeta) heroMeta.textContent = s.running
      ? (s.uptimeSeconds ? 'Uptime: ' + formatUptime(s.uptimeSeconds) : 'Active')
      : 'Engine Stopped';

    const tAct = $('#tileActive'); if (tAct) tAct.textContent = String(s.activeConnections || 0);
    const tTot = $('#tileTotal'); if (tTot) tTot.textContent = String(s.totalConnections || 0);
    const te = $('#tileEntries'); if (te) te.textContent = String(c.entries || 0);
    const tg = $('#tileGateways'); if (tg) tg.textContent = String(c.gateways || 0);
    const tf = $('#tileFilters'); if (tf) tf.textContent = String(c.filters || 0);
    const ta = $('#tileAccounts'); if (ta) ta.textContent = String(c.accounts || 0);
    const tb = $('#tileBlocked'); if (tb) tb.textContent = String(s.blockedRequests || 0);
    const tbi = $('#tileBytesIn'); if (tbi) tbi.textContent = formatBytes(s.bytesIn || 0);
    const tbo = $('#tileBytesOut'); if (tbo) tbo.textContent = formatBytes(s.bytesOut || 0);
    const counterTitle = counterWindowText(s);
    for (const el of [tTot, tb, tbi, tbo]) if (el) el.title = counterTitle;
    const counterNote = $('#dashCounterWindow'); if (counterNote) counterNote.textContent = counterTitle;

    const statHost = $('#statServerHost');
    if (statHost) statHost.textContent = (h.hostname ? h.hostname + ' — ' : '') + allIps;
    const statAllIps = $('#statServerAllIps');
    if (statAllIps) statAllIps.textContent = `Panel UI: ${h.panelBind || '127.0.0.1'}:${h.panelPort || 8090}`;
    const statHttp = $('#statHttpListen');
    if (statHttp) statHttp.textContent = primaryIp + ':' + (s.httpPort || 8080);
    const statHttpSt = $('#statHttpState');
    if (statHttpSt) statHttpSt.textContent = s.httpOpen ? `Listening (PAC: http://${primaryIp}:${s.httpPort || 8080}/proxy.pac)` : (s.running ? 'Starting…' : 'Stopped');
    const statSocks = $('#statSocksListen');
    if (statSocks) statSocks.textContent = primaryIp + ':' + (s.socksPort || 1080);
    const statSocksSt = $('#statSocksState');
    if (statSocksSt) statSocksSt.textContent = s.running ? 'RFC 1928/1929 Active' : 'Stopped';
    const statAdmin = $('#statAdminListen');
    if (statAdmin) statAdmin.textContent = s.adminListen || '127.0.0.1:18080';
    const statUp = $('#statUptime');
    if (statUp) statUp.textContent = s.running ? formatUptime(s.uptimeSeconds) : 'Offline';
    const statMax = $('#statMaxConns');
    if (statMax) statMax.textContent = 'Max ' + (s.maxConnections || 2048) + ' concurrent connections';
    const statSec = $('#statSecurity');
    if (statSec) statSec.textContent =
      (s.adminReachable ? 'Loopback Admin API active · ' : 'Admin API offline · ') +
      'CIDR/IP & PBKDF2 Auth · Live Monitor Ready';

    const now = Date.now();
    const twoMinCutoff = now - 120000;
    monitor.rows = (Array.isArray(s.activity) ? s.activity : []).filter((r) => r.active || !r.startedAt || r.startedAt >= twoMinCutoff || (new Date(r.startedAt).getTime() >= twoMinCutoff));
    rememberActivity(monitor.rows);
    renderActivityTable();

    const auditEl = $('#dashAudit');
    if (auditEl) renderAuditRows(auditEl, (data.audit || []).slice(0, 8));
    renderDashGatewaysSummary(data.gateways || [], data.defaultGatewayId || 0);
    renderDashFiltersSummary(data.filters || [], data.gateways || []);
    renderDashAccountsSummary(data.accounts || [], data.filters || []);
    finishLoad('dashboard', generation);
    return true;
  } catch (err) {
    if (isAbortError(err)) return false;
    finishLoad('dashboard', generation, err);
    if (!opts.quiet) toast(err.message, true);
    return false;
  } finally {
    scheduleDashboardPolling();
  }
}

function renderDashGatewaysSummary(gateways, defaultGwId) {
  const el = $('#dashGatewaysSummary');
  if (!el) return;
  if (!gateways || !gateways.length) {
    el.innerHTML = '<span class="muted">System Default (direct)</span>';
    return;
  }
  el.innerHTML = gateways.map((gw) => {
    const isDef = Number(gw.id) === Number(defaultGwId);
    const badge = !gw.enabled
      ? '<span class="badge dirty">Disabled</span>'
      : isDef
        ? '<span class="badge used">Default</span>'
        : '<span class="badge route">' + esc(gw.type.toUpperCase()) + '</span>';
    return `<div class="row" style="justify-content:space-between;align-items:center;padding:4px 0;border-bottom:1px solid #232338">
      <span><strong>${esc(gw.name)}</strong></span>
      ${badge}
    </div>`;
  }).join('');
}

function renderDashFiltersSummary(filters, gateways) {
  const el = $('#dashFiltersSummary');
  if (!el) return;
  if (!filters || !filters.length) {
    el.innerHTML = '<span class="muted">No web filters configured.</span>';
    return;
  }
  el.innerHTML = filters.map((f) => {
    const modeBadge = f.mode === 'block'
      ? '<span class="badge dirty">Block</span>'
      : f.mode === 'route'
        ? '<span class="badge">Route</span>'
        : '<span class="badge used">Allow</span>';
    return `<div class="row" style="justify-content:space-between;align-items:center;padding:4px 0;border-bottom:1px solid #232338">
      <span><strong>${esc(f.name)}</strong></span>
      ${modeBadge}
    </div>`;
  }).join('');
}

function renderDashAccountsSummary(accounts, filters) {
  const el = $('#dashAccountsSummary');
  if (!el) return;
  if (!accounts || !accounts.length) {
    el.innerHTML = '<span class="muted">No proxy accounts configured.</span>';
    return;
  }
  const filterMap = Object.create(null);
  for (const f of filters || []) filterMap[f.id] = f.name;

  el.innerHTML = accounts.map((a) => {
    const filterName = a.webFilterId && filterMap[a.webFilterId] ? filterMap[a.webFilterId] : (a.webFilterId ? 'Filter #' + a.webFilterId : 'No filter');
    const badge = a.enabled ? '<span class="badge used">Enabled</span>' : '<span class="badge dirty">Disabled</span>';
    return `<div class="row" style="justify-content:space-between;align-items:center;padding:4px 0;border-bottom:1px solid #232338">
      <span><strong>${esc(a.username)}</strong> <span class="muted">· ${esc(filterName)}</span></span>
      ${badge}
    </div>`;
  }).join('');
}

function renderAuditRows(container, rows) {
  if (!rows || !rows.length) {
    container.innerHTML = '<div class="empty">No audit events recorded yet.</div>';
    return;
  }
  container.innerHTML = rows
    .map(
      (r) =>
        `<div class="audit-row">` +
        `<span class="when mono">${esc((r.ts || '').slice(0, 19).replace('T', ' '))}</span>` +
        `<span class="badge">${esc(r.action)}</span>` +
        `<span class="what"><strong>${esc(r.target)}</strong> ${esc(r.detail)}</span>` +
        `</div>`
    )
    .join('');
}

async function reconcileEngineUI() {
  if (!state.authenticated || state.mustChangePassword) return;
  if (state.view === 'dashboard') {
    await loadDashboard({ quiet: true });
    return;
  }
  const epoch = state.viewEpoch;
  try {
    const result = requireOperationOk(await api('/api/status'), 'Unable to read engine state');
    if (epoch !== state.viewEpoch || state.mustChangePassword) return;
    state.engineStatus = result.status || result;
    renderEnginePill(state.engineStatus);
  } catch (err) {
    if (!isAbortError(err) && err.kind !== 'auth' && err.kind !== 'password') toast(err.message, true);
  }
}

async function runEngineAction(endpoint, label) {
  if (state.enginePending || state.mustChangePassword || !state.authenticated || state.loggingOut) return false;
  if (endpoint === '/api/stop' && !window.confirm('Stop the engine? Active proxy connections will be interrupted.')) return false;
  if (endpoint === '/api/restart' && !window.confirm('Restart the engine? Active proxy connections will be interrupted.')) return false;

  const controls = ['#btnReload', '#btnRestart', '#btnStop', '#btnReloadFilters', '#btnReloadAccounts'].map($).filter(Boolean);
  const disabled = controls.map((button) => button.disabled);
  const trigger = endpoint === '/api/stop' ? $('#btnStop') : endpoint === '/api/restart' ? $('#btnRestart') : $('#btnReload');
  const originalText = trigger.textContent;
  const logEl = $('#heroLog');
  const actionView = state.view;
  state.enginePending = true;
  stopDashboardPolling();
  controls.forEach((button) => { button.disabled = true; });
  trigger.textContent = label + '…';
  trigger.setAttribute('aria-busy', 'true');
  logEl.hidden = false;
  logEl.textContent = label + '…';
  try {
    const res = requireOperationOk(await api(endpoint, { method: 'POST', timeout: 90000, preserve: true }), label + ' failed');
    if (res.code === 'restart_required') {
      if (res.restarted === true) {
        const details = Array.isArray(res.log) && res.log.length ? res.log.join('\n') : '';
        logEl.textContent = 'Listener changes applied. The engine restarted automatically.' + (details ? '\n' + details : '');
        toast('Engine restarted to apply listener changes');
        await reconcileEngineUI();
        return true;
      }
      throw new ApiError(restartRequiredMessage(), 'restart', res.status || 200, 'restart_required');
    }
    logEl.textContent = Array.isArray(res.log) && res.log.length ? res.log.join('\n') : 'Completed successfully.';
    toast(label + ' complete');
    await reconcileEngineUI();
    return true;
  } catch (err) {
    if (isAbortError(err)) return false;
    if (err.kind === 'restart' || err.code === 'restart_required') {
      const message = restartRequiredMessage();
      logEl.textContent = message;
      toast(message, true);
      if (endpoint !== '/api/restart' && window.confirm('Restart the engine now to apply the listener changes? Active proxy connections will be interrupted.')) {
        trigger.textContent = 'Restarting engine…';
        logEl.textContent = 'Restarting engine to apply listener changes…';
        try {
          const restarted = requireOperationOk(await api('/api/restart', { method: 'POST', timeout: 90000, preserve: true }), 'Engine restart failed');
          const details = Array.isArray(restarted.log) && restarted.log.length ? restarted.log.join('\n') : '';
          logEl.textContent = 'Listener changes applied. The engine restarted successfully.' + (details ? '\n' + details : '');
          toast('Engine restarted to apply listener changes');
          await reconcileEngineUI();
          return true;
        } catch (restartErr) {
          if (isAbortError(restartErr)) return false;
          logEl.textContent = 'Error: ' + restartErr.message;
          toast(restartErr.message, true);
          if (restartErr.kind !== 'auth' && restartErr.kind !== 'password') await reconcileEngineUI();
          return false;
        }
      }
      await reconcileEngineUI();
      return false;
    }
    logEl.textContent = 'Error: ' + err.message;
    toast(err.message, true);
    if (err.kind !== 'auth' && err.kind !== 'password') await reconcileEngineUI();
    return false;
  } finally {
    state.enginePending = false;
    setTimeout(() => { if (!state.enginePending) logEl.hidden = true; }, 6000);
    controls.forEach((button, index) => { button.disabled = disabled[index]; });
    trigger.textContent = originalText;
    trigger.removeAttribute('aria-busy');
    if (state.authenticated && !state.loggingOut && !state.mustChangePassword && state.view !== actionView) {
      loadCurrentView(true);
    }
    scheduleDashboardPolling();
  }
}

$('#btnReload').addEventListener('click', () => runEngineAction('/api/reload', 'Hot-reloading engine'));
$('#btnRestart').addEventListener('click', () => runEngineAction('/api/restart', 'Restarting engine'));
$('#btnStop').addEventListener('click', () => runEngineAction('/api/stop', 'Stopping engine'));
const btnAudit = $('#btnViewAudit');
if (btnAudit) btnAudit.addEventListener('click', () => switchView('maintenance'));

// Compact 3-action engine menu (⋮)
(function setupEngineMenu() {
  const btn = $('#btnEngineMenu');
  const menu = $('#engineMenu');
  if (!btn || !menu) return;
  const close = () => { menu.classList.add('hidden'); btn.setAttribute('aria-expanded', 'false'); };
  btn.addEventListener('click', (e) => {
    e.stopPropagation();
    const open = menu.classList.contains('hidden');
    menu.classList.toggle('hidden', !open);
    btn.setAttribute('aria-expanded', String(open));
  });
  menu.addEventListener('click', () => close());
  document.addEventListener('click', (e) => { if (!menu.contains(e.target) && e.target !== btn) close(); });
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape') close(); });
})();

// Dashboard cards open the activity dialog (filtered)
function openActivityModal(filter) {
  const modal = $('#activityModal');
  if (!modal) return;
  monitor.filter = filter || 'all';
  $$('[data-mon-filter]').forEach((t) => t.classList.toggle('active', t.dataset.monFilter === monitor.filter));
  renderActivityTable();
  if (!modal.open) {
    if (typeof modal.showModal === 'function') modal.showModal();
    else modal.setAttribute('open', '');
  }
}
$$('[data-open-activity]').forEach((el) => {
  el.addEventListener('click', () => openActivityModal(el.dataset.openActivity));
});
const btnActivityClose = $('#activityModalClose');
if (btnActivityClose) btnActivityClose.addEventListener('click', () => $('#activityModal').close());
['#activityModal', '#trafficModal'].forEach((sel) => {
  const d = $(sel);
  if (d) d.addEventListener('click', (e) => { if (e.target === d) d.close(); });
});

// ------------------------------------------------------------------ lists

function renderListPicker() {
  const picker = $('#listPicker');
  if (!state.lists.length) {
    picker.innerHTML = '<div class="empty">No domain lists found. Create one above.</div>';
    $('#listDetail').classList.add('hidden');
    state.currentList = null;
    return;
  }
  picker.innerHTML = state.lists.map((l) => {
    const active = state.currentList && state.currentList.name === l.name;
    const refs = (l.referencedBy || []).length ? '<span class="badge used">In use</span>' : '';
    return (
      `<button type="button" class="list-item list-select${active ? ' active' : ''}" data-list="${esc(l.name)}" aria-pressed="${active ? 'true' : 'false'}">` +
      `<span class="title"><strong>${esc(l.name)}</strong><span class="sub mono">${esc(l.file)}</span></span>` +
      `${refs}<span class="badge">${esc(l.entries || 0)}</span></button>`
    );
  }).join('');
  picker.querySelectorAll('.list-select').forEach((item) => {
    item.addEventListener('click', () => selectList(item.dataset.list));
  });
}

async function loadLists() {
  const generation = beginLoad('lists');
  try {
    const data = requireOperationOk(await api('/api/lists'), 'Unable to load domain lists');
    if (!loadIsFresh('lists', generation)) return false;
    state.lists = data.lists || [];
    $('#listCount').textContent = String(state.lists.length);
    $('#listEntries').textContent = String(state.lists.reduce((s, l) => s + (Number(l.entries) || 0), 0));
    $('#listDupes').textContent = String(data.duplicates || 0);
    renderListPicker();

    if (state.currentList) {
      const still = state.lists.find((l) => l.name === state.currentList.name);
      if (still) await selectList(still.name, true, generation);
      else {
        state.currentList = null;
        $('#listDetail').classList.add('hidden');
        renderListPicker();
      }
    } else if (state.lists.length) {
      await selectList(state.lists[0].name, false, generation);
    }
    finishLoad('lists', generation);
    return true;
  } catch (err) {
    if (isAbortError(err)) return false;
    finishLoad('lists', generation, err);
    toast(err.message, true);
    return false;
  }
}

function validateListName(value, excludeName) {
  const name = String(value || '').replace(/\.txt$/i, '').trim();
  if (!name) return { error: 'Enter a list name.' };
  if (name.length > 64) return { error: 'List names must be 64 characters or fewer.' };
  if (!/^[A-Za-z0-9 _().&+-]+$/.test(name) || name === '.' || name === '..') {
    return { error: 'Use letters, digits, spaces, dash, underscore, or dot.' };
  }
  if (excludeName && name === excludeName) return { error: 'Enter a name different from the current name.' };
  if (state.lists.some((list) => list.name !== excludeName && String(list.name).toLowerCase() === name.toLowerCase())) {
    return { error: 'A list with this name already exists.' };
  }
  return { name };
}

$('#listCreateForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  $('#listCreateErr').textContent = '';
  const checked = validateListName($('#newListName').value);
  if (checked.error) {
    $('#listCreateErr').textContent = checked.error;
    $('#newListName').focus();
    return;
  }
  await withPending($('#listCreateForm button[type=submit]'), 'Creating…', async () => {
    try {
      const res = requireOperationOk(await api('/api/lists', { method: 'POST', body: { name: checked.name } }), 'List creation failed');
      $('#newListName').value = '';
      state.currentList = Object.assign({}, res.list || { name: checked.name }, { name: (res.list && res.list.name) || checked.name });
      toast('Created list ' + checked.name);
      await loadLists();
      return true;
    } catch (err) {
      if (!isAbortError(err)) $('#listCreateErr').textContent = err.message;
      return false;
    }
  });
});

async function selectList(name, keepPage, generation) {
  const managed = !generation;
  if (!keepPage) state.listPage = 0;
  const gen = managed ? beginLoad('lists') : generation;
  const listName = String(name);
  const requestedPage = state.listPage;
  try {
    const search = $('#listSearch').value.trim();
    const qs = `?offset=${state.listPage * state.listLimit}&limit=${state.listLimit}&search=${encodeURIComponent(search)}`;
    const data = requireOperationOk(await api('/api/lists/' + encodeURIComponent(listName) + qs), 'Unable to load list entries');
    if (!loadIsFresh('lists', gen)) return false;
    if (state.listPage !== requestedPage) return false;
    if (state.listPage > 0 && state.listPage * state.listLimit >= (Number(data.total) || 0)) {
      state.listPage -= 1;
      return selectList(listName, true, gen);
    }
    state.currentList = data;
    const resolvedName = data.name || listName;

    $('#listDetail').classList.remove('hidden');
    $('#detailName').textContent = resolvedName;
    $('#pageListName').textContent = resolvedName;
    $('#detailBadge').textContent = (data.total || 0) + ' domains';
    $('#exportTxt').href = '/api/lists/' + encodeURIComponent(resolvedName) + '/export?format=txt';
    $('#exportCsv').href = '/api/lists/' + encodeURIComponent(resolvedName) + '/export?format=csv';
    const refs = (data.referencedBy || []).map((r) => `${r.filter} (${r.kind})`).join(', ');
    $('#detailRefs').textContent = refs ? 'Used by: ' + refs : 'Not yet assigned to a web filter or gateway.';

    const entriesEl = $('#entriesList');
    if (!data.items || !data.items.length) {
      entriesEl.innerHTML = '<div class="empty">No matching entries in this list.</div>';
    } else {
      entriesEl.innerHTML = data.items.map((row) => {
        const value = String(row.value == null ? '' : row.value);
        return (
          `<div class="entry">` +
          `<span class="entry-value" title="${esc(value)}">${esc(value)}</span>` +
          `<span class="badge">${esc(row.kind)}</span>` +
          `<button type="button" class="small danger" data-del="${esc(value)}" aria-label="Remove ${esc(value)}">✕</button></div>`
        );
      }).join('');
      entriesEl.querySelectorAll('button[data-del]').forEach((btn) => {
        btn.addEventListener('click', async () => {
          const value = btn.dataset.del;
          if (!window.confirm('Remove ' + value + ' from ' + resolvedName + '?')) return;
          await withPending(btn, 'Removing…', async () => {
            try {
              const res = requireOperationOk(await api('/api/lists/' + encodeURIComponent(resolvedName) + '/entries', {
                method: 'DELETE', body: { values: [value] }
              }), 'Entry removal failed');
              toast('Removed ' + value + ' & updated engine');
              await loadLists();
              return res.ok !== false;
            } catch (err) {
              if (!isAbortError(err)) toast(err.message, true);
              return false;
            }
          });
        });
      });
    }

    const totalPages = Math.max(1, Math.ceil((data.total || 0) / state.listLimit));
    $('#pageInfo').textContent = `Page ${state.listPage + 1} of ${totalPages}`;
    $('#prevPage').disabled = state.listPage <= 0;
    $('#nextPage').disabled = state.listPage + 1 >= totalPages;
    $$('#listPicker .list-select').forEach((el) => {
      const active = el.dataset.list === resolvedName;
      el.classList.toggle('active', active);
      el.setAttribute('aria-pressed', active ? 'true' : 'false');
    });
    if (managed) finishLoad('lists', gen);
    return true;
  } catch (err) {
    if (isAbortError(err)) return false;
    if (!managed) throw err;
    finishLoad('lists', gen, err);
    toast(err.message, true);
    return false;
  }
}

$('#btnRenameList').addEventListener('click', () => {
  if (!state.currentList) return;
  state.dirtyForms.delete('rename');
  $('#renameListName').value = state.currentList.name;
  $('#renameListErr').textContent = '';
  $('#renameListForm').classList.remove('hidden');
  $('#renameListName').focus();
  $('#renameListName').select();
});

$('#renameListName').addEventListener('input', () => state.dirtyForms.add('rename'));

$('#renameListCancel').addEventListener('click', () => {
  if (!confirmDiscardChanges()) return;
  $('#renameListForm').classList.add('hidden');
  state.dirtyForms.delete('rename');
  $('#btnRenameList').focus();
});

$('#renameListForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  $('#renameListErr').textContent = '';
  if (!state.currentList) return;
  const oldName = state.currentList.name;
  const checked = validateListName($('#renameListName').value, oldName);
  if (checked.error) {
    $('#renameListErr').textContent = checked.error;
    $('#renameListName').focus();
    return;
  }
  await withPending($('#renameListForm button[type=submit]'), 'Renaming…', async () => {
    try {
      const res = requireOperationOk(await api('/api/lists/' + encodeURIComponent(oldName), {
        method: 'PUT', body: { name: checked.name }
      }), 'List rename failed');
      if (state.currentList && state.currentList.name === oldName) {
        state.currentList = Object.assign({}, res.list || state.currentList, { name: (res.list && res.list.name) || checked.name });
      }
      $('#renameListForm').classList.add('hidden');
      state.dirtyForms.delete('rename');
      toast('Renamed list to ' + checked.name);
      await loadLists();
      $('#btnRenameList').focus();
      return true;
    } catch (err) {
      if (!isAbortError(err)) $('#renameListErr').textContent = err.message;
      return false;
    }
  });
});

$('#listSearch').addEventListener('input', () => {
  clearTimeout(selectList.timer);
  selectList.timer = setTimeout(() => {
    if (state.currentList) selectList(state.currentList.name);
  }, 250);
});

$('#prevPage').addEventListener('click', () => {
  if (state.listPage > 0 && state.currentList) {
    state.listPage -= 1;
    selectList(state.currentList.name, true);
  }
});

$('#nextPage').addEventListener('click', () => {
  if (state.currentList) {
    state.listPage += 1;
    selectList(state.currentList.name, true);
  }
});

$('#btnDeleteList').addEventListener('click', async () => {
  if (!state.currentList || !confirmDiscardChanges()) return;
  const name = state.currentList.name;
  if (!window.confirm('Delete list "' + name + '"? A backup is kept in data/backups/.')) return;
  await withPending($('#btnDeleteList'), 'Deleting…', async () => {
    try {
      requireOperationOk(await api('/api/lists/' + encodeURIComponent(name), { method: 'DELETE' }), 'List deletion failed');
      discardAllEditors();
      state.currentList = null;
      toast('Deleted ' + name);
      await loadLists();
      return true;
    } catch (err) {
      if (!isAbortError(err)) toast(err.message, true);
      return false;
    }
  });
});

$('#btnBulkCheck').addEventListener('click', async () => {
  if (!state.currentList) return;
  const text = $('#bulkInput').value;
  const listName = state.currentList.name;
  if (!text.trim()) return toast('Paste domains first', true);
  await withPending($('#btnBulkCheck'), 'Checking…', async () => {
    try {
      const res = requireOperationOk(await api('/api/lists/' + encodeURIComponent(listName) + '/bulk', {
        method: 'POST', body: { text, dryRun: true }
      }), 'Domain validation failed');
      if (state.view !== 'lists' || !state.currentList || state.currentList.name !== listName) return false;
      const s = res.summary || {};
      const rep = $('#bulkReport');
      rep.classList.remove('hidden');
      rep.innerHTML =
        `<div>Ready to add: <strong class="ok">${esc(s.new || 0)}</strong> · ` +
        `Duplicates: <strong>${esc(s.duplicate || 0)}</strong> · ` +
        `In other lists: <strong>${esc(s.elsewhere || 0)}</strong> · ` +
        `Invalid: <strong class="err">${esc(s.invalid || 0)}</strong></div>` +
        (res.wouldAdd && res.wouldAdd.length
          ? `<div class="samples mono">${res.wouldAdd.slice(0, 40).map(esc).join(', ')}${res.wouldAdd.length > 40 ? '…' : ''}</div>`
          : '');
      return true;
    } catch (err) {
      if (!isAbortError(err)) toast(err.message, true);
      return false;
    }
  });
});

$('#btnBulkImport').addEventListener('click', async () => {
  if (!state.currentList) return;
  const text = $('#bulkInput').value;
  const listName = state.currentList.name;
  if (!text.trim()) return toast('Paste domains first', true);
  await withPending($('#btnBulkImport'), 'Adding…', async () => {
    try {
      const res = requireOperationOk(await api('/api/lists/' + encodeURIComponent(listName) + '/bulk', {
        method: 'POST', body: { text, restart: true }
      }), 'Domain import failed');
      if (state.view === 'lists' && state.currentList && state.currentList.name === listName) {
        $('#bulkInput').value = '';
        $('#bulkReport').classList.add('hidden');
      }
      toast(`Added ${res.added || 0} domains to ${listName} & reloaded engine`);
      await loadLists();
      return true;
    } catch (err) {
      if (!isAbortError(err)) toast(err.message, true);
      return false;
    }
  });
});

$('#btnRegenPac').addEventListener('click', async () => {
  await withPending($('#btnRegenPac'), 'Regenerating…', async () => {
    try {
      const res = requireOperationOk(await api('/api/pac', { method: 'POST' }), 'PAC regeneration failed');
      toast((res.log && res.log[0]) || 'PAC regenerated');
      return true;
    } catch (err) {
      if (!isAbortError(err)) toast(err.message, true);
      return false;
    }
  });
});

// ------------------------------------------------------------------ web filters

const FILTER_MODE_NOTES = {
  allow: '<strong>Allow-list:</strong> only the sites listed here are reachable. Everything else is dropped. Always-Blocked entries stay denied on top of it.',
  block: '<strong>Block-list:</strong> the whole internet is reachable except the sites listed here. Always-Blocked entries are denied as well.',
  route: '<strong>Route only:</strong> the sites listed here are forced out of the egress binding below. Other traffic keeps its normal route. Always-Blocked entries are still denied in this mode.'
};

function updateFilterModeLabels() {
  const mode = $('#filterMode').value;
  if (mode === 'allow') {
    $('#filterDomainsLabel').textContent = 'Allowed Domains / CIDRs (one per line)';
    $('#filterDomainsHint').textContent = 'Permitted destinations when Filter Mode is Allow-list';
    $('#filterListsLabel').textContent = 'Linked Allow Lists (Sites/*.txt)';
  } else if (mode === 'route') {
    $('#filterDomainsLabel').textContent = 'Routed Domains / CIDRs (one per line)';
    $('#filterDomainsHint').textContent = 'Only these destinations are sent out the selected interface; all other traffic keeps its normal route';
    $('#filterListsLabel').textContent = 'Linked Route Lists (Sites/*.txt)';
  } else {
    $('#filterDomainsLabel').textContent = 'Blocked Domains / CIDRs (one per line)';
    $('#filterDomainsHint').textContent = 'Denied destinations when Filter Mode is Block-list (all other sites allowed)';
    $('#filterListsLabel').textContent = 'Linked Block Lists (Sites/*.txt)';
  }
  const note = $('#filterModeNote');
  if (note) {
    note.innerHTML = (FILTER_MODE_NOTES[mode] || ('<strong>Stored mode "' + esc(mode) + '"</strong> is not one of the modes this panel knows (allow / block / route). It is kept as-is instead of being rewritten.')) +
      ' Interface routes are managed automatically; a bound request that still cannot connect is blocked instead of escaping through another adapter.';
  }
}

$('#filterMode').addEventListener('change', () => {
  updateFilterModeLabels();
  state.dirtyForms.add('filter');
});

// ---------------------------------------------------------------- egress binding

// Adapters are reported with `index` by /api/adapters and /api/filters; older
// payloads used `interfaceIndex`. Normalise once so a stored ifIndex can be
// matched against the option list instead of silently collapsing to blank.
function normalizedAdapters() {
  const out = [];
  for (const ad of state.adapters || []) {
    if (!ad) continue;
    const ifIndex = Number(ad.interfaceIndex != null ? ad.interfaceIndex : ad.index) || 0;
    const rawIps = (ad.ips || []).map((item) => (typeof item === 'string' ? item : (item && item.ip) || '')).filter(Boolean);
    const ips = rawIps.filter((ip) => !ip.startsWith('127.') && ip !== '::1');
    const name = String(ad.name || ('Adapter #' + ifIndex));
    out.push({
      name,
      ifIndex,
      ips,
      status: String(ad.status || ''),
      gateways: Array.isArray(ad.gateways) ? ad.gateways.filter(Boolean) : []
    });
  }
  return out.sort((a, b) => (a.status === 'Up' ? 0 : 1) - (b.status === 'Up' ? 0 : 1) || a.ifIndex - b.ifIndex);
}

function adapterOptionLabel(ad) {
  const bits = [ad.name, 'IfIndex #' + ad.ifIndex];
  if (ad.ips.length) bits.push(ad.ips.join(', '));
  else bits.push('no IPv4 address');
  if (ad.status && ad.status !== 'Up') bits.push(ad.status);
  else if (ad.gateways.length) bits.push('via ' + ad.gateways.join('/'));
  return bits.join(' · ');
}

function findAdapter(ifIndex) {
  const want = Number(ifIndex) || 0;
  if (want <= 0) return null;
  return normalizedAdapters().find((ad) => ad.ifIndex === want) || null;
}

// Select an option even when it is not (or is no longer) part of the enumerated
// list: the stored value is appended and, if a disabled placeholder was rejected
// by the browser, re-enabled so the picker can never render blank.
function ensureSelectValue(sel, value, labelText, className) {
  if (!sel) return false;
  const want = String(value == null ? '' : value);
  if (want === '') { sel.value = ''; return sel.value === ''; }
  sel.value = want;
  if (sel.value === want) return true;
  let opt = Array.from(sel.options).find((o) => o.value === want);
  if (!opt) {
    opt = document.createElement('option');
    opt.value = want;
    sel.appendChild(opt);
  }
  opt.textContent = labelText;
  if (className) opt.className = className;
  opt.disabled = false;
  sel.value = want;
  return sel.value === want;
}

function fillAdapterSelect(sel, storedIfIndex, blankLabel) {
  if (!sel) return { missing: false };
  const adapters = normalizedAdapters();
  const want = Number(storedIfIndex) || 0;
  const options = ['<option value="">' + esc(blankLabel) + '</option>'];
  for (const ad of adapters) {
    options.push(`<option value="${esc(String(ad.ifIndex))}">${esc(adapterOptionLabel(ad))}</option>`);
  }
  sel.innerHTML = options.join('');
  if (want <= 0) { sel.value = ''; return { missing: false }; }
  const present = adapters.some((ad) => ad.ifIndex === want);
  if (present) { sel.value = String(want); return { missing: false }; }
  const ad = { name: 'Stored adapter', ifIndex: want, ips: [], status: '', gateways: [] };
  const label = '(IfIndex #' + want + ') — NOT PRESENT RIGHT NOW';
  options.push('<option value="' + esc(String(want)) + '" class="is-missing" disabled>' + esc(label) + '</option>');
  sel.innerHTML = options.join('');
  const ok = ensureSelectValue(sel, want, label, 'is-missing');
  return { missing: !present || !ok };
}

function fillBindIpSelect(sel, ifIndex, storedIp, adapterMissing) {
  if (!sel) return;
  const ad = findAdapter(ifIndex);
  const want = String(storedIp || '').trim() || '0.0.0.0';
  const options = ['<option value="0.0.0.0">— Any address on the chosen adapter —</option>'];
  const ips = ad ? ad.ips : [];
  for (const ip of ips) {
    options.push('<option value="' + esc(ip) + '">' + esc(ip) + (ad ? ' · ' + esc(ad.name) + ' (IfIndex #' + ad.ifIndex + ')' : '') + '</option>');
  }
  sel.innerHTML = options.join('');
  if (want === '0.0.0.0') { sel.value = '0.0.0.0'; return; }
  const known = ips.indexOf(want) !== -1;
  const label = want + (adapterMissing ? ' — stored address, adapter NOT PRESENT right now' : ' — stored address, not on the selected adapter');
  if (known) sel.value = want;
  else ensureSelectValue(sel, want, label, 'is-missing');
}

function describeEgress(ifIndex, ip) {
  const ad = findAdapter(ifIndex);
  const idx = Number(ifIndex) || 0;
  if (idx <= 0 && (!ip || ip === '0.0.0.0')) return 'System default routing (no binding)';
  const who = ad ? ad.name : 'Stored adapter';
  const state_ = ad ? (ad.status === 'Up' ? '' : ' — adapter is ' + (ad.status || 'down')) : ' — NOT PRESENT right now';
  const addr = ip && ip !== '0.0.0.0' ? ' · bound to ' + ip : ' · any adapter address';
  return (idx > 0 ? who + ' (IfIndex #' + idx + ')' : 'Bind IP ' + ip) + addr + state_;
}

function routeManagementMode() {
  return 'auto';
}

// Routing is automatic and has no user-facing toggle. Keep the compatibility
// entry point so existing settings/status payloads can refresh editor hints.
function applyRouteManagementMode() {
  if (typeof updateEgressHints === 'function') {
    if ($('#filterEditor')?.open) updateEgressHints('filter');
    if ($('#accountEditor')?.open) updateEgressHints('account');
  }
}

// ------------------------------------------------------------------ egress pools

// Contract: { id, name, strategy: "sticky"|"round-robin", enabled, members: [ { interfaceIndex, bindIP, weight } ] }
function normalizePoolMember(member) {
  const m = member || {};
  const rawIp = m.bindIP != null ? m.bindIP : (m.bindIp != null ? m.bindIp : m.bind_ip);
  return {
    interfaceIndex: Number(m.interfaceIndex != null ? m.interfaceIndex : m.interface_index) || 0,
    bindIP: String(rawIp == null ? '' : rawIp).trim(),
    weight: Math.max(1, Math.min(1000, Number(m.weight) || 1))
  };
}

function normalizePools(payload) {
  const list = Array.isArray(payload) ? payload : (payload && Array.isArray(payload.pools) ? payload.pools : []);
  return list.map((p) => ({
    id: Number(p.id) || 0,
    name: String(p.name == null ? '' : p.name).trim() || ('Pool #' + (Number(p.id) || 0)),
    strategy: String(p.strategy || '').trim().toLowerCase() === 'round-robin' ? 'round-robin' : 'sticky',
    enabled: p.enabled !== false && p.enabled !== 0,
    members: (Array.isArray(p.members) ? p.members : []).map(normalizePoolMember)
  })).filter((p) => p.id > 0);
}

function poolById(id) {
  const want = Number(id) || 0;
  if (want <= 0) return null;
  return (state.pools || []).find((p) => Number(p.id) === want) || null;
}

function poolUsage(poolId) {
  const want = Number(poolId) || 0;
  if (want <= 0) return '';
  const users = [];
  for (const f of state.filters || []) if (Number(f.egressPoolId) === want) users.push('filter ' + f.name);
  for (const a of state.accounts || []) if (Number(a.egressPoolId) === want) users.push('account ' + a.username);
  return users.length ? users.join(', ') : '';
}

// A pool select must keep a stored id even when that pool is gone or disabled, so
// the binding never silently drops to "None" on save.
function fillPoolSelect(sel, storedId, noneLabel) {
  if (!sel) return;
  const want = Number(storedId) || 0;
  sel.dataset.storedId = String(want);
  const pools = state.pools || [];
  const options = ['<option value="0">' + esc(noneLabel) + '</option>'];
  for (const p of pools) {
    options.push('<option value="' + esc(String(p.id)) + '">' + esc(p.name) +
      ' (' + esc(p.strategy) + ', ' + (p.members || []).length + ' member' + (p.members.length === 1 ? '' : 's') + ')' +
      (p.enabled ? '' : ' — disabled') + '</option>');
  }
  sel.innerHTML = options.join('');
  if (want <= 0) { sel.value = '0'; return; }
  const known = pools.some((p) => Number(p.id) === want);
  if (known) { sel.value = String(want); return; }
  ensureSelectValue(sel, String(want), 'Stored pool #' + want + ' — not available right now', 'is-missing');
}

function poolSummary(poolId) {
  const want = Number(poolId) || 0;
  if (want <= 0) return '';
  const pool = poolById(want);
  if (!pool) return 'pool #' + want + ' (missing)';
  return pool.name + ' (' + pool.strategy + ', ' + (pool.members || []).length + ' members' + (pool.enabled ? '' : ', disabled') + ')';
}

async function loadPools(options) {
  const opts = options || {};
  const generation = beginLoad('pools');
  try {
    const res = requireOperationOk(await api('/api/pools'), 'Unable to load egress pools');
    const previous = state.pools;
    if (!loadIsFresh('pools', generation)) return false;
    state.pools = normalizePools(res);
    state.poolsLoaded = true;
    if (!state.pools.length && previous.length && opts.quiet) state.pools = previous;
    renderPoolsList();
    finishLoad('pools', generation);
    return true;
  } catch (err) {
    if (isAbortError(err)) return false;
    finishLoad('pools', generation, err);
    if (!opts.quiet) $('#poolsErr').textContent = err.message;
    return false;
  }
}

// Fetch pools without ever failing the caller: filters/accounts editors need the
// names, but a missing /api/pools endpoint must not blank the filter list.
async function refreshPoolsQuietly() {
  try {
    const res = await api('/api/pools', { timeout: 8000 });
    if (res && res.ok === false) return false;
    state.pools = normalizePools(res);
    state.poolsLoaded = true;
    if (state.view === 'network') renderPoolsList();
    // If an editor was opened before the pool list arrived, backfill its select
    // without disturbing an operator who already changed it.
    if ($('#filterEditor')?.open && $('#filterId').value) {
      const stored = Number($('#filterEgressPool').dataset.storedId) || 0;
      const sel = $('#filterEgressPool');
      if (stored > 0 && (sel.value === '0' || !sel.value)) { fillPoolSelect(sel, stored, EGRESS_SCOPES.filter.blankPool); updateEgressHints('filter'); }
    }
    if ($('#accountEditor')?.open && $('#accountId').value) {
      const stored = Number($('#accountEgressPool').dataset.storedId) || 0;
      const sel = $('#accountEgressPool');
      if (stored > 0 && (sel.value === '0' || !sel.value)) { fillPoolSelect(sel, stored, EGRESS_SCOPES.account.blankPool); updateEgressHints('account'); }
    }
    return true;
  } catch (err) {
    return false;
  }
}

function renderPoolsList() {
  const el = $('#poolsList');
  if (!el) return;
  if (!state.pools.length) {
    el.innerHTML = '<div class="empty">No egress pools yet. Add one to pin or spread filter/account traffic across several adapters.</div>';
    return;
  }
  el.innerHTML = state.pools.map((p) => {
    const members = (p.members || []).map((m) => 'NIC #' + (m.interfaceIndex || 0) +
      (m.bindIP ? ' @ ' + m.bindIP : ' (any address)') + (m.weight > 1 ? ' ×' + m.weight : '')).join(', ') || 'no members yet';
    const usage = poolUsage(p.id);
    const missing = (p.members || []).filter((m) => m.interfaceIndex > 0 && !findAdapter(m.interfaceIndex)).map((m) => m.interfaceIndex);
    return (
      `<div class="list-item static-item" style="flex-wrap:wrap">` +
      `<div class="title"><strong>${esc(p.name)}</strong>` +
      `<div class="sub mono">${esc(p.strategy)} · ${esc(members)}</div>` +
      `<div class="muted mono">${usage ? 'Used by: ' + esc(usage) : 'Not selected by any filter or account'}</div>` +
      (missing.length ? `<div class="pool-member-note warn">⚠ adapter${missing.length > 1 ? 's' : ''} #${missing.join(', #')} not present on this machine right now</div>` : '') +
      `</div>` +
      (p.enabled ? '<span class="badge used">Enabled</span>' : '<span class="badge dirty">Disabled</span>') +
      `<button type="button" class="small" data-edit-pool="${esc(p.id)}" aria-label="Edit ${esc(p.name)}">Edit</button>` +
      `<button type="button" class="small danger" data-del-pool="${esc(p.id)}" aria-label="Delete ${esc(p.name)}">Delete</button></div>`
    );
  }).join('');

  el.querySelectorAll('button[data-edit-pool]').forEach((btn) => {
    btn.addEventListener('click', () => openPoolEditor(Number(btn.dataset.editPool), btn));
  });
  el.querySelectorAll('button[data-del-pool]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const id = Number(btn.dataset.delPool);
      const usage = poolUsage(id);
      if (!confirmDiscardChanges()) return;
      if (!window.confirm('Delete this egress pool?' + (usage ? '\n\nIt is currently used by: ' + usage + '. Those filters/accounts fall back to their own adapter / bind IP.' : ''))) return;
      await withPending(btn, 'Deleting…', async () => {
        try {
          requireOperationOk(await api('/api/pools/' + id, { method: 'DELETE' }), 'Egress pool deletion failed');
          if ($('#poolId').value === String(id)) discardAllEditors();
          toast('Egress pool deleted');
          await loadPools({ quiet: true });
          renderPoolsList();
          if (state.view === 'filters') await loadFilters();
          if (state.view === 'accounts') await loadAccounts();
          $('#btnAddPool').focus();
          return true;
        } catch (err) {
          if (!isAbortError(err)) toast(err.message, true);
          return false;
        }
      });
    });
  });
}

function poolMemberRow(member) {
  const wrap = document.createElement('div');
  wrap.className = 'pool-member-row';
  wrap.innerHTML =
    '<div>' +
    '<div class="pool-member-head"><span class="pool-member-title">Member</span>' +
    '<button type="button" class="small ghost pool-member-remove" aria-label="Remove this pool member">✕</button></div>' +
    '<label class="k" >Adapter / interface</label>' +
    '<select class="pool-adapter"><option value="">— System Default Routing —</option></select>' +
    '<span class="pool-member-note muted"></span>' +
    '</div>' +
    '<div><label class="k">Bind IP</label><select class="pool-bind"></select></div>' +
    '<div><label class="k">Weight</label><input class="pool-weight" type="number" min="1" max="1000" step="1" value="1"></div>';
  const adapterSel = wrap.querySelector('.pool-adapter');
  const bindSel = wrap.querySelector('.pool-bind');
  const weightEl = wrap.querySelector('.pool-weight');
  const stored = member || { interfaceIndex: 0, bindIP: '', weight: 1 };
  fillAdapterSelect(adapterSel, stored.interfaceIndex, '— System Default Routing —');
  fillBindIpSelect(bindSel, stored.interfaceIndex, stored.bindIP, false);
  weightEl.value = String(Math.max(1, Number(stored.weight) || 1));
  const updateTitles = () => {
    const position = $$('#poolMembers .pool-member-row').indexOf(wrap) + 1;
    const head = wrap.querySelector('.pool-member-title');
    if (head) head.textContent = 'Member ' + (position || 1) + ' · ' + describeEgress(adapterSel.value, bindSel.value);
    const ad = findAdapter(adapterSel.value);
    const note = wrap.querySelector('.pool-member-note');
    if (Number(adapterSel.value) > 0 && !ad) {
      note.textContent = 'That interface is not present on this machine right now. The pool keeps the binding; traffic remains blocked until the adapter is available again.';
      note.classList.add('warn');
    } else if (!ad) {
      note.textContent = 'No adapter chosen: the system routing table picks the exit.';
      note.classList.remove('warn');
    } else {
      note.textContent = ad.ips.length ? ad.ips.length + ' IPv4 address(es) available to bind.' : '⚠ No IPv4 address on this adapter yet.';
      note.classList.toggle('warn', !ad.ips.length);
    }
  };
  adapterSel.addEventListener('change', () => {
    const keepIp = bindSel.value;
    const ad = findAdapter(adapterSel.value);
    fillBindIpSelect(bindSel, adapterSel.value, ad && ad.ips.indexOf(keepIp) !== -1 ? keepIp : '0.0.0.0', false);
    updateTitles();
    state.dirtyForms.add('pool');
  });
  bindSel.addEventListener('change', () => { updateTitles(); state.dirtyForms.add('pool'); });
  weightEl.addEventListener('input', () => state.dirtyForms.add('pool'));
  wrap.querySelector('.pool-member-remove').addEventListener('click', () => {
    wrap.remove();
    renumberPoolMembers();
    state.dirtyForms.add('pool');
  });
  updateTitles();
  return wrap;
}

function renumberPoolMembers() {
  $$('#poolMembers .pool-member-row').forEach((row, i) => {
    const head = row.querySelector('.pool-member-title');
    const current = head ? head.textContent : '';
    if (head) head.textContent = 'Member ' + (i + 1) + ' · ' + current.replace(/^Member( \d+)?\s*·\s*/, '');
    const btn = row.querySelector('.pool-member-remove');
    if (btn) btn.setAttribute('aria-label', 'Remove pool member ' + (i + 1));
  });
}

function addPoolMember(member) {
  const box = $('#poolMembers');
  if (!box) return null;
  const row = poolMemberRow(member);
  box.appendChild(row);
  renumberPoolMembers();
  return row;
}

function readPoolMembers() {
  return $$('#poolMembers .pool-member-row').map((row) => {
    const adapterSel = row.querySelector('.pool-adapter');
    const bindSel = row.querySelector('.pool-bind');
    const weightEl = row.querySelector('.pool-weight');
    const ifIndex = Number(adapterSel ? adapterSel.value : 0) || 0;
    const bindIP = String(bindSel ? bindSel.value : '').trim();
    return {
      interfaceIndex: ifIndex,
      bindIP: bindIP === '0.0.0.0' ? '' : bindIP,
      weight: Math.max(1, Math.min(1000, Number(weightEl ? weightEl.value : 1) || 1))
    };
  });
}

function openPoolEditor(id, trigger) {
  if (state.dirtyForms.has('pool') && !confirmDiscardChanges()) return;
  const editor = $('#poolEditor');
  state.editorFocus.pool = trigger || document.activeElement;
  state.dirtyForms.delete('pool');
  editor.classList.remove('hidden');
  editor.open = true;
  $('#poolFormErr').textContent = '';

  const pool = id ? poolById(id) : null;
  $('#poolEditorTitle').textContent = pool ? 'Edit Egress Pool: ' + pool.name : 'Add Egress Pool';
  $('#poolId').value = pool ? String(pool.id) : '';
  $('#poolName').value = pool ? pool.name : '';
  $('#poolStrategySticky').checked = !pool || pool.strategy !== 'round-robin';
  $('#poolStrategyRoundRobin').checked = !!pool && pool.strategy === 'round-robin';
  $('#poolEnabled').checked = pool ? pool.enabled !== false : true;
  $('#poolMembers').innerHTML = '';
  const members = pool && pool.members && pool.members.length ? pool.members : [null];
  for (const m of members) addPoolMember(m);
  if (!state.adapters.length) {
    const err = $('#poolFormErr');
    if (err) err.textContent = 'No network adapters detected. Open Gateways & Egress → Rescan NICs first; members are still saved with the interface index you can set below.';
  }
  editor.scrollIntoView({ block: 'nearest' });
  focusOnce($('#poolName'));
}

$('#btnAddPool')?.addEventListener('click', (e) => openPoolEditor(null, e.currentTarget));
$('#poolForm')?.addEventListener('input', () => state.dirtyForms.add('pool'));
$('#btnAddPoolMember')?.addEventListener('click', () => {
  const row = addPoolMember(null);
  state.dirtyForms.add('pool');
  if (row) row.querySelector('.pool-adapter')?.focus();
});
$('#poolCancelBtn')?.addEventListener('click', () => {
  if (!confirmDiscardChanges()) return;
  $('#poolEditor').classList.add('hidden');
  $('#poolEditor').open = false;
  state.dirtyForms.delete('pool');
  const target = state.editorFocus.pool;
  if (target && document.contains(target)) target.focus();
});

$('#poolForm')?.addEventListener('submit', async (e) => {
  e.preventDefault();
  $('#poolFormErr').textContent = '';
  const id = $('#poolId').value;
  const name = $('#poolName').value.trim();
  const members = readPoolMembers();
  if (!name) {
    $('#poolFormErr').textContent = 'Enter a pool name.';
    $('#poolName').focus();
    return;
  }
  if (!members.length) {
    $('#poolFormErr').textContent = 'Add at least one pool member (adapter + optional bind IP).';
    $('#btnAddPoolMember').focus();
    return;
  }
  const unusable = members.filter((m) => m.interfaceIndex <= 0 && !m.bindIP);
  if (unusable.length) {
    $('#poolFormErr').textContent = 'Every member needs a network adapter or a bind IP — ' + unusable.length + ' member(s) have neither.';
    return;
  }
  const payload = {
    name,
    strategy: $('#poolStrategyRoundRobin').checked ? 'round-robin' : 'sticky',
    enabled: $('#poolEnabled').checked,
    members
  };
  await withPending($('#poolSaveBtn'), 'Saving…', async () => {
    try {
      requireOperationOk(id
        ? await api('/api/pools/' + id, { method: 'PUT', body: payload })
        : await api('/api/pools', { method: 'POST', body: payload }), 'Egress pool save failed');
      $('#poolEditor').classList.add('hidden');
      $('#poolEditor').open = false;
      state.dirtyForms.delete('pool');
      toast(id ? 'Egress pool updated' : 'Egress pool created');
      await loadPools({ quiet: true });
      if (state.view === 'network') await loadNetwork();
      const target = state.editorFocus.pool;
      if (target && document.contains(target)) target.focus();
      else $('#btnAddPool').focus();
      return true;
    } catch (err) {
      if (!isAbortError(err)) $('#poolFormErr').textContent = err.message;
      return false;
    }
  });
});

function filterEgressBits(f, gwById) {
  const bits = [];
  if (Number(f.interfaceIndex) > 0 || (f.outgoingIp && f.outgoingIp !== '0.0.0.0')) {
    bits.push('Egress: ' + describeEgress(f.interfaceIndex, f.outgoingIp));
  }
  if (f.gatewayId && gwById[f.gatewayId]) bits.push('Gateway: ' + gwById[f.gatewayId]);
  const pool = poolSummary(f.egressPoolId);
  if (pool) bits.push('Pool: ' + pool);
  return bits;
}

// Card-wall sizing for the Filters/Accounts pages: the operator picks how many
// cards are on screen (like a camera wall) and the cards shrink their own content
// to fit. Only two wall sizes are offered: 8 (3 per row, the default) and 16.

function readDeckSize(storageKey, fallback) {
  try {
    const saved = Number(window.localStorage.getItem(storageKey));
    return FILTER_DECK_SIZES.includes(saved) ? saved : fallback;
  } catch (err) {
    return fallback;
  }
}

function readFilterDeck() { return readDeckSize('atproxy.filterDeck', FILTER_DECK_DEFAULT); }

function readAccountDeck() { return readDeckSize('atproxy.accountDeck', FILTER_DECK_DEFAULT); }

function wireDeckPicker(pickerSelector, storageKey, sizeKey, syncFn, renderFn) {
  $$(pickerSelector + ' button[data-deck]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const size = Number(btn.dataset.deck) || FILTER_DECK_DEFAULT;
      if (!FILTER_DECK_SIZES.includes(size)) return;
      state[sizeKey] = size;
      try { window.localStorage.setItem(storageKey, String(size)); } catch (err) { /* private mode */ }
      syncFn();
      renderFn();
    });
  });
  syncFn();
}

function syncAccountDeck() {
  const list = $('#accountsList');
  if (list) list.dataset.deck = String(state.accountDeck);
  $$('#accountDeckPicker button[data-deck]').forEach((btn) => {
    const on = Number(btn.dataset.deck) === Number(state.accountDeck);
    btn.classList.toggle('active', on);
    btn.setAttribute('aria-pressed', String(on));
  });
}

function syncFilterDeck() {
  const list = $('#filtersList');
  if (list) list.dataset.deck = String(state.filterDeck);
  $$('#filterDeckPicker button[data-deck]').forEach((btn) => {
    const on = Number(btn.dataset.deck) === Number(state.filterDeck);
    btn.classList.toggle('active', on);
    btn.setAttribute('aria-pressed', String(on));
  });
}

// Accounts bound to a filter (multi-filter accounts included).
function filterAccountNames(f) {
  const id = Number(f.id) || 0;
  const names = [];
  for (const account of state.filterAccounts || []) {
    const ids = Array.isArray(account.webFilterIds) ? account.webFilterIds.map(Number) : [];
    if (ids.includes(id) || Number(account.webFilterId) === id) {
      names.push(account.username || ('Account #' + account.id));
    }
  }
  return names;
}

// The address traffic actually leaves with: explicit bind IP, then the gateway
// bind, then the pinned adapter's own IPv4 address.
function filterOutIp(f) {
  const bind = String(f.outgoingIp || '').trim();
  if (bind && bind !== '0.0.0.0' && bind !== '::') return bind;
  const gw = (state.gateways || []).find((g) => Number(g.id) === Number(f.gatewayId));
  if (gw && gw.bindIp && gw.bindIp !== '0.0.0.0') return gw.bindIp;
  const adapter = findAdapter(f.interfaceIndex);
  if (adapter && adapter.ips && adapter.ips.length) return adapter.ips[0];
  if (Number(f.egressPoolId) > 0) return 'pool #' + Number(f.egressPoolId);
  return 'system default';
}

// RECENT shows exactly the domains the operator added to this filter — never
// the dependent hosts the discovery burst leased (gstatic-style CDN names are
// transient engine state, so they would flicker in and out of the card).
function filterRecentDomains(f, limit) {
  const seen = new Set();
  const out = [];
  for (const item of [...(f.domains || []), ...(f.wildcards || [])]) {
    const domain = String(item || '').trim();
    const key = domain.toLowerCase();
    if (!domain || seen.has(key)) continue;
    seen.add(key);
    out.push(domain);
    if (out.length >= limit) break;
  }
  return out;
}

// Paints #filtersList purely from the cached state so a failed or superseded
// refresh can still leave the operator a visible list instead of a blank page.
function renderFiltersList() {
  const el = $('#filtersList');
  if (!el) return;
  const gwById = Object.create(null);
  for (const g of state.gateways) gwById[g.id] = g.name;
  if (!state.filters.length) {
    el.innerHTML = '<div class="empty">No web filters configured.</div>';
    return;
  }
  syncFilterDeck();
  const chipLimit = FILTER_DECK_CHIPS[Number(state.filterDeck)] || FILTER_DECK_CHIPS[FILTER_DECK_DEFAULT];
  el.innerHTML = state.filters.map((f) => {
    const modeBadge = f.mode === 'block'
      ? '<span class="badge dirty">Block-list</span>'
      : f.mode === 'route'
        ? '<span class="badge">Route-only</span>'
        : f.mode === 'allow'
          ? '<span class="badge used">Allow-list</span>'
          : '<span class="badge dirty">Unknown mode: ' + esc(f.mode) + '</span>';
    const routeParts = filterEgressBits(f, gwById);
    const accounts = filterAccountNames(f);
    const outIp = filterOutIp(f);
    const recentItems = filterRecentDomains(f, chipLimit);
    const recentShown = recentItems.slice(0, chipLimit);
    const recentHidden = recentItems.length - recentShown.length;
    const recentChips = recentShown.map((domain) => `<span class="fchip recent mono" title="${esc(domain)}">${esc(domain)}</span>`).join('') +
      (recentHidden > 0 ? `<span class="fchip more mono" title="${esc(recentItems.slice(chipLimit).join(', '))}">+${recentHidden} more</span>` : '') +
      (recentItems.length ? '' : '<span class="fchip more mono">nothing yet</span>');
    const blockedItems = [...(f.blockedDomains || []), ...(f.blockedWildcards || [])];
    const blockShown = blockedItems.slice(0, chipLimit);
    const blockHidden = blockedItems.length - blockShown.length;
    const blockChips = blockShown.map((item) => `<span class="fchip blocked mono" title="${esc(item)}">${esc(item)}</span>`).join('') +
      (blockHidden > 0 ? `<span class="fchip more mono" title="${esc(blockedItems.slice(chipLimit).join(', '))}">+${blockHidden} more</span>` : '') +
      (blockedItems.length ? '' : '<span class="fchip more mono">none</span>');
    return (
      `<article class="fcard" data-filter-id="${esc(f.id)}" tabindex="0" role="button" aria-label="Edit filter ${esc(f.name)}">` +
      `<div class="fcard-head"><strong class="fcard-name" title="${esc(f.name)}">${esc(f.name)}</strong>` +
      `<span class="fcard-account mono" title="${esc(accounts.length ? 'Account: ' + accounts.join(', ') : 'No account uses this filter')}">👤 ${esc(accounts.length ? accounts.join(', ') : 'no account')}</span>` +
      `<span class="fcard-ip mono" title="${esc(routeParts.length ? routeParts.join(' · ') + ' — outgoing source ' + outIp : 'Outgoing source address ' + outIp)}">${esc(outIp)}</span>` +
      `${modeBadge}</div>` +
      `<div class="fcard-recent"><span class="fcard-allow-label">Recent</span>${recentChips}</div>` +
      `<div class="fcard-block"><span class="fcard-allow-label">Blocks</span>${blockChips}</div>` +
      `<div class="fcard-actions">` +
      `<button type="button" class="small" data-edit-filter="${esc(f.id)}" aria-label="Edit ${esc(f.name)}">Edit</button>` +
      `<button type="button" class="small danger" data-del-filter="${esc(f.id)}" aria-label="Delete ${esc(f.name)}">Delete</button>` +
      `</div></article>`
    );
  }).join('');

  el.querySelectorAll('button[data-edit-filter]').forEach((btn) => {
    btn.addEventListener('click', () => openFilterEditor(Number(btn.dataset.editFilter), btn));
  });
  // The whole card opens the editor, except its own Edit/Delete buttons.
  el.querySelectorAll('.fcard').forEach((card) => {
    const open = (event) => {
      if (event.target.closest('button')) return;
      openFilterEditor(Number(card.dataset.filterId), card);
    };
    card.addEventListener('click', open);
    card.addEventListener('keydown', (event) => {
      if (event.key !== 'Enter' && event.key !== ' ') return;
      event.preventDefault();
      open(event);
    });
  });
  el.querySelectorAll('button[data-del-filter]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const id = Number(btn.dataset.delFilter);
      if (!confirmDiscardChanges() || !window.confirm('Delete this web filter? Accounts using it will fall back to global rules.')) return;
      await withPending(btn, 'Deleting…', async () => {
        try {
          requireOperationOk(await api('/api/filters/' + id, { method: 'DELETE' }), 'Web filter deletion failed');
          if ($('#filterId').value === String(id)) discardAllEditors();
          toast('Web filter deleted');
          await loadFilters();
          $('#btnAddFilter').focus();
          return true;
        } catch (err) {
          if (!isAbortError(err)) toast(err.message, true);
          return false;
        }
      });
    });
  });
}

async function loadFilters() {
  const generation = beginLoad('filters');
  $('#filtersErr').textContent = '';
  try {
    // The filter cards also show which accounts use the filter and which sites
    // it recently let through, so the overview comes along with the list.
    const [raw, poolRes, overviewRes] = await Promise.all([
      api('/api/filters'),
      api('/api/pools').catch(() => null),
      api('/api/overview').catch(() => null)
    ]);
    const data = requireOperationOk(raw, 'Unable to load web filters');
    if (poolRes && poolRes.ok !== false) {
      state.pools = normalizePools(poolRes);
      state.poolsLoaded = true;
    }
    if (overviewRes && overviewRes.ok !== false) {
      state.filterAccounts = Array.isArray(overviewRes.accounts) ? overviewRes.accounts : [];
      state.filterActivity = overviewRes.status && Array.isArray(overviewRes.status.activity)
        ? overviewRes.status.activity : [];
    }
    if (!loadIsFresh('filters', generation)) return false;
    state.filters = data.filters || [];
    state.filterLists = data.lists || [];
    state.gateways = data.gateways || [];
    state.adapters = data.adapters || [];
    renderFiltersList();
    finishLoad('filters', generation);
    return true;
  } catch (err) {
    if (isAbortError(err)) return false;
    finishLoad('filters', generation, err);
    $('#filtersErr').textContent = err.message + (state.filters.length ? ' — showing the last filters the panel read.' : '');
    renderFiltersList();
    return false;
  }
}

const EGRESS_SCOPES = {
  filter: {
    adapter: '#filterAdapterSelect', bind: '#filterOutgoingIp', mirror: '#filterInterfaceIndex',
    gateway: '#filterGateway', pool: '#filterEgressPool',
    adapterHint: '#filterAdapterHint', bindHint: '#filterBindIpHint', gatewayHint: '#filterGatewayHint', poolHint: '#filterEgressPoolHint',
    blankAdapter: '— System Default Routing (Office Internet) —',
    blankGateway: '— Default Gateway / Direct (no gateway) —',
    blankPool: '— None (use the single adapter / bind IP above) —',
    form: 'filter'
  },
  account: {
    adapter: '#accountAdapterSelect', bind: '#accountOutgoingIp', mirror: null,
    gateway: '#accountGateway', pool: '#accountEgressPool',
    adapterHint: '#accountAdapterHint', bindHint: '#accountBindIpHint', gatewayHint: '#accountGatewayHint', poolHint: '#accountEgressPoolHint',
    blankAdapter: '— System Default Routing (Office Internet) —',
    blankGateway: '— Inherit from Web Filter / Default —',
    blankPool: '— None (use the single adapter / bind IP above) —',
    form: 'account',
    // Honest constraint: the account record stores outgoing_ip, gateway_id and
    // egress_pool_id only. There is no interface_index column for accounts.
    storesAdapter: false
  }
};

function fillGatewaySelect(sel, storedId, blankLabel) {
  if (!sel) return false;
  const want = Number(storedId) || 0;
  const gateways = state.gateways || [];
  sel.innerHTML = '<option value="0">' + esc(blankLabel) + '</option>' +
    gateways.map((g) => `<option value="${esc(g.id)}">${esc(g.name)} (${esc(String(g.type || 'direct').toUpperCase())})</option>`).join('');
  if (want <= 0) { sel.value = '0'; return false; }
  if (gateways.some((g) => Number(g.id) === want)) { sel.value = String(want); return false; }
  return ensureSelectValue(sel, String(want), 'Stored gateway #' + want + ' — no longer available', 'is-missing');
}

function readEgressIfIndex(cfg, adapterSel) {
  if (cfg.mirror && $(cfg.mirror)) {
    const mirrored = Number($(cfg.mirror).value) || 0;
    const picked = Number(adapterSel && adapterSel.value) || 0;
    // The mirror only wins while it still matches what the picker displays, so a
    // genuine re-selection by the operator is never overridden by a stale mirror.
    if (picked === mirrored || picked === 0 && !adapterSel.value) return mirrored;
    return picked;
  }
  return Number(adapterSel && adapterSel.value) || 0;
}

function updateEgressHints(scopeName) {
  const cfg = EGRESS_SCOPES[scopeName];
  const adapterSel = $(cfg.adapter);
  const bindSel = $(cfg.bind);
  if (!adapterSel || !bindSel) return;
  const storesAdapter = cfg.storesAdapter !== false;
  const ifIndex = readEgressIfIndex(cfg, adapterSel);
  const ip = String(bindSel.value || '').trim() || '0.0.0.0';
  const hasOwnIp = ip !== '0.0.0.0';
  const ad = findAdapter(ifIndex);
  const poolSel = $(cfg.pool);
  const poolId = Number(poolSel && poolSel.value) || 0;
  const kind = scopeName === 'account' ? 'account' : 'filter';

  const adapterHint = $(cfg.adapterHint);
  if (adapterHint) {
    if (ifIndex <= 0) {
      adapterHint.textContent = storesAdapter
        ? 'No adapter chosen: Windows routing decides where this traffic exits (interface_index is saved as 0).'
        : 'Accounts store only the source address, never an interface index. Pick an adapter here just to narrow the bind-IP list.';
      adapterHint.className = 'muted';
    } else if (ad) {
      adapterHint.textContent = (storesAdapter ? 'Saved as interface_index = ' + ad.ifIndex + '. ' : 'Derived from the saved address; not stored for an ' + kind + '. ') +
        ad.name + ' (IfIndex #' + ad.ifIndex + ') · ' + (ad.ips.join(', ') || 'no IPv4 address') +
        (ad.status && ad.status !== 'Up' ? ' · adapter is ' + ad.status : '');
      adapterHint.className = ad.status && ad.status !== 'Up' ? 'hint warn' : 'muted';
    } else {
      adapterHint.textContent = '⚠ Adapter IfIndex #' + ifIndex + ' is NOT PRESENT on this machine right now. ' +
        (storesAdapter ? 'The stored binding is kept so saving cannot erase it. ' : 'Address no longer maps to a live adapter. ') +
        'Routes are managed automatically; traffic is blocked until the selected adapter is available, never redirected through another adapter.';
      adapterHint.className = 'hint warn';
    }
  }

  const bindHint = $(cfg.bindHint);
  if (bindHint) {
    if (hasOwnIp && ad && ad.ips.indexOf(ip) === -1) {
      bindHint.textContent = '⚠ ' + ip + ' is not currently an address of ' + ad.name + '. The value is saved as entered — pick an adapter address or leave "Any address".';
      bindHint.className = 'hint warn';
    } else if (!hasOwnIp) {
      bindHint.textContent = ad ? 'No explicit source address: Windows picks one from ' + ad.name + ' (IfIndex #' + ad.ifIndex + ').' : 'No explicit source address is stored (outgoing_ip = 0.0.0.0).';
      bindHint.className = 'muted';
    } else {
      bindHint.textContent = 'Connections from this ' + kind + ' leave with source address ' + ip + (ad ? ' on ' + ad.name + ' (IfIndex #' + ad.ifIndex + ').' : '.');
      bindHint.className = 'muted';
    }
  }

  const gwHint = $(cfg.gatewayHint);
  if (gwHint) {
    const gwId = Number($(cfg.gateway) && $(cfg.gateway).value) || 0;
    const gw = gwId > 0 ? (state.gateways || []).find((g) => Number(g.id) === gwId) : null;
    gwHint.textContent = gwId <= 0 ? 'No gateway chosen: traffic exits directly through the adapter / bind settings above.'
      : (gw ? 'Traffic is sent through "' + gw.name + '" (' + String(gw.type || 'direct').toUpperCase() + ')' + (gw.enabled === false ? ' — this gateway is DISABLED' : '')
        : '⚠ Stored gateway #' + gwId + ' is not in the gateway list anymore. It is kept so saving does not erase the binding.');
    gwHint.className = gw && gw.enabled === false ? 'hint warn' : (gwId > 0 && !gw ? 'hint warn' : 'muted');
  }

  const poolHint = $(cfg.poolHint);
  if (poolHint) {
    const pool = poolById(poolId);
    if (!poolId) poolHint.textContent = (state.pools || []).length
      ? 'No pool selected: the adapter / bind IP above decides the exit.'
      : 'No egress pools exist yet. Create one under "Gateways & Egress".';
    else if (pool) poolHint.textContent = 'Pool "' + pool.name + '" (' + pool.strategy + ') owns the exit for this ' + kind + ' — ' +
      (pool.members || []).length + ' member(s)' + (pool.enabled ? '' : ' · POOL IS DISABLED') + '.';
    else poolHint.textContent = '⚠ Stored pool #' + poolId + ' is not in the pool list anymore. It is kept so saving does not erase the binding.';
    poolHint.className = pool && pool.enabled === false ? 'hint warn' : (!pool && poolId ? 'hint warn' : 'muted');
  }
}

function bindEgressControls(scopeName, stored) {
  const cfg = EGRESS_SCOPES[scopeName];
  const wantIp = String(stored.outgoingIp || '').trim() || '0.0.0.0';
  let wantIf = Number(stored.interfaceIndex) || 0;
  if (wantIf <= 0 && wantIp !== '0.0.0.0') {
    // Accounts store a source address, not an interface index: preselect the
    // adapter that owns that address so the bind-IP list is meaningful.
    const owner = normalizedAdapters().find((ad) => ad.ips.indexOf(wantIp) !== -1);
    wantIf = owner ? owner.ifIndex : 0;
  }
  const adapterSel = $(cfg.adapter);
  const { missing } = fillAdapterSelect(adapterSel, wantIf, cfg.blankAdapter);
  // The mirror is written from the STORED value first, so even a browser that
  // refuses to keep a disabled option selected cannot persist 0 over it.
  if (cfg.mirror && $(cfg.mirror)) $(cfg.mirror).value = String(wantIf);
  fillBindIpSelect($(cfg.bind), adapterSel && adapterSel.value ? Number(adapterSel.value) : wantIf, wantIp, missing);
  fillGatewaySelect($(cfg.gateway), stored.gatewayId, cfg.blankGateway);
  fillPoolSelect($(cfg.pool), stored.egressPoolId, cfg.blankPool);
  updateEgressHints(scopeName);
}

Object.keys(EGRESS_SCOPES).forEach((scopeName) => {
  const cfg = EGRESS_SCOPES[scopeName];
  const adapterSel = $(cfg.adapter);
  adapterSel?.addEventListener('change', () => {
    const picked = Number(adapterSel.value) || 0;
    if (cfg.mirror && $(cfg.mirror)) $(cfg.mirror).value = String(picked);
    const bindSel = $(cfg.bind);
    const previous = String(bindSel && bindSel.value || '').trim();
    const ad = findAdapter(picked);
    // Keep the stored address only when it really belongs to the new adapter.
    const keep = ad && previous && previous !== '0.0.0.0' && ad.ips.indexOf(previous) !== -1 ? previous : '0.0.0.0';
    fillBindIpSelect(bindSel, picked, keep, false);
    updateEgressHints(scopeName);
    state.dirtyForms.add(cfg.form);
  });
  $(cfg.bind)?.addEventListener('change', () => { updateEgressHints(scopeName); state.dirtyForms.add(cfg.form); });
  $(cfg.gateway)?.addEventListener('change', () => { updateEgressHints(scopeName); state.dirtyForms.add(cfg.form); });
  $(cfg.pool)?.addEventListener('change', () => { updateEgressHints(scopeName); state.dirtyForms.add(cfg.form); });
});

function readEgress(scopeName) {
  const cfg = EGRESS_SCOPES[scopeName];
  const adapterSel = $(cfg.adapter);
  const bindSel = $(cfg.bind);
  const gatewaySel = $(cfg.gateway);
  const poolSel = $(cfg.pool);
  return {
    interfaceIndex: readEgressIfIndex(cfg, adapterSel),
    outgoingIp: String(bindSel && bindSel.value || '').trim() || '0.0.0.0',
    gatewayId: Number(gatewaySel && gatewaySel.value) || 0,
    egressPoolId: Number(poolSel && poolSel.value) || 0
  };
}

function renderListCheckboxPicker(container, inputName, allLists, selectedSet) {
  if (!allLists.length) {
    container.innerHTML = '<span class="muted">No domain lists exist yet. Create lists in Domain Lists tab first.</span>';
    return;
  }
  container.innerHTML = allLists
    .map((l) => {
      const checked = selectedSet.has(l.file) ? ' checked' : '';
      return (
        `<label class="chip" style="cursor:pointer">` +
        `<input type="checkbox" name="${esc(inputName)}" value="${esc(l.file)}"${checked} style="width:16px;height:16px;margin:0"> ` +
        `<span>${esc(l.name)} (${l.entries})</span></label>`
      );
    })
    .join('');
}

function openFilterEditor(id, trigger) {
  if (state.dirtyForms.has('filter') && !confirmDiscardChanges()) return;
  const editor = $('#filterEditor');
  state.editorFocus.filter = trigger || document.activeElement;
  state.dirtyForms.delete('filter');
  $('#filterFormErr').textContent = '';

  const filter = id ? state.filters.find((f) => f.id === id) : null;
  $('#filterEditorTitle').textContent = filter ? 'Edit Web Filter: ' + filter.name : 'Add Web Filter';
  $('#filterId').value = filter ? String(filter.id) : '';
  $('#filterName').value = filter ? filter.name : '';

  // 1) The STORED mode is bound first, and only after the options exist, so the
  //    editor can never present a different mode from the one in the database.
  const modeSel = $('#filterMode');
  const storedMode = String((filter && filter.mode) || 'allow').trim().toLowerCase();
  const knownMode = Array.from(modeSel.options).some((o) => o.value === storedMode);
  if (!knownMode) {
    ensureSelectValue(modeSel, storedMode, 'Stored mode "' + storedMode + '" — unrecognised here', 'is-missing');
    toast('Filter "' + (filter.name || 'unnamed') + '" is stored with mode "' + storedMode +
      '", which is not allow/block/route. Pick a valid mode before saving.', true);
  } else {
    modeSel.value = storedMode;
  }
  updateFilterModeLabels();

  // 2) Egress binding: adapter + bind IP + gateway + pool — all visible, and each
  //    keeps the stored value even when the adapter/gateway/pool is absent.
  bindEgressControls('filter', {
    interfaceIndex: filter ? filter.interfaceIndex : 0,
    outgoingIp: filter ? filter.outgoingIp : '0.0.0.0',
    gatewayId: filter ? filter.gatewayId : 0,
    egressPoolId: filter ? filter.egressPoolId : 0
  });

  // 3) Each textarea maps to exactly one stored field — never merged, never split.
  $('#filterDomains').value = filter ? (filter.domains || []).join('\n') : '';
  $('#filterWildcards').value = filter ? (filter.wildcards || []).join('\n') : '';
  $('#filterBlockedDomains').value = filter ? (filter.blockedDomains || []).join('\n') : '';
  $('#filterBlockedWildcards').value = filter ? (filter.blockedWildcards || []).join('\n') : '';
  const cacheExactEl = $('#filterCacheDomains');
  if (cacheExactEl) cacheExactEl.value = filter ? (filter.cacheDomains || []).join('\n') : '';
  const cacheWildEl = $('#filterCacheWildcards');
  if (cacheWildEl) cacheWildEl.value = filter ? (filter.cacheWildcards || []).join('\n') : '';
  const cacheTtlEl = $('#filterCacheTTL');
  if (cacheTtlEl) cacheTtlEl.value = filter && Number(filter.cacheTTL) > 0 ? String(filter.cacheTTL) : '60';
  const burstEl = $('#filterCacheBurstTTL');
  if (burstEl) burstEl.value = filter && filter.cacheBurstTTL ? String(filter.cacheBurstTTL) : '15';
  const sessionMinEl = $('#filterCacheSessionMin');
  if (sessionMinEl) sessionMinEl.value = filter && filter.cacheSessionTTL ? String(Math.max(1, Math.round(filter.cacheSessionTTL / 60))) : '30';
  const autoLeaseEl = $('#filterAutoLease');
  if (autoLeaseEl) autoLeaseEl.checked = filter ? Boolean(filter.autoLease !== false) : true;

  renderListCheckboxPicker($('#filterListPicker'), 'flist', state.filterLists, new Set((filter && filter.lists) || []));
  renderListCheckboxPicker($('#filterBlockListPicker'), 'fblocklist', state.filterLists, new Set((filter && filter.blockedLists) || []));

  if (!state.poolsLoaded) refreshPoolsQuietly();

  populateSimpleFilterFields(filter);

  if (editor && editor.showModal && !editor.open) editor.showModal();
  focusOnce($('#filterName'));
}

function extractCleanDomainsFromText(text, opts) {
  const requireDot = !(opts && opts.requireDot === false);
  if (!text) return [];
  // Strip standalone hyphens, dashes, en-dashes, em-dashes used as separators
  const rawTokens = String(text)
    .replace(/(?:^|\s)[-\u2013\u2014]+(?:\s|$)/g, ' ')
    .split(/[\s,;|\r\n]+/);

  const results = [];
  const seen = new Set();
  for (const raw of rawTokens) {
    if (!raw) continue;
    // Strip leading bullets, numbered lists (e.g. "1. " or "2) "), dashes, quotes, brackets
    let s = raw.trim()
      .replace(/^[\s"'`(<\[{\u2022\u25E6\u2219*-]+/, '')
      // Numbered-list markers only when they end in whitespace ("1. site",
      // "2) site"): an adjacent dot is a real domain label, so 10.0.0.5 and
      // 1.abc.com survive.
      .replace(/^\d{1,2}[\.)]\s+/, '')
      .replace(/^\d{1,2}\)/, '')
      .replace(/[\s"'`>\]})]+$/, '')
      .replace(/^https?:\/\//i, '')
      .replace(/^ftp:\/\//i, '');

    if (s.includes('@')) s = s.split('@').pop();
    // Keep CIDR if IP/CIDR (e.g. 192.168.1.1/24), else strip path/query/fragment
    if (!/^\d{1,3}(\.\d{1,3}){3}\/\d{1,2}$/.test(s) && !/^[0-9a-fA-F:]+\/\d{1,3}$/.test(s)) {
      s = s.split('/')[0].split('?')[0].split('#')[0];
    }
    // Strip port if not IPv6 bracketed
    if (s.includes(':') && !s.startsWith('[') && !s.includes('/')) {
      s = s.split(':')[0];
    }
    const isWildcard = s.startsWith('*.') || s.startsWith('.');
    s = s.replace(/^[.*]+/, '').replace(/[.*]+$/, '').trim().toLowerCase();

    // Must be a plausible domain, IP or CIDR (contains a dot or is localhost) and not just pure numbers
    const plausible = requireDot
      ? (s.includes('.') || s === 'localhost') && !/^[0-9]+$/.test(s)
      : !/^[0-9]+$/.test(s);
    if (s && plausible && !seen.has(s)) {
      seen.add(s);
      results.push(isWildcard ? '*.' + s : s);
    }
  }
  return results;
}

// A filter textarea accepts a messy multi-paste: newlines, commas, semicolons,
// pipes or spaces all separate entries, and bullets, numbering, quotes, URLs,
// ports and paths are stripped. Results are lowercased and deduplicated after
// the field's spelling is applied (exact vs. wildcard), so pasting
// "*.x.com, x.com" never stores the same rule twice.
function cleanTextareaRules(text, mode) {
  const tokens = extractCleanDomainsFromText(text, { requireDot: false });
  const seen = new Set();
  const out = [];
  for (const token of tokens) {
    let rule = token;
    if (mode === 'exact') {
      rule = token.replace(/^\*\./, '').replace(/^\./, '');
    } else if (mode === 'wildcard') {
      // IP/CIDR and IPv6 literals are valid matcher tokens on their own; only
      // names get the conventional "*.domain" spelling, and a leading "www."
      // folds into it (*.www.google.com means the same as *.google.com).
      if (!token.startsWith('*.') && !/^\d{1,3}(\.\d{1,3}){3}(\/\d{1,2})?$/.test(token) && !token.includes(':')) {
        rule = token.startsWith('www.') ? '*.' + token.slice(4) : '*.' + token;
      }
    }
    const key = rule.toLowerCase();
    if (!rule || seen.has(key)) continue;
    seen.add(key);
    out.push(rule);
  }
  return out;
}

function appendToTextarea(textarea, items) {
  const current = textarea.value.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
  const currentSet = new Set(current.map((s) => s.toLowerCase()));
  let added = 0;
  for (const item of items) {
    if (!currentSet.has(item.toLowerCase())) {
      current.push(item);
      currentSet.add(item.toLowerCase());
      added++;
    }
  }
  textarea.value = current.join('\n');
  return added;
}

$('#btnImportAsWildcards')?.addEventListener('click', () => {
  const raw = $('#filterQuickPaste').value;
  const domains = extractCleanDomainsFromText(raw);
  if (!domains.length) return toast('Paste some text or URLs into the quick-paste box first', true);
  const wildcards = domains.map((d) => d.startsWith('*.') ? d : d.startsWith('www.') ? '*.' + d.slice(4) : '*.' + d);
  const added = appendToTextarea($('#filterWildcards'), wildcards);
  $('#filterQuickPaste').value = '';
  state.dirtyForms.add('filter');
  toast(`Added ${added} wildcard rule(s) to Primary Wildcards`);
});

$('#btnImportAsDomains')?.addEventListener('click', () => {
  const raw = $('#filterQuickPaste').value;
  const domains = extractCleanDomainsFromText(raw);
  if (!domains.length) return toast('Paste some text or URLs into the quick-paste box first', true);
  const exact = domains.map((d) => d.replace(/^\*\./, ''));
  const added = appendToTextarea($('#filterDomains'), exact);
  $('#filterQuickPaste').value = '';
  state.dirtyForms.add('filter');
  toast(`Added ${added} domain(s) to Primary Domains`);
});

$('#btnImportAsBlockedWildcards')?.addEventListener('click', () => {
  const raw = $('#filterQuickPaste').value;
  const domains = extractCleanDomainsFromText(raw);
  if (!domains.length) return toast('Paste some text or URLs into the quick-paste box first', true);
  const wildcards = domains.map((d) => d.startsWith('*.') ? d : d.startsWith('www.') ? '*.' + d.slice(4) : '*.' + d);
  const added = appendToTextarea($('#filterBlockedWildcards'), wildcards);
  $('#filterQuickPaste').value = '';
  state.dirtyForms.add('filter');
  toast(`Added ${added} wildcard rule(s) to Always-Blocked Wildcards`);
});

// One button, one target field: the cache boxes are never cross-filled.
$('#btnImportAsCacheDomains')?.addEventListener('click', () => {
  const raw = $('#filterQuickPaste').value;
  const domains = extractCleanDomainsFromText(raw);
  if (!domains.length) return toast('Paste some text or URLs into the quick-paste box first', true);
  const exact = domains.map((d) => d.replace(/^\*\./, '').replace(/^\./, ''));
  const added = appendToTextarea($('#filterCacheDomains'), exact);
  $('#filterQuickPaste').value = '';
  state.dirtyForms.add('filter');
  toast(`Added ${added} exact domain(s) to Cache Domains (exact)`);
});

$('#btnImportAsCacheWildcards')?.addEventListener('click', () => {
  const raw = $('#filterQuickPaste').value;
  const domains = extractCleanDomainsFromText(raw);
  if (!domains.length) return toast('Paste some text or URLs into the quick-paste box first', true);
  const wildcards = domains.map((d) => d.startsWith('*.') ? d : d.startsWith('www.') ? '*.' + d.slice(4) : '*.' + d);
  const added = appendToTextarea($('#filterCacheWildcards'), wildcards);
  $('#filterQuickPaste').value = '';
  state.dirtyForms.add('filter');
  toast(`Added ${added} wildcard(s) to Cache Wildcards (*.domain)`);
});

$('#btnCleanFilterDuplicates')?.addEventListener('click', () => {
  const fields = [
    ['#filterDomains', 'exact'], ['#filterWildcards', 'wildcard'],
    ['#filterBlockedDomains', 'exact'], ['#filterBlockedWildcards', 'wildcard'],
    ['#filterCacheDomains', 'exact'], ['#filterCacheWildcards', 'wildcard']
  ];
  let totalDupes = 0;
  for (const [sel, mode] of fields) {
    const el = $(sel);
    if (!el) continue;
    const before = el.value.split(/\r?\n/).map((s) => s.trim()).filter(Boolean).length;
    const after = cleanTextareaRules(el.value, mode);
    el.value = after.join('\n');
    totalDupes += Math.max(0, before - after.length);
  }
  state.dirtyForms.add('filter');
  if (totalDupes > 0) {
    toast(`Cleaned up ${totalDupes} duplicate/extra rule(s) across filter boxes`);
  } else {
    toast('No duplicate rules found. All entries are clean!');
  }
});

// ------------------------------------------------- simple filter editor layer
// The simple view shows exactly three things: allow sites, block sites and the
// interface/gateway the filter may leave through. The full record is still the
// source of truth, so the simple boxes are split back into the stored fields on
// save (wildcards vs exact) right before the normal payload is built.
const TWO_PART_SUFFIXES = new Set([
  'co.uk', 'org.uk', 'gov.uk', 'ac.uk', 'co.in', 'net.in', 'org.in', 'com.au', 'net.au', 'org.au',
  'co.nz', 'co.za', 'com.br', 'com.mx', 'co.jp', 'ne.jp', 'or.jp', 'com.sg', 'com.hk', 'com.tr',
  'com.cn', 'com.tw', 'co.kr', 'com.my', 'com.pk', 'com.bd', 'com.np', 'com.sa', 'com.ae', 'co.il',
  'com.ar', 'com.co', 'com.pe', 'com.ve', 'com.ua', 'com.pl', 'com.ru', 'co.id', 'co.th', 'com.vn', 'com.ph'
]);

function baseDomain(host) {
  const h = String(host || '').toLowerCase().replace(/^\.+/, '');
  if (!h || !h.includes('.')) return h;
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(h)) return h;
  const labels = h.split('.');
  if (labels.length <= 2) return h;
  const keep = TWO_PART_SUFFIXES.has(labels.slice(-2).join('.')) ? 3 : 2;
  return labels.slice(-keep).join('.');
}

// Reduces any pasted value (URL, host:port, user@host, bare domain) to a host.
function simpleHostToken(token) {
  let s = String(token || '').trim().toLowerCase();
  if (!s) return '';
  s = s.replace(/^[a-z][a-z0-9+.-]*:\/\//, '');
  if (s.includes('@')) s = s.split('@').pop();
  s = s.split('/')[0].split('?')[0].split('#')[0];
  const bracketed = s.match(/^\[([^\]]+)\]/);
  if (bracketed) s = bracketed[1];
  else s = s.replace(/:\d+$/, '');
  return s.replace(/^\.+/, '').replace(/\.+$/, '');
}

// Allow list: any pasted URL becomes the domain wildcard ("*.example.com").
function allowRuleFromToken(token) {
  const raw = String(token || '').trim().toLowerCase();
  if (!raw) return '';
  if (raw.startsWith('*.')) return raw;
  const host = simpleHostToken(raw).replace(/^www\./, '');
  if (!host) return '';
  if (host === 'localhost' || /^\d{1,3}(\.\d{1,3}){3}$/.test(host)) return host;
  return '*.' + baseDomain(host);
}

// Block list: the exact subdomain is blocked unless the operator adds "*".
function blockRuleFromToken(token) {
  const raw = String(token || '').trim().toLowerCase();
  if (!raw) return '';
  if (raw.startsWith('*.')) return raw;
  return simpleHostToken(raw);
}

function splitSimpleLines(text) {
  const wildcards = [];
  const exact = [];
  for (const token of cleanTextareaRules(text, 'keep')) {
    if (token.startsWith('*.')) wildcards.push(token);
    else exact.push(token);
  }
  return { wildcards, exact };
}

function populateSimpleFilterFields(filter) {
  const allowEl = $('#filterAllowList');
  const blockEl = $('#filterBlockList');
  if (allowEl) allowEl.value = filter ? [...(filter.domains || []), ...(filter.wildcards || [])].join('\n') : '';
  if (blockEl) blockEl.value = filter ? [...(filter.blockedDomains || []), ...(filter.blockedWildcards || [])].join('\n') : '';

  const sel = $('#filterEgress');
  if (!sel) return;
  const adIf = Number(filter && filter.interfaceIndex) || 0;
  const gwId = Number(filter && filter.gatewayId) || 0;
  const poolId = Number(filter && filter.egressPoolId) || 0;
  const options = ['<option value="">— System default routing —</option>'];
  for (const ad of normalizedAdapters()) {
    const status = ad.status && ad.status !== 'Up' ? ' (' + ad.status + ')' : '';
    options.push(`<option value="ad:${esc(ad.ifIndex)}">${esc(ad.name)}${ad.ips.length ? ' · ' + esc(ad.ips.join(', ')) : ''}${esc(status)}</option>`);
  }
  for (const g of state.gateways || []) {
    options.push(`<option value="gw:${esc(g.id)}">Gateway: ${esc(g.name)} (${esc(String(g.type || 'direct').toUpperCase())})</option>`);
  }
  if (poolId) options.push(`<option value="pool:${esc(poolId)}">Egress pool #${esc(poolId)}</option>`);
  sel.innerHTML = options.join('');
  sel.value = adIf > 0 ? 'ad:' + adIf : (gwId > 0 ? 'gw:' + gwId : (poolId > 0 ? 'pool:' + poolId : ''));
  if (!sel.value && (adIf > 0 || gwId > 0 || poolId > 0)) {
    // The stored exit is not present on this machine anymore: keep it visible so
    // saving never silently rewrites an egress the operator cannot see.
    const value = adIf > 0 ? 'ad:' + adIf : (gwId > 0 ? 'gw:' + gwId : 'pool:' + poolId);
    const opt = document.createElement('option');
    opt.value = value;
    opt.textContent = 'Stored exit no longer available (' + value + ') — kept on save';
    sel.appendChild(opt);
    sel.value = value;
  }
  updateSimpleEgressHint();
}

function updateSimpleEgressHint() {
  const sel = $('#filterEgress');
  const hint = $('#filterEgressHint');
  if (!sel || !hint) return;
  const value = String(sel.value || '');
  if (value.startsWith('ad:')) {
    const ad = findAdapter(Number(value.slice(3)) || 0);
    // No narration: the header already says which exit this is. Only a missing
    // interface is worth a line, because the traffic is blocked until it returns.
    hint.textContent = ad ? '' : 'Interface is not present right now; bound traffic is blocked until it returns.';
  } else if (value.startsWith('gw:')) {
    const gw = (state.gateways || []).find((g) => String(g.id) === value.slice(3));
    hint.textContent = gw ? '' : 'Stored gateway is not available right now.';
  } else if (value.startsWith('pool:')) {
    hint.textContent = '';
  } else {
    hint.textContent = 'System default routing uses the normal Windows route.';
  }
}

function applySimpleFilterFields() {
  const allowEl = $('#filterAllowList');
  const blockEl = $('#filterBlockList');
  if (allowEl) {
    const allow = splitSimpleLines(allowEl.value);
    const domainsEl = $('#filterDomains');
    const wildEl = $('#filterWildcards');
    const modeEl = $('#filterMode');
    if (domainsEl) domainsEl.value = allow.exact.join('\n');
    if (wildEl) wildEl.value = allow.wildcards.join('\n');
    // Mode follows the content: a non-empty allow list means allow-list mode.
    if (modeEl) modeEl.value = (allow.exact.length + allow.wildcards.length) ? 'allow' : 'block';
  }
  if (blockEl) {
    const block = splitSimpleLines(blockEl.value);
    const bDomains = $('#filterBlockedDomains');
    const bWild = $('#filterBlockedWildcards');
    if (bDomains) bDomains.value = block.exact.join('\n');
    if (bWild) bWild.value = block.wildcards.join('\n');
  }
  const sel = $('#filterEgress');
  if (!sel) return;
  const value = String(sel.value || '');
  const adapterSel = $('#filterAdapterSelect');
  const gatewaySel = $('#filterGateway');
  const poolSel = $('#filterEgressPool');
  const bindSel = $('#filterOutgoingIp');
  const mirror = $('#filterInterfaceIndex');
  if (poolSel) poolSel.value = '0';
  if (gatewaySel) gatewaySel.value = '0';
  if (adapterSel) adapterSel.value = '';
  if (bindSel) bindSel.value = '0.0.0.0';
  if (mirror) mirror.value = '0';
  if (value.startsWith('ad:')) {
    const ifIndex = Number(value.slice(3)) || 0;
    if (adapterSel) adapterSel.value = String(ifIndex);
    if (mirror) mirror.value = String(ifIndex);
  } else if (value.startsWith('gw:')) {
    if (gatewaySel) gatewaySel.value = String(Number(value.slice(3)) || 0);
  } else if (value.startsWith('pool:')) {
    if (poolSel) poolSel.value = String(Number(value.slice(5)) || 0);
  }
}

function addSimpleFilterRules(inputSel, listSel, mapToken) {
  const input = $(inputSel);
  const list = $(listSel);
  if (!input || !list) return;
  const tokens = extractCleanDomainsFromText(input.value);
  if (!tokens.length) return toast('Type or paste a URL or domain first', true);
  const rules = tokens.map(mapToken).filter(Boolean);
  const added = appendToTextarea(list, rules);
  input.value = '';
  state.dirtyForms.add('filter');
  toast(added ? `Added ${added} site rule${added === 1 ? '' : 's'}` : 'Those rules are already in the list');
}

$('#btnAddAllowSites')?.addEventListener('click', () => addSimpleFilterRules('#filterAllowInput', '#filterAllowList', allowRuleFromToken));
$('#btnAddBlockSites')?.addEventListener('click', () => addSimpleFilterRules('#filterBlockInput', '#filterBlockList', blockRuleFromToken));
for (const id of ['#filterAllowInput', '#filterBlockInput']) {
  $(id)?.addEventListener('keydown', (e) => {
    if (e.key !== 'Enter') return;
    e.preventDefault();
    $(id === '#filterAllowInput' ? '#btnAddAllowSites' : '#btnAddBlockSites')?.click();
  });
}
$('#filterEgress')?.addEventListener('change', () => {
  updateSimpleEgressHint();
  state.dirtyForms.add('filter');
});

$('#btnAddFilter').addEventListener('click', (e) => openFilterEditor(null, e.currentTarget));
$('#btnReloadFilters').addEventListener('click', () => runEngineAction('/api/reload', 'Hot-reloading engine'));

// Camera-wall style density pickers (remembered per browser).
wireDeckPicker('#filterDeckPicker', 'atproxy.filterDeck', 'filterDeck', syncFilterDeck, renderFiltersList);
wireDeckPicker('#accountDeckPicker', 'atproxy.accountDeck', 'accountDeck', syncAccountDeck, renderAccountsList);
$('#filterForm').addEventListener('input', () => state.dirtyForms.add('filter'));
$('#filterCancelBtn').addEventListener('click', () => {
  if (!confirmDiscardChanges()) return;
  closeFilterEditor();
});
$('#filterEditorClose').addEventListener('click', () => {
  if (!confirmDiscardChanges()) return;
  closeFilterEditor();
});
$('#filterEditor').addEventListener('close', () => {
  state.dirtyForms.delete('filter');
  const target = state.editorFocus.filter;
  if (target && document.contains(target)) target.focus();
});

$('#filterForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  applySimpleFilterFields();
  $('#filterFormErr').textContent = '';
  const id = $('#filterId').value;
  const lists = Array.from(document.querySelectorAll('input[name="flist"]:checked')).map((el) => el.value);
  const blockedLists = Array.from(document.querySelectorAll('input[name="fblocklist"]:checked')).map((el) => el.value);
  // Each textarea is one field, nothing more: cache entries can never fold into
  // the allowed or blocked lists, and vice versa. Paste is normalized
  // (commas/URLs/bullets split and trimmed), then spelled for the field:
  // exact boxes drop "*.", wildcard boxes add it — nothing moves between boxes.
  const domains = cleanTextareaRules($('#filterDomains').value, 'exact');
  const wildcards = cleanTextareaRules($('#filterWildcards').value, 'wildcard');
  const blockedDomains = cleanTextareaRules($('#filterBlockedDomains').value, 'exact');
  const blockedWildcards = cleanTextareaRules($('#filterBlockedWildcards').value, 'wildcard');
  const cacheDomains = cleanTextareaRules($('#filterCacheDomains')?.value || '', 'exact');
  const cacheWildcards = cleanTextareaRules($('#filterCacheWildcards')?.value || '', 'wildcard');
  const cacheBurstTTL = Math.max(5, Math.min(3600, Math.round(Number($('#filterCacheBurstTTL')?.value) || 15)));
  const cacheSessionTTL = Math.max(60, Math.min(86400, Math.round((Number($('#filterCacheSessionMin')?.value) || 30) * 60)));
  // The TTL actually sent is the TTL the operator sees in "Lease TTL".
  const cacheTTLEl = $('#filterCacheTTL');
  const cacheTTL = cacheTTLEl
    ? Math.max(5, Math.min(86400, Math.round(Number(cacheTTLEl.value) || 60)))
    : cacheSessionTTL;
  const egress = readEgress('filter');
  const payload = {
    name: $('#filterName').value.trim(),
    mode: $('#filterMode').value,
    gatewayId: egress.gatewayId,
    outgoingIp: egress.outgoingIp,
    interfaceIndex: egress.interfaceIndex,
    egressPoolId: egress.egressPoolId,
    lists,
    blockedLists,
    domains,
    wildcards,
    blockedDomains,
    blockedWildcards,
    cacheDomains,
    cacheWildcards,
    cacheTTL,
    cacheBurstTTL,
    cacheSessionTTL,
    autoLease: $('#filterAutoLease') ? $('#filterAutoLease').checked : true
  };
  if (!payload.name) {
    $('#filterFormErr').textContent = 'Enter a filter name.';
    $('#filterName').focus();
    return;
  }
  if (payload.egressPoolId > 0 && payload.interfaceIndex > 0) {
    toast('Both an egress pool and a single adapter are set — the pool wins; the adapter binding stays saved.', true);
  }
  $('#filterFormErr').textContent = '';
  if (payload.mode === 'route' && payload.interfaceIndex > 0) {
    const ad = findAdapter(payload.interfaceIndex);
    if (!ad) {
      $('#filterFormErr').textContent = 'Notice: mode is "route" and the stored adapter (IfIndex #' + payload.interfaceIndex +
        ') is not present on this machine right now. The binding was preserved, not cleared. Traffic will be dropped with reason egress_unreachable until that interface returns.';
    }
  }
  await withPending($('#filterSaveBtn'), 'Saving…', async () => {
    try {
      const res = requireOperationOk(id
        ? await api('/api/filters/' + id, { method: 'PUT', body: payload })
        : await api('/api/filters', { method: 'POST', body: payload }), 'Web filter save failed');
      closeFilterEditor();
      toast(id ? 'Web filter updated & engine reloaded' : 'Web filter created & engine reloaded');
      if (Array.isArray(res.log) && res.log.length) {
        $('#filterLog').classList.remove('hidden');
        $('#filterLog').textContent = res.log.join('\n');
      }
      await loadFilters();
      const target = state.editorFocus.filter;
      if (target && document.contains(target)) target.focus();
      else $('#btnAddFilter').focus();
      return true;
    } catch (err) {
      if (!isAbortError(err)) $('#filterFormErr').textContent = err.message;
      return false;
    }
  });
});

// ------------------------------------------------------------------ accounts

function sanitizeAccount(account) {
  return {
    id: account.id,
    username: account.username,
    hasPassword: account.hasPassword === true,
    ipLow: account.ipLow || '',
    ipHigh: account.ipHigh || '',
    networks: Array.isArray(account.networks) ? account.networks.slice() : [],
    webFilterId: account.webFilterId || null,
    webFilterIds: Array.isArray(account.webFilterIds) ? account.webFilterIds.slice() : (account.webFilterId ? [Number(account.webFilterId)] : []),
    gatewayId: Number(account.gatewayId) || 0,
    egressPoolId: Number(account.egressPoolId != null ? account.egressPoolId : account.egress_pool_id) || 0,
    outgoingIp: account.outgoingIp || '0.0.0.0',
    allowedPorts: Array.isArray(account.allowedPorts) ? account.allowedPorts.slice() : [],
    enabled: account.enabled !== false,
    allowHttp: account.allowHttp !== false,
    allowSocks: account.allowSocks !== false
  };
}

function formatAccountSourceSummary(a) {
  const parts = [];
  if (Array.isArray(a.networks) && a.networks.length) {
    // Show every configured network by default: hiding entries behind "+n" made
    // freshly added subnets (for example a VPN range) look absent on the portal.
    const shown = a.networks.length > 8 ? a.networks.slice(0, 8) : a.networks;
    const label = (a.ipLow || a.ipHigh) ? 'Client networks: ' : '';
    parts.push(label + shown.join(', ') + (a.networks.length > shown.length ? ` +${a.networks.length - shown.length} more` : ''));
  }
  if (a.ipLow || a.ipHigh) {
    const label = Array.isArray(a.networks) && a.networks.length ? 'IP range: ' : '';
    parts.push(label + (a.ipLow === a.ipHigh ? a.ipLow : `${a.ipLow || '*'}–${a.ipHigh || '*'}`));
  }
  return parts.length ? parts.join(' · ') : 'Any IP';
}

// Painting reads only from cached state, so a discarded or failed refresh can
// never blank a list the panel has already read once.
function renderAccountsList() {
  const el = $('#accountsList');
  if (!el) return;
  const filterById = Object.create(null);
  for (const f of state.filters || []) filterById[f.id] = f.name;
  const gwById = Object.create(null);
  for (const g of state.gateways || []) gwById[g.id] = g.name;

  if (!state.accounts.length) {
    el.innerHTML = '<div class="empty">No proxy accounts configured.</div>';
    return;
  }

  syncAccountDeck();
  const chipLimit = FILTER_DECK_CHIPS[Number(state.accountDeck)] || FILTER_DECK_CHIPS[FILTER_DECK_DEFAULT];
  el.innerHTML = state.accounts.map((a) => {
    const networks = Array.isArray(a.networks) ? a.networks : [];
    const shownNets = networks.slice(0, chipLimit);
    const rangeText = a.ipLow || a.ipHigh ? (a.ipLow === a.ipHigh ? a.ipLow : (a.ipLow || '*') + '–' + (a.ipHigh || '*')) : 'any IP';
    const netChips = shownNets.map((net) => `<span class="fchip recent mono" title="${esc(net)}">${esc(net)}</span>`).join('') +
      (networks.length > shownNets.length ? `<span class="fchip more mono" title="${esc(networks.slice(chipLimit).join(', '))}">+${networks.length - shownNets.length} more</span>` : '') +
      (networks.length ? '' : `<span class="fchip more mono">${esc(rangeText)}</span>`);
    const filterNames = (Array.isArray(a.webFilterIds) && a.webFilterIds.length ? a.webFilterIds : (a.webFilterId ? [a.webFilterId] : []))
      .map((fid) => filterById[fid])
      .filter(Boolean);
    const filterChips = filterNames.length
      ? filterNames.slice(0, chipLimit).map((name) => `<span class="fchip mono" title="${esc(name)}">${esc(name)}</span>`).join('') +
        (filterNames.length > chipLimit ? `<span class="fchip more mono" title="${esc(filterNames.slice(chipLimit).join(', '))}">+${filterNames.length - chipLimit} more</span>` : '')
      : '<span class="fchip more mono">unfiltered</span>';
    const egressBits = [];
    if (a.egressPoolId) egressBits.push('Pool: ' + (poolSummary(a.egressPoolId) || 'pool #' + a.egressPoolId));
    const gw = (state.gateways || []).find((g) => Number(g.id) === Number(a.gatewayId));
    if (a.gatewayId) egressBits.push('Gateway: ' + (gwById[a.gatewayId] || 'gateway #' + a.gatewayId + ' (missing)'));
    const bindIp = String(a.outgoingIp || '').trim();
    const outIp = bindIp && bindIp !== '0.0.0.0'
      ? bindIp
      : (gw && gw.bindIp && gw.bindIp !== '0.0.0.0' ? gw.bindIp : 'system default');
    if (bindIp && bindIp !== '0.0.0.0') egressBits.push('Bind IP: ' + bindIp);
    const statusBadge = a.enabled ? '<span class="badge used">Enabled</span>' : '<span class="badge dirty">Disabled</span>';
    return (
      `<article class="fcard" data-account-id="${esc(a.id)}" tabindex="0" role="button" aria-label="Edit account ${esc(a.username)}">` +
      `<div class="fcard-head"><strong class="fcard-name" title="${esc(a.username)}">${esc(a.username)}</strong>` +
      `<span class="fcard-ip mono" title="${esc(egressBits.length ? egressBits.join(' · ') : 'Outgoing source address ' + outIp)}">${esc(outIp)}</span>` +
      `${statusBadge}</div>` +
      `<div class="fcard-meta mono muted"><span class="fcard-meta-item" title="Authentication used by this account">${a.hasPassword ? '🔑 password + network' : '🌐 network / IP auth'}</span></div>` +
      `<div class="fcard-recent"><span class="fcard-allow-label">Networks</span>${netChips}</div>` +
      `<div class="fcard-allow"><span class="fcard-allow-label">Filters</span>${filterChips}</div>` +
      `<div class="fcard-actions">` +
      `<button type="button" class="small" data-edit-acc="${esc(a.id)}" aria-label="Edit ${esc(a.username)}">Edit</button>` +
      `<button type="button" class="small danger" data-del-acc="${esc(a.id)}" aria-label="Delete ${esc(a.username)}">Delete</button>` +
      `</div></article>`
    );
  }).join('');

  el.querySelectorAll('button[data-edit-acc]').forEach((btn) => {
    btn.addEventListener('click', () => openAccountEditor(Number(btn.dataset.editAcc), btn));
  });
  // Whole card opens the account editor, except its own buttons.
  el.querySelectorAll('.fcard').forEach((card) => {
    const open = (event) => {
      if (event.target.closest('button')) return;
      openAccountEditor(Number(card.dataset.accountId), card);
    };
    card.addEventListener('click', open);
    card.addEventListener('keydown', (event) => {
      if (event.key !== 'Enter' && event.key !== ' ') return;
      event.preventDefault();
      open(event);
    });
  });
  el.querySelectorAll('button[data-del-acc]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const id = Number(btn.dataset.delAcc);
      if (!confirmDiscardChanges() || !window.confirm('Delete this proxy account? Its rules/credentials will stop working immediately.')) return;
      await withPending(btn, 'Deleting…', async () => {
        try {
          requireOperationOk(await api('/api/accounts/' + id, { method: 'DELETE' }), 'Account deletion failed');
          if ($('#accountId').value === String(id)) discardAllEditors();
          toast('Account deleted');
          await loadAccounts();
          $('#btnAddAccount').focus();
          return true;
        } catch (err) {
          if (!isAbortError(err)) toast(err.message, true);
          return false;
        }
      });
    });
  });
}

async function loadAccounts() {
  const generation = beginLoad('accounts');
  $('#accountsErr').textContent = '';
  try {
    const [raw, poolRes] = await Promise.all([api('/api/accounts'), api('/api/pools').catch(() => null)]);
    const data = requireOperationOk(raw, 'Unable to load proxy accounts');
    if (poolRes && poolRes.ok !== false) { state.pools = normalizePools(poolRes); state.poolsLoaded = true; }
    if (!loadIsFresh('accounts', generation)) return false;
    state.accounts = (data.accounts || []).map(sanitizeAccount);
    state.filters = data.filters || [];
    state.gateways = data.gateways || [];
    renderAccountsList();
    finishLoad('accounts', generation);
    return true;
  } catch (err) {
    if (isAbortError(err)) return false;
    finishLoad('accounts', generation, err);
    $('#accountsErr').textContent = err.message + (state.accounts.length ? ' — showing the last accounts the panel read.' : '');
    renderAccountsList();
    return false;
  }
}

// Add/Edit opens as a modal dialog over the accounts list on this page.
function openAccountEditor(id, trigger) {
  if (state.dirtyForms.has('account') && !confirmDiscardChanges()) return;
  const editor = $('#accountEditor');
  state.editorFocus.account = trigger || document.activeElement;
  state.dirtyForms.delete('account');
  $('#accountFormErr').textContent = '';

  const acc = id ? state.accounts.find((a) => a.id === id) : null;
  $('#accountEditorTitle').textContent = acc ? 'Edit Account: ' + acc.username : 'Add Proxy Account / Subnet Rule';
  $('#accountId').value = acc ? String(acc.id) : '';
  $('#accountUsername').value = acc ? acc.username : '';
  $('#accountPassword').value = '';
  // Only the safe-to-miss case earns a line: editing an account that already has
  // a password, where leaving the field blank keeps it.
  $('#passHint').textContent = acc && acc.hasPassword ? 'Leave blank to keep the existing password.' : '';
  $('#accountNetworks').value = acc && Array.isArray(acc.networks) ? acc.networks.join('\n') : '';
  $('#accountIpLow').value = acc ? (acc.ipLow || '') : '';
  $('#accountIpHigh').value = acc ? (acc.ipHigh || '') : '';
  bindEgressControls('account', {
    interfaceIndex: 0,
    outgoingIp: acc ? acc.outgoingIp : '0.0.0.0',
    gatewayId: acc ? acc.gatewayId : 0,
    egressPoolId: acc ? acc.egressPoolId : 0
  });
  const unrestrictedPorts = !!acc && (!Array.isArray(acc.allowedPorts) || acc.allowedPorts.length === 0);
  state.accountPortsDraft = acc && Array.isArray(acc.allowedPorts) && acc.allowedPorts.length
    ? acc.allowedPorts.join(',') : '80,443,8080,8443';
  $('#accountAllPorts').checked = unrestrictedPorts;
  $('#accountPorts').value = unrestrictedPorts ? '' : state.accountPortsDraft;
  $('#accountPorts').disabled = unrestrictedPorts;
  $('#accountEnabled').checked = acc ? !!acc.enabled : true;
  $('#accountAllowHttp').checked = acc ? acc.allowHttp !== false : true;
  $('#accountAllowSocks').checked = acc ? acc.allowSocks !== false : true;

  const selectedFilterIds = new Set(Array.isArray(acc && acc.webFilterIds) && acc.webFilterIds.length
    ? acc.webFilterIds
    : (acc && acc.webFilterId ? [Number(acc.webFilterId)] : []));
  const chipContainer = $('#accountFilterPicker');
  if (chipContainer) {
    if (!state.filters.length) {
      chipContainer.innerHTML = '<span class="muted">No web filters created yet.</span>';
    } else {
      chipContainer.innerHTML = state.filters.map((f) => {
        const checked = selectedFilterIds.has(f.id) ? ' checked' : '';
        return (
          `<label class="chip" style="display:inline-flex;align-items:center;gap:6px;cursor:pointer;padding:6px 12px;background:var(--card-bg, #1a2234);border:1px solid var(--line, #2a374d);border-radius:6px;margin:2px;">` +
          `<input type="checkbox" name="accountFilterCheck" value="${esc(f.id)}"${checked} style="width:16px;height:16px;margin:0"> ` +
          `<span><strong>${esc(f.name)}</strong> <small class="muted">(${esc(f.mode)})</small></span></label>`
        );
      }).join('');
    }
  }

  const sel = $('#accountFilter');
  if (sel) {
    sel.innerHTML = '<option value="0">— No Filter (Global Block.txt only) —</option>' +
      state.filters.map((f) => `<option value="${esc(f.id)}">${esc(f.name)} (${esc(f.mode)})</option>`).join('');
    sel.value = acc && acc.webFilterId ? String(acc.webFilterId) : '0';
  }

  if (!state.poolsLoaded) refreshPoolsQuietly();

  if (editor && editor.showModal && !editor.open) editor.showModal();
  focusOnce($('#accountUsername'));
}

$('#btnAddAccount').addEventListener('click', (e) => openAccountEditor(null, e.currentTarget));
$('#btnReloadAccounts').addEventListener('click', () => runEngineAction('/api/reload', 'Hot-reloading engine'));
$('#accountForm').addEventListener('input', () => state.dirtyForms.add('account'));
$('#accountAllPorts').addEventListener('change', () => {
  const allPorts = $('#accountAllPorts').checked;
  if (allPorts) {
    if ($('#accountPorts').value.trim()) state.accountPortsDraft = $('#accountPorts').value;
    $('#accountPorts').value = '';
  } else {
    $('#accountPorts').value = state.accountPortsDraft || '80,443,8080,8443';
  }
  $('#accountPorts').disabled = allPorts;
  state.dirtyForms.add('account');
});
$('#accountCancelBtn').addEventListener('click', () => {
  if (!confirmDiscardChanges()) return;
  closeAccountEditor();
});
$('#accountEditorClose').addEventListener('click', () => {
  if (!confirmDiscardChanges()) return;
  closeAccountEditor();
});
$('#accountEditor').addEventListener('close', () => {
  $('#accountPassword').value = '';
  state.dirtyForms.delete('account');
  const target = state.editorFocus.account;
  if (target && document.contains(target)) target.focus();
});

$('#accountForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  $('#accountFormErr').textContent = '';
  const id = $('#accountId').value;
  const allPorts = $('#accountAllPorts').checked;
  const portValues = $('#accountPorts').value.split(',').map((s) => s.trim()).filter(Boolean);
  const allowedPorts = portValues.map(Number);
  if (!$('#accountUsername').value.trim()) {
    $('#accountFormErr').textContent = 'Enter an account or rule name.';
    $('#accountUsername').focus();
    return;
  }
  if (!allPorts && portValues.length === 0) {
    $('#accountFormErr').textContent = 'Enter at least one allowed port or select all destination ports.';
    $('#accountPorts').focus();
    return;
  }
  if (!allPorts && portValues.some((value) => !/^\d+$/.test(value) || !Number.isInteger(Number(value)) || Number(value) < 1 || Number(value) > 65535)) {
    $('#accountFormErr').textContent = 'Allowed ports must be comma-separated numbers from 1 to 65535.';
    $('#accountPorts').focus();
    return;
  }
  const networks = $('#accountNetworks').value.split(/[,\n\r;|]+/).map((s) => s.trim()).filter(Boolean);
  const selectedFilterIds = Array.from(document.querySelectorAll('input[name="accountFilterCheck"]:checked'))
    .map((el) => Number(el.value))
    .filter((n) => Number.isInteger(n) && n > 0);
  const egress = readEgress('account');
  const payload = {
    username: $('#accountUsername').value.trim(),
    networks,
    ipLow: $('#accountIpLow').value.trim(),
    ipHigh: $('#accountIpHigh').value.trim(),
    webFilterId: selectedFilterIds[0] || (Number($('#accountFilter')?.value) || null),
    webFilterIds: selectedFilterIds,
    gatewayId: egress.gatewayId,
    outgoingIp: egress.outgoingIp,
    egressPoolId: egress.egressPoolId,
    ...(allPorts ? {} : { allowedPorts }),
    enabled: $('#accountEnabled').checked,
    allowHttp: $('#accountAllowHttp').checked,
    allowSocks: $('#accountAllowSocks').checked
  };
  const pass = $('#accountPassword').value;
  if (pass) payload.password = pass;
  // An account row has no interface_index column, so the adapter picker is only a
  // bind-IP filter. Say so instead of letting the operator think it was saved.
  if (egress.interfaceIndex > 0 && egress.outgoingIp === '0.0.0.0' && !egress.egressPoolId) {
    $('#accountFormErr').textContent = 'Accounts cannot store an adapter on its own — pick a bind IP for ' +
      (findAdapter(egress.interfaceIndex) || { name: 'IfIndex #' + egress.interfaceIndex }).name +
      ' (or choose an egress pool), otherwise the exit stays with Windows routing.';
    return;
  }

  await withPending($('#accountSaveBtn'), 'Saving…', async () => {
    try {
      const res = requireOperationOk(id
        ? await api('/api/accounts/' + id, { method: 'PUT', body: payload })
        : await api('/api/accounts', { method: 'POST', body: payload }), 'Account save failed');
      closeAccountEditor();
      toast(id ? 'Account updated & engine reloaded' : 'Account created & engine reloaded');
      if (Array.isArray(res.log) && res.log.length) {
        $('#accountLog').classList.remove('hidden');
        $('#accountLog').textContent = res.log.join('\n');
      }
      await loadAccounts();
      const target = state.editorFocus.account;
      if (target && document.contains(target)) target.focus();
      else $('#btnAddAccount').focus();
      return true;
    } catch (err) {
      if (!isAbortError(err)) $('#accountFormErr').textContent = err.message;
      return false;
    }
  });
});

// ------------------------------------------------------------------ gateways & network

const ADAPTER_MAPPING_CONTROLS = '#filterMapList .map-ip-select, #filterMapList .map-clear-btn, #btnPreviewAdapters, #btnApplyAdapters, #btnRefreshAdapters';

function setAdapterMappingControlsDisabled(disabled) {
  $$(ADAPTER_MAPPING_CONTROLS).forEach((control) => { control.disabled = disabled; });
}

function syncGatewayFormVisibility() {
  const type = $('#gwType').value;
  const isUpstream = type === 'http' || type === 'socks5';
  $('#gwUpstreamBox').classList.toggle('hidden', !isUpstream);
  $('#gwUserBox').classList.toggle('hidden', !isUpstream);
  $('#gwPassBox').classList.toggle('hidden', !isUpstream);
  $('#gwAdapterBox').classList.toggle('hidden', isUpstream);
  $('#gwIfIndexBox').classList.toggle('hidden', isUpstream);
  checkLocalBindIpHint();
}

function checkLocalBindIpHint() {
  const ip = $('#gwBindIp').value.trim();
  const hint = $('#gwBindIpHint');
  if (!ip || ip === '0.0.0.0') {
    hint.textContent = 'Must be an IP assigned to a local NIC on this Windows server.';
    hint.className = 'muted';
    return;
  }
  const knownLocalIps = new Set();
  for (const a of state.adapters) {
    for (const item of a.ips || []) knownLocalIps.add(item.ip);
  }
  if (knownLocalIps.size > 0 && !knownLocalIps.has(ip)) {
    hint.textContent = '⚠ ' + ip + ' is not assigned to any detected NIC on this server. If ' + ip + ' is another router/proxy on your LAN, switch Gateway Mode to Upstream HTTP or SOCKS5 Proxy!';
    hint.className = 'hint warn';
  } else {
    hint.textContent = '✓ Local adapter IP verified on this server.';
    hint.className = 'muted ok';
  }
}

$('#gwType').addEventListener('change', () => {
  syncGatewayFormVisibility();
  state.dirtyForms.add('gateway');
});
$('#gwBindIp').addEventListener('input', checkLocalBindIpHint);
$('#gwAdapterSelect').addEventListener('change', () => {
  const val = $('#gwAdapterSelect').value;
  if (!val) return;
  const [ip, idx] = val.split('|');
  if (ip) $('#gwBindIp').value = ip;
  if (idx) $('#gwIfIndex').value = idx;
  checkLocalBindIpHint();
  state.dirtyForms.add('gateway');
});

function renderGatewaysList() {
  const defSel = $('#netDefaultGateway');
  defSel.innerHTML = '<option value="0">System Default Routing Table</option>' +
    state.gateways.map((g) => `<option value="${esc(g.id)}">${esc(g.name)} (${esc(g.type.toUpperCase())})</option>`).join('');
  defSel.value = state.defaultGatewayId && state.gateways.some((g) => Number(g.id) === Number(state.defaultGatewayId))
    ? String(state.defaultGatewayId)
    : '0';

  const el = $('#gatewaysList');
  if (!state.gateways.length) {
    el.innerHTML = '<div class="empty">No outgoing gateways configured.</div>';
    return;
  }
  el.innerHTML = state.gateways.map((g) => {
    const isDef = Number(g.id) === Number(state.defaultGatewayId);
    const endpoint = g.type === 'direct'
      ? `Bind ${g.bindIp || 'auto'}${g.interfaceIndex ? ' · IfIndex #' + g.interfaceIndex : ''}`
      : `${g.upstreamAddr}${g.username ? ' · auth:' + g.username : ''}`;
    const routeRules = []
      .concat(g.lists || [])
      .concat((g.domains || []).slice(0, 3));
    const splitStr = routeRules.length ? ` · Auto-routes: ${routeRules.join(', ')}` : '';
    const failStr = g.failoverDirect ? ' · Failover→Direct' : '';
    const badges = [
      !g.enabled ? '<span class="badge dirty">Disabled</span>' : `<span class="badge route">${esc(g.type.toUpperCase())}</span>`,
      isDef ? '<span class="badge used">Default Out</span>' : ''
    ].filter(Boolean).join(' ');
    return (
      `<div class="list-item static-item" style="flex-wrap:wrap">` +
      `<div class="title"><strong>${esc(g.name)}</strong>` +
      `<div class="sub mono">${esc(endpoint)}${esc(splitStr)}${esc(failStr)} · Priority ${esc(g.priority || 100)}</div>` +
      `<div class="gw-test-res muted hidden" id="gwTestRes-${esc(g.id)}"></div></div>` +
      `${badges}` +
      `<button type="button" class="small ghost" data-test-gw="${esc(g.id)}">⚡ Test</button>` +
      `<button type="button" class="small" data-edit-gw="${esc(g.id)}">Edit</button>` +
      `<button type="button" class="small danger" data-del-gw="${esc(g.id)}">Delete</button></div>`
    );
  }).join('');

  el.querySelectorAll('button[data-test-gw]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const id = Number(btn.dataset.testGw);
      const resEl = $('#gwTestRes-' + id);
      await withPending(btn, 'Testing…', async () => {
        try {
          const res = await api('/api/gateways/' + id + '/test', { method: 'POST', body: {} });
          if (resEl) {
            resEl.classList.remove('hidden');
            resEl.style.color = res.ok ? 'var(--green)' : 'var(--red)';
            resEl.textContent = (res.ok ? '✓ ' : '✕ ') + (res.detail || '') + (res.latencyMs != null ? ` (${res.latencyMs}ms)` : '');
          }
          toast(res.ok ? 'Gateway test passed (' + res.latencyMs + 'ms)' : (res.detail || 'Gateway test failed'), !res.ok);
          return res.ok;
        } catch (err) {
          if (!isAbortError(err)) toast(err.message, true);
          return false;
        }
      });
    });
  });

  el.querySelectorAll('button[data-edit-gw]').forEach((btn) => {
    btn.addEventListener('click', () => openGatewayEditor(Number(btn.dataset.editGw), btn));
  });

  el.querySelectorAll('button[data-del-gw]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const id = Number(btn.dataset.delGw);
      if (!confirmDiscardChanges() || !window.confirm('Delete this outgoing gateway? Filters and accounts using it will revert to default routing.')) return;
      await withPending(btn, 'Deleting…', async () => {
        try {
          requireOperationOk(await api('/api/gateways/' + id, { method: 'DELETE' }), 'Gateway deletion failed');
          if ($('#gwId').value === String(id)) discardAllEditors();
          toast('Gateway deleted & engine reloaded');
          await loadNetwork();
          return true;
        } catch (err) {
          if (!isAbortError(err)) toast(err.message, true);
          return false;
        }
      });
    });
  });
}

function openGatewayEditor(id, trigger) {
  if (state.dirtyForms.has('gateway') && !confirmDiscardChanges()) return;
  const editor = $('#gatewayEditor');
  state.editorFocus.gateway = trigger || document.activeElement;
  state.dirtyForms.delete('gateway');
  editor.classList.remove('hidden');
  editor.open = true;
  $('#gwFormErr').textContent = '';

  const gw = id ? state.gateways.find((g) => g.id === id) : null;
  $('#gatewayEditorTitle').textContent = gw ? 'Edit Outgoing Gateway: ' + gw.name : 'Add Outgoing Gateway';
  $('#gwId').value = gw ? String(gw.id) : '';
  $('#gwName').value = gw ? gw.name : '';
  $('#gwType').value = gw ? gw.type : 'direct';
  $('#gwBindIp').value = gw ? (gw.bindIp || '') : '';
  $('#gwIfIndex').value = gw && gw.interfaceIndex ? String(gw.interfaceIndex) : '';
  $('#gwUpstreamAddr').value = gw ? (gw.upstreamAddr || '') : '';
  $('#gwUsername').value = gw ? (gw.username || '') : '';
  $('#gwPassword').value = '';
  $('#gwPassword').placeholder = gw && gw.hasPassword ? 'Leave blank to keep existing password' : 'Leave blank if none';
  $('#gwPriority').value = gw ? String(gw.priority || 100) : '100';
  $('#gwEnabled').checked = gw ? gw.enabled !== false : true;
  $('#gwFailover').checked = gw ? !!gw.failoverDirect : false;
  $('#gwSetDefault').checked = gw ? Number(gw.id) === Number(state.defaultGatewayId) : false;
  $('#gwDomains').value = gw && Array.isArray(gw.domains) ? gw.domains.join('\n') : '';

  const adOpts = ['<option value="">— Select detected Windows NIC —</option>'];
  for (const a of state.adapters) {
    for (const ipObj of a.ips || []) {
      adOpts.push(`<option value="${esc(ipObj.ip)}|${esc(a.index)}">${esc(a.name)} — ${esc(ipObj.ip)} (IfIndex #${esc(a.index)}, ${esc(a.status)})</option>`);
    }
  }
  $('#gwAdapterSelect').innerHTML = adOpts.join('');

  renderListCheckboxPicker($('#gwListPicker'), 'gwlist', state.filterLists, new Set((gw && gw.lists) || []));
  syncGatewayFormVisibility();
  editor.scrollIntoView({ block: 'nearest' });
  focusOnce($('#gwName'));
}

$('#btnAddGateway').addEventListener('click', (e) => openGatewayEditor(null, e.currentTarget));
$('#gatewayForm').addEventListener('input', () => state.dirtyForms.add('gateway'));
$('#gwCancelBtn').addEventListener('click', () => {
  if (!confirmDiscardChanges()) return;
  $('#gatewayEditor').classList.add('hidden');
  $('#gatewayEditor').open = false;
  $('#gwPassword').value = '';
  state.dirtyForms.delete('gateway');
  const target = state.editorFocus.gateway;
  if (target && document.contains(target)) target.focus();
});

$('#gatewayForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  $('#gwFormErr').textContent = '';
  const id = $('#gwId').value;
  const lists = Array.from(document.querySelectorAll('input[name="gwlist"]:checked')).map((el) => el.value);
  const domains = $('#gwDomains').value.split(/[,\n\r;|]+/).map((s) => s.trim()).filter(Boolean);
  const payload = {
    name: $('#gwName').value.trim(),
    type: $('#gwType').value,
    bindIp: $('#gwBindIp').value.trim(),
    interfaceIndex: $('#gwIfIndex').value.trim() ? Number($('#gwIfIndex').value.trim()) : 0,
    upstreamAddr: $('#gwUpstreamAddr').value.trim(),
    username: $('#gwUsername').value.trim(),
    priority: Number($('#gwPriority').value) || 100,
    enabled: $('#gwEnabled').checked,
    failoverDirect: $('#gwFailover').checked,
    setAsDefault: $('#gwSetDefault').checked,
    lists,
    domains
  };
  const pass = $('#gwPassword').value;
  if (pass) payload.password = pass;

  await withPending($('#gwSaveBtn'), 'Saving…', async () => {
    try {
      requireOperationOk(id
        ? await api('/api/gateways/' + id, { method: 'PUT', body: payload })
        : await api('/api/gateways', { method: 'POST', body: payload }), 'Gateway save failed');
      $('#gatewayEditor').classList.add('hidden');
      $('#gatewayEditor').open = false;
      $('#gwPassword').value = '';
      state.dirtyForms.delete('gateway');
      toast(id ? 'Gateway updated & engine reloaded' : 'Gateway created & engine reloaded');
      await loadNetwork();
      return true;
    } catch (err) {
      if (!isAbortError(err)) $('#gwFormErr').textContent = err.message;
      return false;
    }
  });
});

$('#btnSaveDefaultGateway').addEventListener('click', async () => {
  const gatewayId = Number($('#netDefaultGateway').value) || 0;
  await withPending($('#btnSaveDefaultGateway'), 'Saving…', async () => {
    try {
      requireOperationOk(await api('/api/gateways/default', { method: 'POST', body: { gatewayId } }), 'Default gateway update failed');
      state.defaultGatewayId = gatewayId;
      toast('Default outgoing gateway updated & engine reloaded');
      await loadNetwork();
      return true;
    } catch (err) {
      if (!isAbortError(err)) toast(err.message, true);
      return false;
    }
  });
});

function renderFirewallStatus(fw) {
  const badge = $('#firewallBadge');
  if (!badge) return;
  if (!fw || !fw.installed) {
    badge.className = 'badge dirty';
    badge.textContent = 'Firewall Rule Missing';
    return;
  }
  const prof = String(fw.profile || '');
  const restricted = prof && !/any/i.test(prof) && !(/public/i.test(prof) && /private/i.test(prof));
  badge.className = restricted ? 'badge dirty' : 'badge used';
  badge.textContent = restricted
    ? `Firewall: ${prof} only (may block Public LAN)`
    : `Firewall Active (${prof || 'All Profiles'})`;
}

$('#btnAllowFirewall').addEventListener('click', async () => {
  await withPending($('#btnAllowFirewall'), 'Updating…', async () => {
    try {
      requireOperationOk(await api('/api/firewall', { method: 'POST', body: { enabled: true } }), 'Firewall update failed');
      toast('Windows Firewall inbound rule enabled for all profiles');
      await loadNetwork();
      return true;
    } catch (err) {
      if (!isAbortError(err)) toast(err.message, true);
      return false;
    }
  });
});

async function loadNetwork() {
  const generation = beginLoad('network');
  $('#netErr').textContent = '';
  try {
    const [adapterData, gwData, fwData] = await Promise.all([
      api('/api/adapters'),
      api('/api/gateways'),
      api('/api/firewall').catch(() => null)
    ]);
    requireOperationOk(adapterData, 'Unable to load network adapters');
    requireOperationOk(gwData, 'Unable to load gateways');
    if (!loadIsFresh('network', generation)) return false;

    if (gwData.host || adapterData.host) renderHostIdentity(gwData.host || adapterData.host);
    state.adapters = adapterData.adapters || [];
    state.adapterFilters = adapterData.filters || [];
    state.gateways = gwData.gateways || [];
    state.defaultGatewayId = Number(gwData.defaultGatewayId) || 0;
    state.filterLists = gwData.lists || [];
    state.firewall = fwData;

    renderFirewallStatus(fwData);
    renderGatewaysList();

    const adEl = $('#adaptersList');
    if (!state.adapters.length) {
      adEl.innerHTML = '<div class="empty">No active IPv4 adapters detected.</div>';
    } else {
      adEl.innerHTML = state.adapters.map((a) => {
        const ips = (a.ips || []).map((i) => `${i.ip}/${i.prefix}`).join(', ') || 'No IPv4';
        const gwInfo = Array.isArray(a.gateways) && a.gateways.length ? ` · Gateway ${a.gateways.join(', ')}` : '';
        const ifBadge = a.index ? `<span class="badge">IfIndex #${esc(a.index)}</span> ` : '';
        return (
          `<div class="adapter"><span class="dot ${a.status === 'Up' ? 'on' : 'off'}" aria-hidden="true"></span>` +
          `<div class="info"><div class="name">${esc(a.name)} ${ifBadge}<span class="badge">${esc(a.status)}</span></div>` +
          `<div class="ip">${esc(ips)}${esc(gwInfo)}</div>` +
          `<div class="desc">${esc(a.description)} ${a.speed ? '· ' + esc(a.speed) : ''}</div></div></div>`
        );
      }).join('');
    }

    const ipOptions = ['<option value="0.0.0.0">System Default (0.0.0.0)</option>'];
    for (const a of state.adapters) {
      for (const ipObj of a.ips || []) {
        ipOptions.push(`<option value="${esc(ipObj.ip)}" data-adapter="${esc(a.name)}">${esc(ipObj.ip)} (${esc(a.name)})</option>`);
      }
    }

    const mapEl = $('#filterMapList');
    if (!state.adapterFilters.length) {
      mapEl.innerHTML = '<div class="empty">Create web filters first to assign egress adapters.</div>';
    } else {
      mapEl.innerHTML = state.adapterFilters.map((f) => {
        const users = (f.users || []).length ? 'Accounts: ' + f.users.join(', ') : 'No accounts assigned';
        return (
          `<div class="map-row" data-fkey="${esc(f.section)}">` +
          `<div class="fname">${esc(f.name)}<small>${esc(users)}</small></div>` +
          `<select class="map-ip-select" aria-label="Egress IP for ${esc(f.name)}">${ipOptions.join('')}</select>` +
          `<button type="button" class="small ghost map-clear-btn" data-fkey="${esc(f.section)}" aria-label="Reset egress IP for ${esc(f.name)}">Reset</button></div>`
        );
      }).join('');
      state.adapterFilters.forEach((f) => {
        const row = mapEl.querySelector(`.map-row[data-fkey="${cssEscape(f.section)}"]`);
        if (row) {
          const sel = row.querySelector('.map-ip-select');
          if (sel) {
            sel.value = f.outgoingIP || '0.0.0.0';
            sel.addEventListener('change', () => state.dirtyForms.add('adapterMappings'));
          }
        }
      });
      mapEl.querySelectorAll('.map-clear-btn').forEach((btn) => {
        btn.addEventListener('click', async () => {
          if (state.adapterResetPending || state.loads.network?.loading || $('#btnApplyAdapters').disabled || $('#btnPreviewAdapters').disabled) return;
          const hasMappingChanges = state.dirtyForms.has('adapterMappings');
          const message = hasMappingChanges
            ? 'Discard unsaved egress mapping changes and reset this filter to the system default IP?'
            : 'Reset this filter to the system default egress IP?';
          if (!window.confirm(message)) return;
          await withPending(btn, 'Resetting…', async () => {
            state.adapterResetPending = true;
            setAdapterMappingControlsDisabled(true);
            try {
              requireOperationOk(await api('/api/adapters/clear', { method: 'POST', body: { filterKey: btn.dataset.fkey } }), 'Egress reset failed');
              if (!(await loadNetwork())) return false;
              state.dirtyForms.delete('adapterMappings');
              toast('Reset filter egress IP');
              return true;
            } catch (err) {
              if (!isAbortError(err)) toast(err.message, true);
              return false;
            } finally {
              state.adapterResetPending = false;
              setAdapterMappingControlsDisabled(false);
            }
          });
        });
      });
    }
    if (state.adapterResetPending) setAdapterMappingControlsDisabled(true);
    finishLoad('network', generation);
    return true;
  } catch (err) {
    if (isAbortError(err)) return false;
    finishLoad('network', generation, err);
    $('#netErr').textContent = err.message;
    return false;
  }
}

function collectAdapterMapping() {
  const filters = Object.create(null);
  $$('#filterMapList .map-row').forEach((row) => {
    const sel = row.querySelector('.map-ip-select');
    const opt = sel.options[sel.selectedIndex];
    filters[row.dataset.fkey] = {
      ip: sel.value,
      adapter: (opt && opt.dataset.adapter) || ''
    };
  });
  return { filters };
}

$('#btnRefreshAdapters').addEventListener('click', refreshCurrentView);

$('#btnPreviewAdapters').addEventListener('click', async () => {
  await withPending($('#btnPreviewAdapters'), 'Previewing…', async () => {
    try {
      const res = requireOperationOk(await api('/api/adapters/preview', { method: 'POST', body: { mapping: collectAdapterMapping() } }), 'Mapping preview failed');
      const log = $('#netLog');
      log.classList.remove('hidden');
      const changes = (res.diff && res.diff.changes) || [];
      log.textContent = changes.length
        ? changes.map((c) => `${c.filter}: ${c.from} → ${c.to} (${(c.users || []).length} account(s))`).join('\n')
        : 'No changes detected.';
      return true;
    } catch (err) {
      if (!isAbortError(err)) toast(err.message, true);
      return false;
    }
  });
});

$('#btnApplyAdapters').addEventListener('click', async () => {
  if (!window.confirm('Apply these egress mappings and hot-reload the engine?')) return;
  await withPending($('#btnApplyAdapters'), 'Applying…', async () => {
    try {
      const res = requireOperationOk(await api('/api/adapters', { method: 'POST', body: { mapping: collectAdapterMapping() } }), 'Mapping update failed');
      state.dirtyForms.delete('adapterMappings');
      const log = $('#netLog');
      log.classList.remove('hidden');
      log.textContent = Array.isArray(res.log) && res.log.length ? res.log.join('\n') : 'Applied.';
      toast('Egress mappings applied & engine hot-reloaded');
      await loadNetwork();
      return true;
    } catch (err) {
      if (!isAbortError(err)) toast(err.message, true);
      return false;
    }
  });
});

// ------------------------------------------------------------------ engine settings

async function loadSettings() {
  const generation = beginLoad('settings');
  $('#settingsErr').textContent = '';
  try {
    const data = requireOperationOk(await api('/api/settings'), 'Unable to load settings');
    if (!loadIsFresh('settings', generation)) return false;
    const e = data.engine || {};
    state.settings = {
      engine: Object.assign({}, e),
      pacProxyHost: data.pacProxyHost || '',
      pacUsaProxy: data.pacUsaProxy || '',
      pacIndiaProxy: data.pacIndiaProxy || ''
    };
    $('#setHttpEnabled').checked = e.httpEnabled !== false;
    $('#setHttpListen').value = e.httpListen || '0.0.0.0:8080';
    $('#setSocksEnabled').checked = e.socksEnabled !== false;
    $('#setSocksListen').value = e.socksListen || '0.0.0.0:1080';
    $('#setAdminListen').value = e.adminListen || '127.0.0.1:18080';
    $('#setDialSeconds').value = e.engineDialSeconds || 15;
    $('#setHeaderSeconds').value = e.engineHeaderSeconds || 30;
    $('#setIdleSeconds').value = e.engineIdleSeconds || 300;
    $('#setMaxConns').value = e.engineMaxConns || 2048;
    $('#setDefaultIp').value = e.defaultOutgoingIP || '0.0.0.0';
    $('#setAllowPrivate').checked = !!e.allowPrivateIPs;
    applyRouteManagementMode(data);
    $('#setPacProxyHost').value = data.pacProxyHost || window.location.hostname || '127.0.0.1';
    $('#setPacUsaProxy').value = data.pacUsaProxy || '';
    $('#setPacIndiaProxy').value = data.pacIndiaProxy || '';
    finishLoad('settings', generation);
    return true;
  } catch (err) {
    if (isAbortError(err)) return false;
    finishLoad('settings', generation, err);
    $('#settingsErr').textContent = err.message;
    return false;
  }
}

$('#engineSettingsForm').addEventListener('input', () => state.dirtyForms.add('engineSettings'));
$('#engineSettingsForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  $('#settingsErr').textContent = '';
  const payload = {
    httpEnabled: $('#setHttpEnabled').checked,
    httpListen: $('#setHttpListen').value.trim(),
    socksEnabled: $('#setSocksEnabled').checked,
    socksListen: $('#setSocksListen').value.trim(),
    adminListen: $('#setAdminListen').value.trim(),
    engineDialSeconds: Number($('#setDialSeconds').value),
    engineHeaderSeconds: Number($('#setHeaderSeconds').value),
    engineIdleSeconds: Number($('#setIdleSeconds').value),
    engineMaxConns: Number($('#setMaxConns').value),
    defaultOutgoingIP: $('#setDefaultIp').value.trim() || '0.0.0.0',
    allowPrivateIPs: $('#setAllowPrivate').checked,
    routeManagement: 'auto'
  };
  await withPending($('#engineSettingsSaveBtn'), 'Saving…', async () => {
    try {
      const res = requireOperationOk(await api('/api/engine', { method: 'POST', body: payload }), 'Engine settings save failed');
      state.dirtyForms.delete('engineSettings');
      applyRouteManagementMode(res);
      toast('Engine settings saved — interface routes are managed automatically');
      return true;
    } catch (err) {
      if (!isAbortError(err)) $('#settingsErr').textContent = err.message;
      return false;
    }
  });
});

$('#pacSettingsForm').addEventListener('input', () => state.dirtyForms.add('pacSettings'));
$('#pacSettingsForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  $('#pacSettingsErr').textContent = '';
  const payload = {
    pacProxyHost: $('#setPacProxyHost').value.trim(),
    pacUsaProxy: $('#setPacUsaProxy').value.trim(),
    pacIndiaProxy: $('#setPacIndiaProxy').value.trim()
  };
  await withPending($('#pacSettingsSaveBtn'), 'Saving…', async () => {
    try {
      requireOperationOk(await api('/api/settings', { method: 'POST', body: payload }), 'PAC settings save failed');
      state.dirtyForms.delete('pacSettings');
      toast('PAC settings saved. Regenerate proxy.pac to apply them.');
      return true;
    } catch (err) {
      if (!isAbortError(err)) $('#pacSettingsErr').textContent = err.message;
      return false;
    }
  });
});

$('#securityForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  $('#secErr').textContent = '';
  const currentPassword = $('#currentPanelPassword').value;
  const newPassword = $('#newPanelPassword').value;
  if (!currentPassword || !newPassword) {
    $('#secErr').textContent = 'Enter your current password and a new password.';
    return;
  }
  if (newPassword.length < 8) {
    $('#secErr').textContent = 'The new password must be at least 8 characters.';
    $('#newPanelPassword').focus();
    return;
  }
  if (newPassword === currentPassword) {
    $('#secErr').textContent = 'Choose a new password different from the current password.';
    $('#newPanelPassword').focus();
    return;
  }
  await withPending($('#securityForm button[type=submit]'), 'Changing…', async () => {
    try {
      requireOperationOk(await api('/api/settings/password', { method: 'POST', body: { currentPassword, newPassword } }), 'Password change failed');
      $('#currentPanelPassword').value = '';
      $('#newPanelPassword').value = '';
      toast('Panel password updated; other sessions revoked');
      return true;
    } catch (err) {
      if (!isAbortError(err)) $('#secErr').textContent = err.message;
      return false;
    }
  });
});

// ------------------------------------------------------------------ CCProxy-style Live Monitor

const monitor = {
  timer: null,
  generation: 0,
  running: false,
  paused: false,
  filter: 'all',
  search: '',
  intervalMs: 3000,
  rows: [],
  history: [],
  prevIn: 0,
  prevOut: 0,
  prevTs: 0
};

function loadMonitor(options) {
  stopMonitor();
  monitor.running = true;
  monitor.generation += 1;
  if (!options || options.reset !== false) {
    monitor.history = [];
    monitor.recent = [];
    monitor.prevIn = 0;
    monitor.prevOut = 0;
    monitor.prevTs = 0;
  }
  const btnPause = $('#btnMonitorPause');
  if (btnPause) btnPause.textContent = monitor.paused ? '▶ Resume' : '⏸ Pause';
  drawThroughputGraph();
  if (!monitor.paused) pollMonitor();
  else renderLoadStatus();
}

function stopMonitor() {
  clearTimeout(monitor.timer);
  monitor.timer = null;
  monitor.running = false;
  monitor.generation += 1;
}

function pollMonitor() {
  if (!monitor.running || monitor.paused || (state.view !== 'monitor' && state.view !== 'dashboard') || state.mustChangePassword || !state.authenticated || document.hidden || navigator.onLine === false) return;
  const generation = monitor.generation;
  const loadGeneration = beginLoad('monitor');
  api('/api/status').then((data) => {
    if (generation !== monitor.generation || !loadIsFresh('monitor', loadGeneration)) return;
    const result = requireOperationOk(data, 'Unable to read traffic status');
    const s = result.status || result;
    const now = Date.now();
    state.engineStatus = s;
    renderEnginePill(s);

    const twoMinCutoff = now - 120000;
    monitor.rows = (Array.isArray(s.activity) ? s.activity : []).filter((r) => r.active || !r.startedAt || r.startedAt >= twoMinCutoff || (new Date(r.startedAt).getTime() >= twoMinCutoff));
    rememberActivity(monitor.rows);
    renderActivityTable();

    const mc = $('#monitorConns'); if (mc) mc.textContent = String(s.activeConnections || 0);
    const mt = $('#monitorTotal'); if (mt) mt.textContent = String(s.totalConnections || 0);
    const mbi = $('#monitorBytesIn'); if (mbi) mbi.textContent = formatBytes(s.bytesIn || 0);
    const mbo = $('#monitorBytesOut'); if (mbo) mbo.textContent = formatBytes(s.bytesOut || 0);
    const mb = $('#monitorBlocked'); if (mb) mb.textContent = String(s.blockedRequests || 0);
    const monitorCounterTitle = counterWindowText(s);
    for (const el of [mt, mbi, mbo, mb]) if (el) el.title = monitorCounterTitle;
    const mu = $('#monitorUptime'); if (mu) mu.textContent = s.running ? formatUptime(s.uptimeSeconds) : 'Offline';
    const h = s.host || state.hostInfo || {};
    const hostPrefix = h.primaryIp ? h.primaryIp + ':' : '';
    const monHostEl = $('#monitorServerHost');
    if (monHostEl) monHostEl.textContent = (h.hostname ? h.hostname + ' · ' : '') + ((h.ips && h.ips.join(', ')) || h.primaryIp || '127.0.0.1');
    const monRunEl = $('#monitorEngineRunning');
    if (monRunEl) monRunEl.textContent = s.running ? 'Running' : 'Stopped';
    const monHttpEl = $('#monitorHttpPort');
    if (monHttpEl) monHttpEl.textContent = hostPrefix + String(s.httpPort || 8080);
    const monSocksEl = $('#monitorSocksPort');
    if (monSocksEl) monSocksEl.textContent = hostPrefix + String(s.socksPort || 1080);
    const monCfgEl = $('#monitorConfigVersion');
    if (monCfgEl) monCfgEl.textContent = 'v' + (s.configVersion || 1);

    if (monitor.prevTs) {
      const dt = (now - monitor.prevTs) / 1000;
      if (dt > 0.2) {
        const inBps = Math.max(0, (Number(s.bytesIn) || 0) - monitor.prevIn) / dt;
        const outBps = Math.max(0, (Number(s.bytesOut) || 0) - monitor.prevOut) / dt;
        monitor.history.push({ t: now, in: inBps, out: outBps });
        if (monitor.history.length > 60) monitor.history.shift();
        const rateEl = $('#monitorRateLabel');
        if (rateEl) rateEl.textContent = `In: ${formatBytes(Math.round(inBps))}/s · Out: ${formatBytes(Math.round(outBps))}/s`;
        drawThroughputGraph();
      }
    }
    monitor.prevIn = Number(s.bytesIn) || 0;
    monitor.prevOut = Number(s.bytesOut) || 0;
    monitor.prevTs = now;
    finishLoad('monitor', loadGeneration);
    if (!monitor.paused) monitor.timer = setTimeout(pollMonitor, monitor.intervalMs);
  }).catch((err) => {
    if (generation !== monitor.generation || isAbortError(err)) return;
    finishLoad('monitor', loadGeneration, err);
    if (state.view === 'monitor' && state.authenticated && !state.mustChangePassword) {
      const runEl = $('#monitorEngineRunning');
      if (runEl) runEl.textContent = 'Unavailable';
      if (navigator.onLine !== false && !monitor.paused) monitor.timer = setTimeout(pollMonitor, 5000);
    }
  });
}

function classifyActivityRow(r) {
  if (r.blocked) return 'blocked';
  if (r.failed) return 'failed';
  if (r.active) return 'active';
  return 'allowed';
}

function matchesMonitorFilter(r) {
  if (monitor.filter === 'active' && !r.active) return false;
  if (monitor.filter === 'allowed' && (r.blocked || r.failed)) return false;
  if (monitor.filter === 'blocked' && !r.blocked) return false;
  if (monitor.filter === 'failed' && !r.failed) return false;
  if (!monitor.search) return true;
  const q = monitor.search.toLowerCase();
  const hay = [
    r.client, r.account, r.proto, r.method, r.host, r.target,
    r.filter, r.gateway, r.reason, REASON_LABELS[r.reason] || ''
  ].join(' ').toLowerCase();
  return hay.includes(q);
}

function extractActionableHost(r) {
  const h = String(r.host || '').trim();
  if (!h || h === '(invalid)' || h === '(unauthenticated)' || h === '(socks5-auth)') return '';
  if (h.startsWith('[')) {
    const m = h.match(/^\[([^\]]+)\]/);
    return m ? m[1] : '';
  }
  return h.split(':')[0];
}

function renderActivityTable() {
  const tbody = $('#activityTable');
  if (!tbody) return;
  const nowMs = Date.now();
  const twoMinCutoff = nowMs - 120000;
  const all = (monitor.rows || []).filter((r) => r.active || !r.startedAt || r.startedAt >= twoMinCutoff || (new Date(r.startedAt).getTime() >= twoMinCutoff));
  let activeCount = 0;
  let allowedCount = 0;
  let blockedCount = 0;
  let failedCount = 0;
  for (const r of all) {
    if (r.active) activeCount += 1;
    if (r.blocked) blockedCount += 1;
    else if (r.failed) failedCount += 1;
    else allowedCount += 1;
  }
  const elAll = $('#monCountAll'); if (elAll) elAll.textContent = String(all.length);
  const elAct = $('#monCountActive'); if (elAct) elAct.textContent = String(activeCount);
  const elAlw = $('#monCountAllowed'); if (elAlw) elAlw.textContent = String(allowedCount);
  const elBlk = $('#monCountBlocked'); if (elBlk) elBlk.textContent = String(blockedCount);
  const elErr = $('#monCountFailed'); if (elErr) elErr.textContent = String(failedCount);
  const elAlw2 = $('#monitorAllowedCount'); if (elAlw2) elAlw2.textContent = String(allowedCount);
  const elBlk2 = $('#monitorBlockedCount'); if (elBlk2) elBlk2.textContent = String(blockedCount);

  if (!monitor.rowsMap) monitor.rowsMap = new Map();
  monitor.rowsMap.clear();
  const rowKey = (r) => String(r.id || (r.startedAt + '-' + (r.host || '')));
  for (const r of all) monitor.rowsMap.set(rowKey(r), r);
  renderActivityMini(all, rowKey);

  const visible = all.filter(matchesMonitorFilter);
  if (!visible.length) {
    const emptyMsg = all.length
      ? 'No traffic cards match the current filter/search.'
      : 'No proxy traffic recorded in the last 5 minutes. Waiting for live requests…';
    tbody.innerHTML = `<div class="empty">${esc(emptyMsg)}</div>`;
    return;
  }

  tbody.innerHTML = visible.slice(0, 300).map((r) => {
    const rowId = rowKey(r);
    const kind = classifyActivityRow(r);
    const rowClass = 'k-' + kind;
    const dur = r.active && r.startedAt
      ? 'LIVE ' + formatDurationMs(Math.max(0, nowMs - new Date(r.startedAt).getTime()))
      : formatDurationMs(r.durationMs);
    let verdictBadge = '';
    if (r.blocked) verdictBadge = '<span class="badge blocked">✕ BLOCKED</span>';
    else if (r.failed) verdictBadge = `<span class="badge dirty">⚠ ERROR ${r.status ? esc(r.status) : ''}</span>`;
    else if (r.active) verdictBadge = '<span class="badge live">● LIVE</span>';
    else verdictBadge = '<span class="badge used">✓ ALLOWED</span>';

    const reasonText = REASON_LABELS[r.reason] || r.reason || (r.blocked ? 'Blocked' : 'Allowed');
    // Readable list: the domain name only (long CDN hostnames are unsearchable at
    // a glance) and just the last two octets of the client address. The full
    // host:port and full IP stay in the tooltip and in the inspector dialog.
    const actionHost = extractActionableHost(r) || '';
    const destDisplay = actionHost ? (baseDomain(actionHost) || actionHost) : (r.host || '');
    const fullDest = (r.host || '') + (r.port && !String(r.host || '').includes(':') ? ':' + r.port : '');
    const clientShort = shortClientIp(r.client) || '—';
    const clientFull = (r.client || '—') + (r.account ? ' (' + r.account + ')' : '');
    const filterName = r.filter ? 'Filter: ' + r.filter : 'Default';

    return (
      `<div class="traffic-card ${rowClass}" data-traffic-id="${esc(rowId)}" tabindex="0" role="button" title="${esc(fullDest)}" aria-label="Inspect ${esc(fullDest)}">` +
      `<div class="traffic-card-header">` +
      `<span class="traffic-card-host mono"><strong>${esc(destDisplay || '—')}</strong></span>` +
      `<span>${verdictBadge}</span>` +
      `</div>` +
      `<div class="traffic-card-sub">` +
      `<span>${esc(filterName)}</span>` +
      `<span class="muted">· ${esc(reasonText)}</span>` +
      `</div>` +
      `<div class="traffic-card-footer">` +
      `<span class="mono" title="${esc(clientFull)}">🖥 ${esc(clientShort)}</span>` +
      `<span class="mono">⇄ ${esc(formatBytes(r.bytesIn || 0))} / ${esc(formatBytes(r.bytesOut || 0))}</span>` +
      `<span class="muted mono">⏱ ${esc(dur)}</span>` +
      `<span class="traffic-inspect-badge">Inspect ↗</span>` +
      `</div>` +
      `</div>`
    );
  }).join('');

  bindTrafficCards(tbody, '.traffic-card');
}

function bindTrafficCards(container, selector) {
  container.querySelectorAll(selector).forEach((card) => {
    const handler = () => {
      const row = monitor.rowsMap && monitor.rowsMap.get(card.dataset.trafficId);
      if (row) openTrafficModal(row);
    };
    card.addEventListener('click', handler);
    card.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); handler(); }
    });
  });
}

// ------------------------------------------------------------------ quick rules
// A blocked row only carries the account's filter *display* name, and that is a
// comma-joined list ("Allow, USA") as soon as a client is governed by more than
// one filter. A quick rule therefore always names a real filter: the operator
// picks one, and nothing falls through to the global block list unnoticed.
function parseFilterNames(value) {
  return String(value || '')
    .split(',')
    .map((part) => part.trim())
    .filter((part) => part && part !== '(unfiltered)' && part.toLowerCase() !== 'default allow');
}

async function quickRuleFilters() {
  if (Array.isArray(state.filters) && state.filters.length) return state.filters;
  try {
    const data = requireOperationOk(await api('/api/filters'), 'Unable to load web filters');
    state.filters = data.filters || [];
  } catch (err) {
    if (!isAbortError(err)) toast(err.message, true);
    return [];
  }
  return state.filters;
}

// Allow and cache only make sense on an allow-list filter; blocking can target
// any filter's block side, so it also offers the global block list.
function quickRuleCandidates(action, filters) {
  if (action === 'block') return filters.slice();
  return filters.filter((f) => f.mode === 'allow');
}

const QUICK_RULE_COPY = {
  allow: { title: 'Allow blocked site', verb: 'Allow', label: 'Add to web filter', note: "The site goes on that filter's allow list and the engine reloads." },
  block: { title: 'Block site', verb: 'Block', label: 'Add to web filter', note: "The site goes on that filter's block list and the engine reloads." },
  cache: { title: 'Add to dependent cache', verb: 'Add', label: 'Cache in web filter', note: "The domain joins that filter's cache / dependent lease rules." }
};

let quickRuleSettle = null;
let quickRuleSession = 0;

// Settling is idempotent: the first caller resolves the waiting request, later
// calls only make sure the dialog is closed.
function settleQuickRule(choice) {
  const settle = quickRuleSettle;
  if (settle) {
    settle(choice);
    return;
  }
  const modal = $('#quickRuleModal');
  if (modal && modal.open) modal.close();
}

function askQuickRuleTarget(action, host, filterText, candidates) {
  const modal = $('#quickRuleModal');
  const select = $('#quickRuleFilter');
  if (!modal || !select) return Promise.resolve(candidates.length ? candidates[0].id : 'global');
  // A second request supersedes one that is still waiting for a choice.
  if (quickRuleSettle) settleQuickRule(null);
  const copy = QUICK_RULE_COPY[action] || QUICK_RULE_COPY.allow;
  const mentioned = parseFilterNames(filterText).map((name) => name.toLowerCase());
  const options = candidates.map((f) => '<option value="' + esc(f.id) + '">' + esc(f.name) + ' (' + esc(f.mode) + '-list)</option>');
  if (action === 'block') options.push('<option value="global">Global block list (Block.txt) — every filter</option>');
  $('#quickRuleTitle').textContent = copy.title;
  $('#quickRuleVerb').textContent = copy.verb;
  $('#quickRuleHost').textContent = host;
  $('#quickRuleLabel').textContent = copy.label;
  $('#quickRuleNote').textContent = copy.note;
  $('#quickRuleApply').textContent = copy.verb;
  select.innerHTML = options.join('');
  const preferred = candidates.find((f) => mentioned.includes(String(f.name).toLowerCase())) || candidates[0];
  select.value = preferred ? String(preferred.id) : 'global';
  const session = ++quickRuleSession;
  return new Promise((resolve) => {
    const finish = (choice) => {
      if (quickRuleSettle !== finish) return;
      quickRuleSettle = null;
      quickRuleSession += 1;
      modal.removeEventListener('close', onClose);
      if (modal.open) modal.close();
      resolve(choice);
    };
    // Chrome delivers the close event of the previous dialog as a separate task,
    // which can land after this dialog opened. A close while the dialog is still
    // open therefore belongs to an earlier session and must not cancel this one.
    const onClose = () => {
      if (modal.open) return;
      finish(null);
    };
    quickRuleSettle = finish;
    modal.addEventListener('close', onClose);
    if (typeof modal.showModal === 'function') modal.showModal();
    else modal.setAttribute('open', '');
    select.focus();
  });
}

(function bindQuickRuleDialog() {
  const modal = $('#quickRuleModal');
  if (!modal) return;
  $('#quickRuleApply')?.addEventListener('click', () => {
    const value = $('#quickRuleFilter').value;
    settleQuickRule(value === 'global' ? 'global' : Number(value));
  });
  $('#quickRuleCancel')?.addEventListener('click', () => settleQuickRule(null));
  $('#quickRuleClose')?.addEventListener('click', () => settleQuickRule(null));
  modal.addEventListener('cancel', (e) => {
    e.preventDefault();
    settleQuickRule(null);
  });
  modal.addEventListener('click', (e) => { if (e.target === modal) settleQuickRule(null); });
})();

// Quick rules ask where the rule goes, then post the chosen filter id so the
// panel never has to guess between configured filters.
async function applyQuickRule(action, host, filterText, button) {
  const run = async () => {
    const filters = await quickRuleFilters();
    const candidates = quickRuleCandidates(action, filters);
    let choice;
    if (!candidates.length) {
      if (action !== 'block' && filters.length) {
        toast('No allow-list web filter is configured — create one on the Filters page first.', true);
        return false;
      }
      choice = 'global';
    } else {
      choice = await askQuickRuleTarget(action, host, filterText, candidates);
      if (choice === null) return false;
    }
    const body = { action, host };
    if (choice === 'global') body.global = true;
    else body.filterId = choice;
    try {
      const res = requireOperationOk(await api('/api/monitor/quick-rule', { method: 'POST', body }), 'Quick rule update failed');
      toast(res.summary || ((action === 'block' ? 'Blocked ' : 'Allowed ') + host));
      if (!monitor.paused) pollMonitor();
      if (state.view === 'dashboard') loadDashboard({ quiet: true });
      return true;
    } catch (err) {
      if (!isAbortError(err)) toast(err.message, true);
      return false;
    }
  };
  return button ? withPending(button, 'Applying…', run) : run();
}

// Enough of the client address to recognise the machine: 192.168.10.15 -> 10.15.
function shortClientIp(value) {
  const ip = String(value || '').trim();
  const v4 = ip.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (v4) return v4[3] + '.' + v4[4];
  return ip;
}

// Small activity boxes on the dashboard: latest 8 entries, tap to inspect.
// The row shows the site's domain name (long CDN hostnames are unreadable) and
// keeps the full hostname in the tooltip, which is also what Allow applies to.
// The engine only keeps the last two minutes of activity, so the dashboard keeps
// its own short memory of what this browser has seen. That way the card still
// lists the last few requests after a quiet moment instead of going blank while
// the cumulative counters keep climbing.
const ACTIVITY_MEMORY_MS = 30 * 60 * 1000;
const ACTIVITY_MEMORY_MAX = 24;

function activityRowKey(r) {
  return String(r.id != null ? r.id : (r.startedAt || '') + '-' + (r.host || ''));
}

function rememberActivity(rows) {
  if (!Array.isArray(rows)) return;
  if (!Array.isArray(monitor.recent)) monitor.recent = [];
  const byKey = new Map(monitor.recent.map((r) => [activityRowKey(r), r]));
  for (const r of rows) byKey.set(activityRowKey(r), r);
  const cutoff = Date.now() - ACTIVITY_MEMORY_MS;
  monitor.recent = Array.from(byKey.values())
    .filter((r) => r.active || !r.startedAt || Number(r.startedAt) >= cutoff)
    .sort((a, b) => Number(b.startedAt || 0) - Number(a.startedAt || 0))
    .slice(0, ACTIVITY_MEMORY_MAX);
}

function renderActivityMini(all, rowKey) {
  const el = $('#activityMini');
  if (!el) return;
  // Live rows first, then anything this panel saw earlier in the session.
  const merged = [];
  const seen = new Set();
  for (const r of [...(all || []), ...(monitor.recent || [])]) {
    const key = rowKey(r);
    if (seen.has(key)) continue;
    seen.add(key);
    merged.push(r);
  }
  merged.sort((a, b) => Number(b.startedAt || 0) - Number(a.startedAt || 0));
  // The dashboard grows to the window height, so fill the card with the whole
  // remembered window instead of stopping after two rows.
  const shown = merged.slice(0, ACTIVITY_MEMORY_MAX);
  if (!shown.length) {
    el.innerHTML = '<div class="empty">No proxied traffic yet — this list refreshes automatically.</div>';
    return;
  }
  el.innerHTML = shown.map((r) => {
    const kind = classifyActivityRow(r);
    const fullHost = extractActionableHost(r) || r.host || '—';
    const domain = baseDomain(fullHost) || fullHost;
    // The row shows the domain, so ✓ allows that domain (wildcard) and covers
    // the rotating subdomains behind it; per-host CDN names are unusable.
    const allowTarget = domain && domain !== fullHost ? '*.' + domain : fullHost;
    const filterLabel = String(r.filter || '').trim();
    const allowBtn = kind === 'blocked'
      ? `<button type="button" class="mini-allow" data-allow-host="${esc(allowTarget)}" data-allow-filter="${esc(filterLabel)}" title="Allow ${esc(allowTarget)} and reload" aria-label="Allow ${esc(allowTarget)}">✓</button>`
      : '';
    // Which filter judged the request belongs on the tile: a client can be
    // governed by several filters, so the verdict alone does not say who allowed it.
    const filterChip = filterLabel
      ? `<span class="mini-filter" title="Web filter: ${esc(filterLabel)}">${esc(filterLabel)}</span>`
      : '';
    return `<div class="mini-item k-${kind}" data-traffic-id="${esc(rowKey(r))}" role="button" tabindex="0" title="${esc(fullHost)}" aria-label="Inspect ${esc(fullHost)}">` +
      `<span class="mini-host mono">${esc(domain)}</span>` +
      filterChip +
      allowBtn +
      `<span class="mini-meta muted mono">${esc(shortClientIp(r.client))}</span>` +
      `</div>`;
  }).join('');
  bindTrafficCards(el, '.mini-item');
  // A blocked row is one click away from being permitted; the click must not
  // open the inspect dialog underneath it.
  el.querySelectorAll('.mini-allow').forEach((btn) => {
    btn.addEventListener('click', (e) => {
      e.stopPropagation();
      applyQuickRule('allow', btn.dataset.allowHost || '', btn.dataset.allowFilter || '', btn);
    });
    btn.addEventListener('keydown', (e) => e.stopPropagation());
  });
}

function openTrafficModal(r) {
  const modal = $('#trafficModal');
  if (!modal) return;
  const destDisplay = (r.host || '') + (r.port && !String(r.host || '').includes(':') ? ':' + r.port : '');
  const nowMs = Date.now();
  const dur = r.active && r.startedAt
    ? 'LIVE ' + formatDurationMs(Math.max(0, nowMs - new Date(r.startedAt).getTime()))
    : formatDurationMs(r.durationMs);
  let verdictBadge = '';
  if (r.blocked) verdictBadge = '<span class="badge blocked">✕ BLOCKED</span>';
  else if (r.failed) verdictBadge = `<span class="badge dirty">⚠ ERROR ${r.status ? esc(r.status) : ''}</span>`;
  else if (r.active) verdictBadge = '<span class="badge live">● LIVE</span>';
  else verdictBadge = '<span class="badge used">✓ ALLOWED</span>';
  const reasonText = REASON_LABELS[r.reason] || r.reason || (r.blocked ? 'Blocked' : 'Allowed');
  const protoLabel = [r.proto || '', r.method && r.method !== 'CONNECT' ? r.method : ''].filter(Boolean).join(' ') || 'TCP';

  const titleHost = extractActionableHost(r) || '';
  $('#trafficModalTitle').textContent = (titleHost ? (baseDomain(titleHost) || titleHost) : destDisplay) || 'Connection Details';
  $('#trafficModalTitle').title = destDisplay || '';
  $('#trafficModalBody').innerHTML = `
    <div class="traffic-detail-grid">
      <div class="traffic-detail-item">
        <div class="lbl">Verdict</div>
        <div class="val">${verdictBadge}</div>
      </div>
      <div class="traffic-detail-item">
        <div class="lbl">Reason</div>
        <div class="val">${esc(reasonText)}</div>
      </div>
      <div class="traffic-detail-item">
        <div class="lbl">Destination Host & Port</div>
        <div class="val mono">${esc(destDisplay)}</div>
      </div>
      <div class="traffic-detail-item">
        <div class="lbl">Protocol / Method</div>
        <div class="val mono">${esc(protoLabel)}</div>
      </div>
      <div class="traffic-detail-item">
        <div class="lbl">Client IP Address</div>
        <div class="val mono">${esc(r.client || '—')}</div>
      </div>
      <div class="traffic-detail-item">
        <div class="lbl">Account / Subnet Rule</div>
        <div class="val">${esc(r.account || 'Unauthenticated (IP/CIDR)')}</div>
      </div>
      <div class="traffic-detail-item">
        <div class="lbl">Active Web Filter</div>
        <div class="val">${esc(r.filter || 'Default Allow')}</div>
      </div>
      <div class="traffic-detail-item">
        <div class="lbl">Outgoing Interface / Gateway</div>
        <div class="val">${esc(r.gateway || (r.blocked ? '—' : 'Direct (Default)'))}</div>
      </div>
      <div class="traffic-detail-item">
        <div class="lbl">Data In / Out</div>
        <div class="val mono">${esc(formatBytes(r.bytesIn || 0))} / ${esc(formatBytes(r.bytesOut || 0))}</div>
      </div>
      <div class="traffic-detail-item">
        <div class="lbl">Connection Duration</div>
        <div class="val mono">${esc(dur)} · ${esc(formatShortTime(r.startedAt))}</div>
      </div>
      ${r.target && r.target !== destDisplay ? `
      <div class="traffic-detail-item" style="grid-column: 1 / -1">
        <div class="lbl">Full Target URI</div>
        <div class="val mono" style="font-size:11.5px">${esc(r.target)}</div>
      </div>` : ''}
    </div>
  `;

  const actionableHost = extractActionableHost(r);
  const actionsEl = $('#trafficModalActions');
  let actionBtnHtml = '';
  if (actionableHost) {
    if (r.blocked) {
      actionBtnHtml = `<button type="button" class="primary" id="btnModalAction" data-action="allow" data-host="${esc(actionableHost)}" data-filter="${esc(r.filter || '')}">+ Allow Permanent</button>` +
        `<button type="button" class="primary" style="background:#059669; border-color:#059669;" id="btnModalCacheAction" data-action="cache" data-host="${esc(actionableHost)}" data-filter="${esc(r.filter || '')}">⚡ Add to Dependent Cache</button>`;
    } else {
      actionBtnHtml = `<button type="button" class="danger" id="btnModalAction" data-action="block" data-host="${esc(actionableHost)}" data-filter="${esc(r.filter || '')}">✕ Block "${esc(actionableHost)}"</button>`;
    }
  }
  actionsEl.innerHTML = actionBtnHtml + `<button type="button" class="ghost" id="btnModalClose">Close</button>`;

  const btnAction = $('#btnModalAction');
  if (btnAction) {
    btnAction.addEventListener('click', async () => {
      const ok = await applyQuickRule(
        btnAction.dataset.action,
        btnAction.dataset.host || '',
        btnAction.dataset.filter || r.filter || '',
        btnAction
      );
      if (ok) modal.close();
    });
  }
  const btnCacheAction = $('#btnModalCacheAction');
  if (btnCacheAction) {
    btnCacheAction.addEventListener('click', async () => {
      const ok = await applyQuickRule(
        'cache',
        btnCacheAction.dataset.host || '',
        btnCacheAction.dataset.filter || r.filter || '',
        btnCacheAction
      );
      if (ok) modal.close();
    });
  }
  const btnClose = $('#btnModalClose');
  if (btnClose) btnClose.addEventListener('click', () => modal.close());

  if (typeof modal.showModal === 'function') modal.showModal();
  else modal.classList.remove('hidden');
}

const btnTrafficCloseX = $('#trafficModalClose');
if (btnTrafficCloseX) {
  btnTrafficCloseX.addEventListener('click', () => {
    const m = $('#trafficModal');
    if (m) m.close();
  });
}

$$('[data-mon-filter]').forEach((tab) => {
  tab.addEventListener('click', () => {
    monitor.filter = tab.dataset.monFilter;
    $$('[data-mon-filter]').forEach((t) => t.classList.toggle('active', t === tab));
    renderActivityTable();
  });
});

$('#monitorSearch').addEventListener('input', () => {
  monitor.search = $('#monitorSearch').value.trim();
  renderActivityTable();
});

$('#monitorInterval').addEventListener('change', () => {
  monitor.intervalMs = Number($('#monitorInterval').value) || 3000;
  if (monitor.running && !monitor.paused) {
    clearTimeout(monitor.timer);
    pollMonitor();
  }
});

$('#btnMonitorPause').addEventListener('click', () => {
  monitor.paused = !monitor.paused;
  $('#btnMonitorPause').textContent = monitor.paused ? '▶ Resume' : '⏸ Pause';
  if (monitor.paused) {
    clearTimeout(monitor.timer);
    monitor.timer = null;
    renderLoadStatus();
  } else {
    pollMonitor();
  }
});

$('#btnMonitorClear').addEventListener('click', async () => {
  if (!window.confirm('Clear recent finished/blocked rows from the live monitor?')) return;
  await withPending($('#btnMonitorClear'), 'Clearing…', async () => {
    try {
      requireOperationOk(await api('/api/monitor/clear', { method: 'POST', body: {} }), 'Could not clear monitor');
      monitor.rows = monitor.rows.filter((r) => r.active);
      renderActivityTable();
      toast('Live monitor log cleared');
      return true;
    } catch (err) {
      if (!isAbortError(err)) toast(err.message, true);
      return false;
    }
  });
});

$('#btnMonitorExport').addEventListener('click', () => {
  const rows = (monitor.rows || []).filter(matchesMonitorFilter);
  if (!rows.length) return toast('No monitor rows to export', true);
  const csvEsc = (v) => '"' + String(v == null ? '' : v).replace(/"/g, '""') + '"';
  const header = 'time,verdict,reason,client_ip,account,protocol,method,host,port,filter,gateway,bytes_in,bytes_out,duration_ms';
  const lines = rows.map((r) => [
    r.startedAt || '',
    r.blocked ? 'BLOCKED' : r.failed ? 'ERROR' : r.active ? 'ACTIVE' : 'ALLOWED',
    REASON_LABELS[r.reason] || r.reason || '',
    r.client || '',
    r.account || '',
    r.proto || '',
    r.method || '',
    r.host || '',
    r.port || '',
    r.filter || '',
    r.gateway || '',
    r.bytesIn || 0,
    r.bytesOut || 0,
    r.durationMs || 0
  ].map(csvEsc).join(','));
  const blob = new Blob([header + '\r\n' + lines.join('\r\n') + '\r\n'], { type: 'text/csv;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = 'atproxy-live-monitor-' + new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-') + '.csv';
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
});

function drawThroughputGraph() {
  const canvas = $('#monitorChart');
  if (!canvas || !canvas.offsetParent) return;
  const ctx = canvas.getContext && canvas.getContext('2d');
  if (!ctx) return;
  const dpr = window.devicePixelRatio || 1;
  const w = canvas.clientWidth || canvas.parentElement.clientWidth || 600;
  const h = 130;
  canvas.width = w * dpr;
  canvas.height = h * dpr;
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, w, h);

  const hist = monitor.history;
  const pad = 4;
  let peak = 1024;
  for (const p of hist) peak = Math.max(peak, p.in, p.out);
  peak *= 1.15;

  const step = hist.length > 1 ? (w - pad * 2) / (hist.length - 1) : 0;
  const y = (v) => h - pad - (v / peak) * (h - pad * 2);

  ctx.strokeStyle = 'rgba(128,128,128,0.15)';
  ctx.lineWidth = 1;
  for (let i = 1; i <= 3; i++) {
    const gy = (h - pad * 2) * (i / 4) + pad;
    ctx.beginPath();
    ctx.moveTo(pad, gy);
    ctx.lineTo(w - pad, gy);
    ctx.stroke();
  }

  function line(get, color) {
    if (hist.length < 2) return;
    ctx.beginPath();
    hist.forEach((p, i) => {
      const px = pad + i * step;
      const py = y(get(p));
      if (i === 0) ctx.moveTo(px, py);
      else ctx.lineTo(px, py);
    });
    ctx.strokeStyle = color;
    ctx.lineWidth = 2;
    ctx.stroke();
    ctx.lineTo(pad + (hist.length - 1) * step, h - pad);
    ctx.lineTo(pad, h - pad);
    ctx.closePath();
    ctx.fillStyle = color.replace('1)', '0.15)');
    ctx.fill();
  }
  line((p) => p.in, 'rgba(80,170,255,1)');
  line((p) => p.out, 'rgba(120,220,120,1)');

  ctx.fillStyle = 'rgba(128,128,128,0.9)';
  ctx.font = '11px monospace';
  ctx.fillText('peak ' + formatBytes(Math.round(peak)) + '/s', pad + 2, 14);
  ctx.fillStyle = 'rgba(80,170,255,1)';
  ctx.fillText('■ in', w - 130, 14);
  ctx.fillStyle = 'rgba(120,220,120,1)';
  ctx.fillText('■ out', w - 80, 14);
}

// ------------------------------------------------------------------ maintenance

function applyAutomation(settings) {
  const a = settings || {};
  $('#autoRestart').checked = a.autoRestart !== false;
  $('#autoRestartLists').checked = a.restartLists !== false;
  $('#autoPac').checked = a.regeneratePac !== false;
  $('#autoWatchdog').checked = a.watchdog !== false;
}

function renderAutostart(status) {
  const btn = $('#btnToggleAutostart');
  btn.dataset.installed = status && status.installed ? '1' : '0';
  btn.textContent = status && status.installed ? 'Disable Boot Startup' : 'Enable Boot Startup';
  btn.className = status && status.installed ? 'small danger' : 'small primary';
}

async function loadMaintenance() {
  const generation = beginLoad('maintenance');
  try {
    const responses = await Promise.all([
      api('/api/settings'),
      api('/api/autostart'),
      api('/api/backups'),
      api('/api/security'),
      api('/api/audit?limit=120'),
      api('/api/logs')
    ]);
    responses.forEach((response) => requireOperationOk(response, 'Unable to load system information'));
    if (!loadIsFresh('maintenance', generation)) return false;
    const [settings, auto, backups, sec, audit, logs] = responses;
    nextGeneration('automation');
    nextGeneration('autostart');
    applyAutomation(settings.automation || settings);
    renderAutostart(auto);

    const bEl = $('#backupsList');
    const bList = backups.backups || [];
    bEl.innerHTML = bList.length
      ? bList.slice(0, 30).map((b) => (
        `<div class="list-item static-item">` +
        `<div class="title mono">${esc(b.name)}<div class="sub">${esc(b.target)} · ${esc(b.reason || '')} · ${esc(formatBytes(b.size))}</div></div>` +
        `<button type="button" class="small" data-restore="${esc(b.name)}" aria-label="Restore ${esc(b.name)}">Restore</button></div>`
      )).join('')
      : '<div class="empty">No backups created yet.</div>';

    bEl.querySelectorAll('button[data-restore]').forEach((rb) => {
      rb.addEventListener('click', async () => {
        const name = rb.dataset.restore;
        if (!window.confirm('Restore ' + name + '? Current configuration and data will be replaced.')) return;
        await withPending(rb, 'Restoring…', async () => {
          try {
            const res = requireOperationOk(await api('/api/restore', { method: 'POST', body: { name } }), 'Backup restore failed');
            toast(res.message || 'Backup restored');
            await loadMaintenance();
            return true;
          } catch (err) {
            if (!isAbortError(err)) toast(err.message, true);
            return false;
          }
        });
      });
    });

    const sEl = $('#sessionsList');
    const sList = sec.sessions || [];
    sEl.innerHTML = sList.length
      ? sList.map((s) => {
        const created = s.created ? ' · ' + String(s.created).slice(0, 19).replace('T', ' ') : '';
        const canRevoke = !s.current && s.id !== undefined && s.id !== null && String(s.id) !== '';
        return (
          `<div class="list-item static-item">` +
          `<div class="title">${esc(s.ip)} ${s.current ? '<span class="badge used">Current</span>' : ''}` +
          `<div class="sub">${esc((s.userAgent || '').slice(0, 80))}${esc(created)}</div></div>` +
          `${canRevoke ? `<button type="button" class="small danger" data-rev="${esc(s.id)}" aria-label="Revoke session from ${esc(s.ip)}">Revoke</button>` : ''}</div>`
        );
      }).join('')
      : '<div class="empty">No active sessions.</div>';

    sEl.querySelectorAll('button[data-rev]').forEach((rb) => {
      rb.addEventListener('click', async () => {
        if (!window.confirm('Revoke this panel session? That browser will be signed out.')) return;
        await withPending(rb, 'Revoking…', async () => {
          try {
            requireOperationOk(await api('/api/security/revoke', { method: 'POST', body: { id: rb.dataset.rev } }), 'Session revoke failed');
            toast('Session revoked');
            await loadMaintenance();
            return true;
          } catch (err) {
            if (!isAbortError(err)) toast(err.message, true);
            return false;
          }
        });
      });
    });

    renderAuditRows($('#fullAudit'), audit.audit || []);
    $('#fullLog').textContent = logs.log || '(empty)';
    finishLoad('maintenance', generation);
    return true;
  } catch (err) {
    if (isAbortError(err)) return false;
    finishLoad('maintenance', generation, err);
    toast(err.message, true);
    return false;
  }
}

async function reconcileAutomation() {
  if (state.view !== 'maintenance' || !state.authenticated || state.mustChangePassword) return;
  const generation = nextGeneration('automation');
  try {
    const settings = requireOperationOk(await api('/api/settings'), 'Unable to read automation settings');
    if (state.view === 'maintenance' && state.generations.automation === generation && !state.mustChangePassword) {
      applyAutomation(settings.automation || settings);
    }
  } catch (err) {
    if (!isAbortError(err) && err.kind !== 'auth' && err.kind !== 'password') toast(err.message, true);
  }
}

async function saveAutomation() {
  const controls = [$('#autoRestart'), $('#autoRestartLists'), $('#autoPac'), $('#autoWatchdog')];
  if (controls.some((control) => control.disabled)) return;
  const requested = {
    autoRestart: $('#autoRestart').checked,
    restartLists: $('#autoRestartLists').checked,
    regeneratePac: $('#autoPac').checked,
    watchdog: $('#autoWatchdog').checked
  };
  controls.forEach((control) => { control.disabled = true; });
  try {
    const res = requireOperationOk(await api('/api/settings', { method: 'POST', body: { automation: requested } }), 'Automation update failed');
    nextGeneration('automation');
    applyAutomation({
      autoRestart: typeof res.autoRestart === 'boolean' ? res.autoRestart : requested.autoRestart,
      restartLists: typeof res.restartLists === 'boolean' ? res.restartLists : requested.restartLists,
      regeneratePac: typeof res.regeneratePac === 'boolean' ? res.regeneratePac : requested.regeneratePac,
      watchdog: typeof res.watchdog === 'boolean' ? res.watchdog : requested.watchdog
    });
    toast('Automation preferences saved');
  } catch (err) {
    if (!isAbortError(err)) {
      toast(err.message, true);
      if (err.kind !== 'auth' && err.kind !== 'password') await reconcileAutomation();
    }
  } finally {
    controls.forEach((control) => { control.disabled = false; });
  }
}

$('#autoRestart').addEventListener('change', saveAutomation);
$('#autoRestartLists').addEventListener('change', saveAutomation);
$('#autoPac').addEventListener('change', saveAutomation);
$('#autoWatchdog').addEventListener('change', saveAutomation);

async function reconcileAutostart() {
  if (state.view !== 'maintenance' || !state.authenticated || state.mustChangePassword) return;
  const generation = nextGeneration('autostart');
  try {
    const status = requireOperationOk(await api('/api/autostart'), 'Unable to read boot startup state');
    if (state.view === 'maintenance' && state.generations.autostart === generation && !state.mustChangePassword) renderAutostart(status);
  } catch (err) {
    if (!isAbortError(err) && err.kind !== 'auth' && err.kind !== 'password') toast(err.message, true);
  }
}

$('#btnToggleAutostart').addEventListener('click', async () => {
  const btn = $('#btnToggleAutostart');
  const enable = btn.dataset.installed !== '1';
  if (!enable && !window.confirm('Disable boot startup? The engine will not start automatically after a reboot.')) return;
  let result = null;
  let failure = null;
  await withPending(btn, enable ? 'Enabling…' : 'Disabling…', async () => {
    try {
      result = requireOperationOk(await api('/api/autostart', { method: 'POST', body: { enabled: enable } }), 'Boot startup update failed');
      toast((result.log && result.log[0]) || 'Updated boot startup');
      return true;
    } catch (err) {
      failure = err;
      if (!isAbortError(err)) toast(err.message, true);
      return false;
    }
  });
  if (result) {
    if (typeof result.installed === 'boolean') renderAutostart(result);
    else await reconcileAutostart();
  } else if (failure && !isAbortError(failure) && failure.kind !== 'auth' && failure.kind !== 'password') {
    await reconcileAutostart();
  }
});

$('#btnCreateBackup').addEventListener('click', async () => {
  await withPending($('#btnCreateBackup'), 'Creating…', async () => {
    try {
      requireOperationOk(await api('/api/backups', { method: 'POST', body: {} }), 'Snapshot creation failed');
      toast('Created database & config backup snapshot');
      await loadMaintenance();
      return true;
    } catch (err) {
      if (!isAbortError(err)) toast(err.message, true);
      return false;
    }
  });
});

$('#btnRefreshBackups').addEventListener('click', () => loadMaintenance());

$('#btnRevokeOthers').addEventListener('click', async () => {
  if (!window.confirm('Revoke all other panel sessions? Other signed-in browsers will be signed out.')) return;
  await withPending($('#btnRevokeOthers'), 'Revoking…', async () => {
    try {
      requireOperationOk(await api('/api/security/revoke', { method: 'POST', body: { all: true } }), 'Session revoke failed');
      toast('Revoked all other sessions');
      await loadMaintenance();
      return true;
    } catch (err) {
      if (!isAbortError(err)) toast(err.message, true);
      return false;
    }
  });
});

// ---------------------------------------------------------------- connection & PWA

function showConnectionBanner(message, updateReady) {
  $('#connectionMessage').textContent = message;
  $('#swUpdateBtn').classList.toggle('hidden', !updateReady);
  $('#connectionBanner').classList.remove('hidden');
}

function updateOfflineState() {
  const offline = navigator.onLine === false;
  $('#networkBadge').textContent = offline ? 'Offline' : 'Online';
  $('#networkBadge').dataset.state = offline ? 'offline' : 'online';
  if (offline) {
    invalidateViewRequests();
    stopAllPolling();
    markDataStale();
    showConnectionBanner('You are offline. Saved information remains visible, but panel changes are unavailable.', false);
  } else {
    if (!state.swUpdateWaiting) $('#connectionBanner').classList.add('hidden');
    renderLoadStatus();
  }
}

function serviceWorkerUpdateReady(worker) {
  state.swUpdateWaiting = worker;
  showConnectionBanner('A new panel version is ready. Apply it to refresh the interface and offline shell.', true);
}

function registerServiceWorker() {
  if (!('serviceWorker' in navigator) || window.isSecureContext === false) return;
  navigator.serviceWorker.register('sw.js').then((registration) => {
    state.swRegistration = registration;
    if (registration.waiting) serviceWorkerUpdateReady(registration.waiting);
    registration.addEventListener('updatefound', () => {
      const worker = registration.installing;
      if (!worker) return;
      worker.addEventListener('statechange', () => {
        if (worker.state === 'installed' && navigator.serviceWorker.controller) serviceWorkerUpdateReady(worker);
      });
    });
  }).catch(() => {});
}

$('#connectionDismiss').addEventListener('click', () => $('#connectionBanner').classList.add('hidden'));
const opsDismissBtn = $('#opsDismiss');
if (opsDismissBtn) opsDismissBtn.addEventListener('click', () => {
  state.opsDismissedAt = Date.now();
  const b = $('#opsBanner');
  if (b) b.classList.add('hidden');
});
$('#swUpdateBtn').addEventListener('click', () => {
  const worker = state.swUpdateWaiting;
  if (!worker) return;
  const button = $('#swUpdateBtn');
  button.disabled = true;
  button.textContent = 'Applying…';
  let reloading = false;
  const reload = () => {
    if (reloading) return;
    reloading = true;
    window.location.reload();
  };
  navigator.serviceWorker.addEventListener('controllerchange', reload, { once: true });
  worker.postMessage({ type: 'SKIP_WAITING' });
  setTimeout(reload, 1500);
});

window.addEventListener('online', () => {
  updateOfflineState();
  if (state.swRegistration && typeof state.swRegistration.update === 'function') state.swRegistration.update().catch(() => {});
  if (!state.authenticated || state.mustChangePassword || document.hidden) return;
  if (hasUnsavedChanges()) {
    showConnectionBanner('Back online. Refresh when you are ready to discard unsaved changes.', false);
    return;
  }
  if (!state.enginePending) loadCurrentView(false);
  else scheduleDashboardPolling();
});
window.addEventListener('offline', updateOfflineState);

document.addEventListener('visibilitychange', () => {
  if (document.hidden) {
    stopDashboardPolling();
    stopMonitor();
    if (state.loads.dashboard) state.loads.dashboard.stale = true;
    if (state.loads.monitor) state.loads.monitor.stale = true;
    renderLoadStatus();
    return;
  }
  if (!state.authenticated || state.mustChangePassword) return;
  if (state.view === 'dashboard') {
    if (state.enginePending) scheduleDashboardPolling();
    else loadDashboard({ quiet: true });
  } else if (state.view === 'monitor') {
    loadMonitor({ reset: false });
  }
});

window.addEventListener('resize', () => {
  if (state.view === 'monitor' && !document.hidden) drawThroughputGraph();
});

updateOfflineState();
registerServiceWorker();
boot();

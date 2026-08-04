const body = document.querySelector('#keys-body');
const keysEmpty = document.querySelector('#keys-empty');
const status = document.querySelector('#status');
const activeCount = document.querySelector('#active-count');
const createForm = document.querySelector('#create-form');
const refreshButton = document.querySelector('#refresh');
const quotaCards = document.querySelector('#quota-cards');
const quotaEmpty = document.querySelector('#quota-empty');
const quotaUpdated = document.querySelector('#quota-updated');
const usageBody = document.querySelector('#usage-body');
const usageEmpty = document.querySelector('#usage-empty');
const dialog = document.querySelector('#secret-dialog');
const secretInput = document.querySelector('#secret-value');
const secretTitle = document.querySelector('#secret-title');
const copyButton = document.querySelector('#copy-secret');
const copyStatus = document.querySelector('#copy-status');

let revealedSecret = null;
let employeeUsage = [];
let selectedPeriod = 'last_7_days';

function setStatus(message, isError = false) {
  status.textContent = message;
  status.classList.toggle('error', isError);
}

function formatDate(value) {
  if (!value) return 'Never';
  return new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' }).format(new Date(value));
}

function formatNumber(value) {
  return new Intl.NumberFormat(undefined, { notation: 'compact', maximumFractionDigits: 1 }).format(value || 0);
}

function element(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function button(label, className, action) {
  const element = document.createElement('button');
  element.type = 'button';
  element.textContent = label;
  element.className = className;
  element.addEventListener('click', action);
  return element;
}

function renderKeys(keys) {
  body.replaceChildren();
  const active = keys.filter((key) => !key.revoked_at);
  activeCount.textContent = String(active.length);
  keysEmpty.hidden = keys.length !== 0;

  for (const key of keys) {
    const row = document.createElement('tr');

    const employee = document.createElement('td');
    employee.className = 'employee';
    const name = document.createElement('strong');
    name.textContent = key.name;
    const email = document.createElement('span');
    email.textContent = key.email;
    employee.append(name, email);

    const identifier = document.createElement('td');
    const code = document.createElement('code');
    code.textContent = key.id;
    identifier.append(code);

    const created = document.createElement('td');
    created.textContent = formatDate(key.created_at);
    if (key.rotated_at) created.title = `Last rotated ${formatDate(key.rotated_at)}`;

    const state = document.createElement('td');
    const badge = document.createElement('span');
    badge.className = key.revoked_at ? 'badge revoked' : 'badge';
    badge.textContent = key.revoked_at ? 'Revoked' : 'Active';
    if (key.revoked_at) badge.title = `Revoked ${formatDate(key.revoked_at)}`;
    state.append(badge);

    const actions = document.createElement('td');
    actions.className = 'actions';
    if (!key.revoked_at) {
      actions.append(
        button('Rotate', 'secondary', () => rotateKey(key)),
        button('Revoke', 'danger', () => revokeKey(key)),
      );
    }

    row.append(employee, identifier, created, state, actions);
    body.append(row);
  }
}

function quotaTone(remaining) {
  if (remaining <= 10) return 'critical';
  if (remaining <= 25) return 'warning';
  return 'healthy';
}

function renderQuotas(payload) {
  quotaCards.replaceChildren();
  const accounts = payload.accounts || [];
  quotaEmpty.hidden = accounts.length !== 0;
  quotaUpdated.textContent = payload.fetched_at ? `Checked ${formatDate(payload.fetched_at)}` : '';

  for (const account of accounts) {
    const card = element('article', 'quota-card');
    const header = element('div', 'quota-card-header');
    const identity = element('div');
    identity.append(element('h3', '', account.label), element('span', 'account-state', account.state));
    header.append(identity);
    card.append(header);

    if (account.error) {
      card.append(element('p', 'inline-error', account.error));
    }
    if (!account.windows || account.windows.length === 0) {
      card.append(element('p', 'quota-unavailable', account.state === 'disabled' ? 'Account is disabled.' : 'No quota windows reported.'));
    }

    for (const windowData of account.windows || []) {
      const tone = quotaTone(windowData.remaining);
      const windowElement = element('div', `quota-window ${tone}`);
      const summary = element('div', 'quota-summary');
      const title = element('div');
      title.append(element('span', 'quota-label', windowData.label));
      const reset = windowData.resets_at ? `Resets ${formatDate(windowData.resets_at)}` : 'Reset time unavailable';
      title.append(element('small', '', reset));
      const remaining = element('strong', 'quota-remaining', `${Math.round(windowData.remaining)}% left`);
      summary.append(title, remaining);
      const progress = element('progress', 'quota-meter');
      progress.max = 100;
      progress.value = windowData.remaining;
      progress.setAttribute('aria-label', `${windowData.label}: ${Math.round(windowData.remaining)} percent remaining`);
      windowElement.append(summary, progress);
      card.append(windowElement);
    }
    quotaCards.append(card);
  }
}

function periodCounters(employee) {
  return employee.periods?.[selectedPeriod] || {};
}

function renderUsage() {
  usageBody.replaceChildren();
  const visible = employeeUsage.filter((employee) => (periodCounters(employee).requests || 0) > 0);
  usageEmpty.hidden = visible.length !== 0;

  for (const employee of visible) {
    const counters = periodCounters(employee);
    const row = document.createElement('tr');
    const identity = element('td', 'employee');
    identity.append(element('strong', '', employee.name), element('span', '', employee.email));

    const requests = element('td', 'metric-cell', formatNumber(counters.requests));
    const failures = element('td', counters.failures ? 'metric-cell failure-value' : 'metric-cell', formatNumber(counters.failures));
    const input = element('td', 'metric-cell', formatNumber(counters.input_tokens));
    const output = element('td', 'metric-cell', formatNumber(counters.output_tokens));
    const cache = element('td', 'metric-cell', formatNumber(counters.cache_read_tokens));

    const models = element('td', 'model-list');
    const activeModels = (employee.models || [])
      .filter((model) => (model.periods?.[selectedPeriod]?.requests || 0) > 0)
      .slice(0, 2);
    if (activeModels.length === 0) {
      models.textContent = '—';
    } else {
      for (const model of activeModels) models.append(element('span', 'model-chip', model.model));
    }
    const lastUsed = element('td', 'last-used', formatDate(employee.last_used_at));
    row.append(identity, requests, failures, input, output, cache, models, lastUsed);
    usageBody.append(row);
  }
}

async function request(path, options = {}) {
  const response = await fetch(path, {
    ...options,
    headers: options.body ? { 'Content-Type': 'application/json' } : undefined,
    cache: 'no-store',
    credentials: 'same-origin',
  });
  const payload = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(payload.error || `Request failed (${response.status})`);
  return payload;
}

async function loadDashboard(silent = false) {
  if (!silent) {
    refreshButton.disabled = true;
    setStatus('Refreshing dashboard…');
  }
  const results = await Promise.allSettled([
    request('api/keys'),
    request('api/quotas'),
    request('api/usage'),
  ]);
  const errors = [];
  if (results[0].status === 'fulfilled') renderKeys(results[0].value.keys || []);
  else errors.push(results[0].reason.message);
  if (results[1].status === 'fulfilled') renderQuotas(results[1].value);
  else errors.push(results[1].reason.message);
  if (results[2].status === 'fulfilled') {
    employeeUsage = results[2].value.employees || [];
    renderUsage();
  } else errors.push(results[2].reason.message);
  setStatus(errors.join(' · '), errors.length > 0);
  refreshButton.disabled = false;
}

function reveal(secret, employeeName, verb) {
  revealedSecret = secret;
  secretInput.value = secret;
  secretTitle.textContent = `${verb} key for ${employeeName}`;
  copyStatus.textContent = '';
  dialog.showModal();
  secretInput.select();
}

createForm.addEventListener('submit', async (event) => {
  event.preventDefault();
  const submit = createForm.querySelector('button[type="submit"]');
  submit.disabled = true;
  setStatus('Creating key…');
  try {
    const payload = await request('api/keys', {
      method: 'POST',
      body: JSON.stringify({
        name: document.querySelector('#employee-name').value,
        email: document.querySelector('#employee-email').value,
      }),
    });
    createForm.reset();
    reveal(payload.secret, payload.key.name, 'New');
    await loadDashboard(true);
  } catch (error) {
    setStatus(error.message, true);
  } finally {
    submit.disabled = false;
  }
});

async function rotateKey(key) {
  if (!window.confirm(`Rotate the key for ${key.name}? Their current key will stop working immediately.`)) return;
  setStatus(`Rotating ${key.name}…`);
  try {
    const payload = await request(`api/keys/${encodeURIComponent(key.id)}/rotate`, {
      method: 'POST',
      body: '{}',
    });
    reveal(payload.secret, payload.key.name, 'Replacement');
    await loadDashboard(true);
  } catch (error) {
    setStatus(error.message, true);
  }
}

async function revokeKey(key) {
  if (!window.confirm(`Revoke Claude-LB access for ${key.name}? This cannot be undone.`)) return;
  setStatus(`Revoking ${key.name}…`);
  try {
    await request(`api/keys/${encodeURIComponent(key.id)}`, {
      method: 'DELETE',
      body: '{}',
    });
    await loadDashboard(true);
  } catch (error) {
    setStatus(error.message, true);
  }
}

copyButton.addEventListener('click', async () => {
  if (!revealedSecret) return;
  try {
    await navigator.clipboard.writeText(revealedSecret);
    copyStatus.textContent = 'Copied. Save it in the approved password manager now.';
  } catch {
    secretInput.focus();
    secretInput.select();
    copyStatus.textContent = 'Clipboard access was blocked. The key is selected for manual copy.';
  }
});

dialog.addEventListener('close', () => {
  secretInput.value = '';
  revealedSecret = null;
  copyStatus.textContent = '';
});

for (const periodButton of document.querySelectorAll('.period-button')) {
  periodButton.addEventListener('click', () => {
    selectedPeriod = periodButton.dataset.period;
    for (const candidate of document.querySelectorAll('.period-button')) {
      candidate.classList.toggle('active', candidate === periodButton);
    }
    renderUsage();
  });
}

refreshButton.addEventListener('click', () => loadDashboard());
loadDashboard();
window.setInterval(() => loadDashboard(true), 60_000);

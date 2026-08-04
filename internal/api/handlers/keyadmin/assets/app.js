const body = document.querySelector('#keys-body');
const emptyState = document.querySelector('#empty-state');
const status = document.querySelector('#status');
const activeCount = document.querySelector('#active-count');
const createForm = document.querySelector('#create-form');
const refreshButton = document.querySelector('#refresh');
const dialog = document.querySelector('#secret-dialog');
const secretInput = document.querySelector('#secret-value');
const secretTitle = document.querySelector('#secret-title');
const copyButton = document.querySelector('#copy-secret');
const copyStatus = document.querySelector('#copy-status');

let revealedSecret = null;

function setStatus(message, isError = false) {
  status.textContent = message;
  status.classList.toggle('error', isError);
}

function formatDate(value) {
  if (!value) return '—';
  return new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' }).format(new Date(value));
}

function button(label, className, action) {
  const element = document.createElement('button');
  element.type = 'button';
  element.textContent = label;
  element.className = className;
  element.addEventListener('click', action);
  return element;
}

function render(keys) {
  body.replaceChildren();
  const active = keys.filter((key) => !key.revoked_at);
  activeCount.textContent = String(active.length);
  emptyState.hidden = keys.length !== 0;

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

async function loadKeys() {
  refreshButton.disabled = true;
  setStatus('Loading…');
  try {
    const payload = await request('api/keys');
    render(payload.keys || []);
    setStatus('');
  } catch (error) {
    setStatus(error.message, true);
  } finally {
    refreshButton.disabled = false;
  }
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
    await loadKeys();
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
    await loadKeys();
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
    await loadKeys();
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

refreshButton.addEventListener('click', loadKeys);
loadKeys();

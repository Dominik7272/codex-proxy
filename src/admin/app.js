'use strict';
const $ = id => document.getElementById(id);
const modal = $('modal');
let latest = null, draft = null, base = [], connecting = null;
let signedIn = false, revision = 0, pending = false, perform = null;

async function api(path, method = 'GET', body) {
  const response = await fetch('/api/' + path, { method, credentials: 'same-origin', headers: {
    'X-CodexProxy-Admin': '1', ...(body === undefined ? {} : { 'Content-Type': 'application/json' })
  }, body: body === undefined ? undefined : JSON.stringify(body) });
  if (!response.ok) {
    const data = await response.json().catch(() => null);
    if (response.status === 401 && signedIn) signedOut();
    throw Object.assign(new Error(data?.error || `Request failed (${response.status})`), { status: response.status });
  }
  if (response.status !== 204) return response.json().catch(() => null);
}
function el(tag, text = '', cls = '') {
  const n = document.createElement(tag); n.textContent = text; n.className = cls; return n;
}
function button(text, fn, label = text) {
  const b = el('button', text); b.type = 'button'; b.setAttribute('aria-label', label); b.onclick = fn; return b;
}
function status(text = '', error = false) {
  $('status').textContent = text; $('status').classList.toggle('status-error', error);
}
function empty(tbody, columns, text) {
  const td = el('td', text, 'empty'); td.colSpan = columns; tbody.append(el('tr')); tbody.lastChild.append(td);
}
function quota(account, window, interval) {
  const v = account.quota?.windows.find(q => q.label === window);
  const td = el('td', '', 'quota');
  if (!v) { td.textContent = 'Not reported'; return td; }
  const remaining = Math.min(100, Math.max(0, 100 - v.used_percent));
  td.append(el('span', `${Number(remaining.toFixed(2))}%`));
  const bar = el('progress', '', remaining <= 20 ? 'high' : ''); bar.max = 100; bar.value = remaining;
  bar.setAttribute('aria-label', `${window} quota remaining`); td.append(bar);
  const reset = v.reset_at ? new Date(v.reset_at * 1000).toLocaleString([], {month:'short',day:'numeric',hour:'numeric',minute:'2-digit'}) : '';
  const stale = interval && Date.now() / 1000 - account.quota.observed_at > interval * 2;
  if (reset || stale) td.append(el('small', [reset && `Resets ${reset}`, stale && 'Stale'].filter(Boolean).join(' · ')));
  return td;
}
function renderAccounts() {
  const editing = draft !== null;
  const rows = draft ?? latest?.accounts ?? [];
  $('edit-accounts').hidden = editing;
  for (const id of ['add', 'cancel-accounts', 'save-accounts']) $(id).hidden = !editing;
  $('save-accounts').disabled = !editing || (rows.length === base.length && rows.every((a, i) => a.id === base[i]));
  $('account-hint').textContent = editing ? 'Nothing changes until you save.' : 'Requests use the first available account in this order.';
  $('accounts').replaceChildren();
  rows.forEach((a,i) => {
    const row = el('tr'), priority = el('td'), controls = el('div', '', 'priority');
    controls.append(el('span', `#${i+1}`, 'rank'));
    if (editing) {
      for (const [offset, sign, direction] of [[-1,'↑','up'],[1,'↓','down']]) {
        const b = button(sign, () => {
          if (pending) return;
          [draft[i], draft[i + offset]] = [draft[i + offset], draft[i]];
          renderAccounts();
          const moved = $('accounts').rows[i + offset].querySelectorAll('button');
          (moved[offset < 0 ? 0 : 1].disabled ? moved[offset < 0 ? 1 : 0] : moved[offset < 0 ? 0 : 1]).focus();
        }, `Move ${a.name} ${direction}`);
        b.disabled = i + offset < 0 || i + offset >= rows.length; controls.append(b);
      }
    }
    priority.append(controls);
    const state = el('td'); state.append(el('span', ({ready:'Ready',cooling:'Cooling down',quota_held:'Limit reached'})[a.state] || a.state || 'Pending add', 'badge ' + (a.state || '')));
    if (a.poll?.[1] === false) state.append(el('small', ' Last poll failed', 'subtle'));
    if (editing) {
      const remove = button('Remove', () => {
        if (pending) return;
        discardConnection(a.connection); draft.splice(i, 1); renderAccounts();
        const next = $('accounts').rows[Math.min(i, draft.length - 1)]?.querySelector('.remove-account');
        (next || $('add')).focus();
      }, `Remove ${a.name}`);
      remove.className = 'remove-account'; state.append(remove);
    }
    const interval = latest?.poll_interval;
    row.append(priority, el('td', a.name, 'account'), el('td', a.quota?.plan_type || 'Not reported'), quota(a,'5h',interval), quota(a,'7d',interval), state);
    $('accounts').append(row);
  });
  if (!rows.length) empty($('accounts'), 6, 'No Codex accounts.');
}
function render(data) {
  latest = data;
  renderAccounts();
  $('keys').replaceChildren();
  data.keys.forEach(key => {
    const row = el('tr'), actions = el('td','','right');
    if (key.managed) actions.append(button('Revoke', () => {
      openDialog('Revoke API key', 'Revoke key', null, async () => {
        await api(`keys/${encodeURIComponent(key.id)}`, 'DELETE'); await refresh(); status('API key revoked.');
      });
      $('fields').append(el('p', `Clients using ${key.name} will lose access immediately.`));
    }, `Revoke ${key.name}`));
    row.append(el('td', key.name, 'account'), el('td', key.pool_only ? 'Codex only' : 'Standard'), el('td', key.managed ? 'Managed' : 'Config'), actions); $('keys').append(row);
  });
  if (!data.keys.length) empty($('keys'), 4, 'No API keys yet.');
}
async function refresh(){ const id = ++revision; const data = await api('state'); if (id === revision) render(data); }
const priceFields = ['input', 'cached_input', 'output'];
let activeView = 'overview', modelsRevision = 0;
function setMenu(open) {
  $('nav-links').hidden = !open;
  $('menu-toggle').setAttribute('aria-expanded', String(open));
}
async function loadModels() {
  const id = ++modelsRevision;
  const data = await api('model-prices');
  if (id !== modelsRevision || activeView !== 'models' || !signedIn) return;
  const tbody = $('models');
  tbody.replaceChildren();
  for (const model of data.models) {
    const row = el('tr');
    const actions = el('td', '', 'right');
    const cells = priceFields.map(field => el('td', model.price?.[field] == null ? 'Not set' : `$${model.price[field]}`, 'model-price'));
    actions.append(button('Edit price', () => {
      openDialog(`Edit price: ${model.id}`, 'Save price', 'price-fields', async () => {
        const price = Object.fromEntries(priceFields.map(field => {
          const input = $(`price-${field}`);
          return [field, input.value === '' ? null : input.valueAsNumber];
        }));
        await api('model-prices', 'PUT', { id: model.id, price });
        await loadModels().catch(err => status(`Price saved, but the list could not reload: ${err.message}`, true));
        if (signedIn && $('status').textContent === '') status('Price saved.');
      });
      status();
      for (const field of priceFields) $(`price-${field}`).value = model.price?.[field] ?? '';
    }, `Edit price for ${model.id}`));
    row.append(el('td', model.id, 'account'), ...cells, actions);
    tbody.append(row);
  }
  if (!data.models.length) empty(tbody, 5, 'No models available.');
}
function showView(view, focus = false) {
  activeView = view;
  modelsRevision++;
  setMenu(false);
  for (const node of $('nav-links').querySelectorAll('[data-view]')) {
    const selected = node.dataset.view === view;
    $(node.dataset.view + '-view').hidden = !selected;
    if (selected) node.setAttribute('aria-current', 'page');
    else node.removeAttribute('aria-current');
  }
  if (focus) $(`${view}-view`).querySelector('h1').focus();
  if (view === 'models') {
    $('models').replaceChildren();
    empty($('models'), 5, 'Loading models…');
    loadModels().catch(err => {
      if (!signedIn || activeView !== 'models') return;
      $('models').replaceChildren();
      empty($('models'), 5, err.message);
    });
  }
}
$('menu-toggle').onclick = () => setMenu($('nav-links').hidden);
$('nav-links').onclick = e => {
  const view = e.target.closest('[data-view]')?.dataset.view;
  if (view) { status(); showView(view, true); }
};
document.addEventListener('click', e => { if (!e.target.closest('#navigation')) setMenu(false); });
document.addEventListener('keydown', e => {
  if (e.key === 'Escape' && !$('nav-links').hidden) { setMenu(false); $('menu-toggle').focus(); }
});
function showDashboard() {
  signedIn = true; $('sign-in-view').hidden = true; $('dashboard').hidden = false;
  $('lock').hidden = false; $('navigation').hidden = false; status();
}
function signedOut() {
  signedIn = false; revision++; draft = null; base = []; latest = null; if (modal.open) modal.close();
  $('dashboard').hidden = true; $('lock').hidden = true; $('navigation').hidden = true; $('sign-in-view').hidden = false;
  showView('overview');
  $('accounts').replaceChildren(); $('keys').replaceChildren(); $('models').replaceChildren(); $('email').focus();
}
$('login').addEventListener('submit', async e => {
  e.preventDefault(); if(pending) return; pending = true;
  const button = $('login').querySelector('button'); button.disabled = true;
  try { await api('login', 'POST', { email: $('email').value, password: $('password').value }); await refresh(); showDashboard(); }
  catch(err) { status(err.message, true); }
  finally { $('password').value = ''; button.disabled = false; pending = false; }
});
$('lock').onclick = async () => {
  if(pending) return; pending = true;
  try { await api('logout', 'POST'); signedOut(); status(); }
  catch(err) { status(err.message, true); }
  finally { pending = false; }
};
pending = true;
refresh().then(showDashboard).catch(err => { if (err.status !== 401) status(err.message, true); }).finally(() => { pending = false; });
function openDialog(title, action, template, fn) {
  $('dialog-title').textContent = title; $('submit').textContent = action; $('submit').hidden = false;
  $('cancel').textContent = 'Cancel'; $('fields').replaceChildren(); $('dialog-error').textContent = '';
  if (template) $('fields').append($(template).content.cloneNode(true));
  perform = fn; modal.showModal(); $('fields').querySelector('input')?.focus();
}
$('x').onclick = $('cancel').onclick = () => modal.close();
modal.addEventListener('close', () => { stopConnection(); $('fields').replaceChildren(); perform = null; });
$('action').addEventListener('submit', async e => {
  e.preventDefault(); if (!perform || pending) return; pending = true; $('submit').disabled = true; $('dialog-error').textContent = '';
  try { if (await perform() !== false) modal.close(); }
  catch(err) { $('dialog-error').textContent = err.message; }
  finally { pending = false; $('submit').disabled = false; }
});
$('edit-accounts').onclick = () => {
  if (pending || !latest) return;
  draft = [...latest.accounts]; base = draft.map(a => a.id); renderAccounts(); $('add').focus(); status();
};
$('cancel-accounts').onclick = () => {
  if (pending) return;
  for (const row of draft ?? []) discardConnection(row.connection);
  draft = null; base = []; renderAccounts(); $('edit-accounts').focus(); status();
};
$('save-accounts').onclick = async () => {
  if (pending || !draft) return;
  pending = true;
  $('save-accounts').disabled = true;
  $('cancel-accounts').disabled = true;
  try {
    await api('accounts', 'PUT', { base, accounts: draft.map(a => a.id ?? (a.connection ? {name: a.name, connection: a.connection} : {name: a.name, auth: a.auth})) });
    draft = null; base = []; latest = null; renderAccounts();
    status('Account changes saved.');
    await refresh(); $('edit-accounts').focus();
  } catch (e) { status(e.message, true); }
  finally { pending = false; $('cancel-accounts').disabled = false; renderAccounts(); }
};
function connectionPath(id) { return 'device-login/' + encodeURIComponent(id); }
function discardConnection(id) { if (id && signedIn) api(connectionPath(id), 'DELETE').catch(() => {}); }
function stopConnection() {
  const attempt = connecting;
  connecting = null;
  if (!attempt) return;
  clearTimeout(attempt.timer);
  if (!attempt.staged) discardConnection(attempt.id);
}
function connectionError(attempt, err) {
  if (connecting !== attempt || !modal.open) return;
  stopConnection();
  $('device-instructions').hidden = true;
  $('connect-chatgpt').disabled = false;
  $('dialog-error').textContent = err.message;
}
function pollConnection(attempt, delay) {
  attempt.timer = setTimeout(async () => {
    if (connecting !== attempt || !modal.open) return;
    try {
      const state = await api(connectionPath(attempt.id), 'POST');
      if (connecting !== attempt || !modal.open) return;
      if (!state.ready) return pollConnection(attempt, state.poll_ms);
      attempt.ready = true;
      $('device-status').textContent = 'Connected. Add it to the draft to continue.';
      $('device-link').hidden = true;
      $('submit').hidden = false;
      $('submit').focus();
    } catch (err) { connectionError(attempt, err); }
  }, delay);
}
async function connectAccount() {
  if (connecting || !$('account-name').reportValidity()) return;
  const attempt = {};
  connecting = attempt;
  $('connect-chatgpt').disabled = true;
  $('dialog-error').textContent = '';
  try {
    const data = await api('device-login', 'POST');
    attempt.id = data.id;
    if (connecting !== attempt || !modal.open) return discardConnection(attempt.id);
    $('file-import').open = false;
    $('device-link').href = data.url;
    $('device-link').hidden = false;
    $('device-code').textContent = data.code;
    $('device-status').textContent = 'Waiting for approval…';
    $('device-instructions').hidden = false;
    $('device-link').focus();
    pollConnection(attempt, data.poll_ms);
  } catch (err) { connectionError(attempt, err); }
}
$('add').onclick = () => {
  openDialog('Add Codex account', 'Add to draft', 'add-fields', async () => {
    const name = $('account-name').value.trim();
    if (!name) throw new Error('Enter an account name.');
    if (connecting?.ready) {
      draft.push({name, connection: connecting.id});
      connecting.staged = true;
      renderAccounts();
      return;
    }
    const file = $('auth-file').files[0]; if (!file || file.size > 60000) throw new Error('Choose an auth.json under 60 KB.');
    let auth; try { auth = JSON.parse(await file.text()); } catch { throw new Error('Invalid JSON file.'); }
    if (!auth?.tokens?.access_token || !auth.tokens.refresh_token || !auth.tokens.id_token) throw new Error('Use an auth.json from a Codex subscription login.');
    draft.push({name, auth}); renderAccounts();
  });
  $('submit').hidden = true;
  $('connect-chatgpt').onclick = connectAccount;
  $('file-import').ontoggle = () => { if ($('file-import')) $('submit').hidden = !$('file-import').open && !connecting?.ready; };
};
$('create').onclick = () => openDialog('Create API key', 'Create key', 'key-fields', async () => {
  const data = await api('keys','POST',{ name: $('key-name').value, pool_only: $('pool-only').checked });
  perform = null;
  $('dialog-title').textContent = 'API key created'; $('submit').hidden = true; $('cancel').textContent = 'Done';
  const secret = el('input', '', 'secret'); secret.readOnly = true; secret.value = data.secret; secret.setAttribute('aria-label','New API key');
  secret.onclick = () => secret.select(); $('fields').replaceChildren(el('p','Copy this key now. It won’t be shown again.'), secret); secret.focus(); secret.select();
  await refresh().catch(err => status(err.message, true)); return false;
});
setInterval(() => { if (signedIn && !draft && !pending && !modal.open && !document.hidden && !document.activeElement?.closest('tbody')) refresh().catch(e => status(e.message, true)); }, 15000);

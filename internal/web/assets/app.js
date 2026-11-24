const $ = id => document.getElementById(id);
let csrf = '', projects = [], tab = 'secrets', revealTimer, revision = 0;
let panel = null, reviewedImport = null, filename = '';
const selected = () => ({project: $('project').value, env: $('environment').value});
const list = text => text.split(',').map(x => x.trim()).filter(Boolean);
const date = text => text ? new Date(text).toLocaleString() : '—';
function message(text, error = false) { $('message').textContent = text; $('message').classList.toggle('error', error); }
async function api(path, method = 'GET', body) {
  const options = {method, credentials: 'same-origin', cache: 'no-store', headers: {}};
  if (method !== 'GET') {
    options.headers = {'Content-Type': 'application/json', 'X-CSRF-Token': csrf};
    options.body = JSON.stringify(body);
  }
  const response = await fetch('/api/' + path, options);
  const result = await response.json();
  if (!response.ok) throw new Error(result.error || 'Request failed');
  return result;
}
function run(fn) {
  return async event => {
    if (event) event.preventDefault();
    const button = event?.submitter || (event?.currentTarget?.tagName === 'BUTTON' ? event.currentTarget : null);
    if (button) button.disabled = true;
    message('Working… Approve any authentication sheet on your Mac.');
    try { await fn(event); } catch (error) { message(error.message, true); }
    finally {
      if (button) button.disabled = button === $('import-apply') && (!reviewedImport || $('import-form').elements.dry_run.checked);
    }
  };
}
function node(tag, text, className) {
  const el = document.createElement(tag);
  if (text !== undefined) el.textContent = text;
  if (className) el.className = className;
  return el;
}
function action(label, fn) {
  const el = node('button', label); el.type = 'button'; el.addEventListener('click', run(fn)); return el;
}
function hide() {
  revision++; clearTimeout(revealTimer); panel = null;
  $('revealed').textContent = ''; $('reveal-panel').hidden = true;
}
function show(text, title, options = {}) {
  hide(); panel = {...options, text};
  $('reveal-title').textContent = title; $('revealed').textContent = text;
  $('reveal-panel').hidden = false; $('panel-copy').hidden = !options.copy;
  $('download').hidden = !options.download;
  revealTimer = setTimeout(hide, 30000);
  $('revealed').focus();
}
function invalidateImport() {
  reviewedImport = null; $('import-apply').disabled = true; $('import-plan').textContent = ''; $('import-plan').hidden = true;
}
function navigate() { hide(); invalidateImport(); $('secret-form').elements.value.value = ''; }
function setOptions(el, values, preferred) {
  el.replaceChildren(...values.map(name => { const option = node('option', name); option.value = name; return option; }));
  if (values.includes(preferred)) el.value = preferred;
}
function environments(preferred) {
  const project = projects.find(p => p.name === $('project').value);
  setOptions($('environment'), project?.environments.map(e => e.name) || [], preferred);
}
function renderProjects() {
  $('project-list').replaceChildren(...projects.map(p => {
    const card = node('div', undefined, 'project-card');
    card.append(node('strong', `${p.name} · ${p.secret_count} secrets`), node('p', `Created ${date(p.created_at)}`));
    for (const env of p.environments) {
      card.append(action(`${env.name} · ${env.secret_count} secrets`, async () => {
        navigate(); $('project').value = p.name; environments(env.name); await switchTab('secrets');
      }), node('p', `Environment created ${date(env.created_at)}`));
    }
    return card;
  }));
}
function renderStatus(status) {
  const rows = [
    ['Database', status.db_path],
    ['Saved context', `${status.saved_context.project || '—'}/${status.saved_context.env || '—'}`],
    ['Initial / saved selection', status.selection_error || `${status.selection.project}/${status.selection.env}`],
    ['Master key', status.master_key_present ? 'Present in Keychain' : 'Created on first add, or initialize below'],
    ['Authentication', status.auth.Available ? `${status.auth.Biometry || 'Account password'} (password fallback)` : status.auth.Detail || 'Unavailable'],
    ['Total active secrets', status.secret_count]
  ];
  $('status-list').replaceChildren(...rows.flatMap(([key, value]) => [node('dt', key), node('dd', String(value))]));
  $('context-info').textContent = `Saved: ${status.saved_context.project || '—'}/${status.saved_context.env || '—'}`;
}
async function refresh(preferred) {
  const [ps, status] = await Promise.all([api('projects'), api('status')]);
  projects = ps; const context = preferred || selected();
  const initial = status.selection;
  setOptions($('project'), projects.map(p => p.name), context.project || initial.project);
  environments(context.env || initial.env); renderProjects(); renderStatus(status);
  await loadTab();
}
async function secrets() {
  if (!selected().project || !selected().env) { $('secret-list').replaceChildren(); return; }
  const query = new URLSearchParams({...selected(), removed: $('removed').checked});
  const rows = await api('secrets?' + query);
  $('select-all').checked = false;
  $('secret-list').replaceChildren(...rows.map(secret => {
    const tr = node('tr'), select = node('td'), actions = node('td', undefined, 'actions');
    if (!secret.removed_at) {
      const check = document.createElement('input'); check.type = 'checkbox'; check.value = secret.name;
      check.setAttribute('aria-label', `Select ${secret.name}`); select.append(check);
      actions.append(
        action('Reveal', async () => {
          hide(); const stamp = revision, context = selected();
          const vals = await api('reveal', 'POST', {...context, names: [secret.name]});
          if (stamp === revision) show(vals[secret.name], secret.name, {copy: () => api('copy', 'POST', {...context, name: secret.name, clear_after: $('clear-after').value})});
          message('Value revealed for 30 seconds.');
        }),
        action('Copy on Mac', async () => {
          await api('copy', 'POST', {...selected(), name: secret.name, clear_after: $('clear-after').value});
          message(`Copied on Mac; clear delay ${$('clear-after').value}.`);
        }),
        action('Update', () => {
          hide(); const form = $('secret-form'); form.elements.operation.value = 'update'; form.elements.name.value = secret.name;
          form.elements.value.value = ''; form.elements.generate.checked = false; $('secret-editor').open = true;
          form.elements.value.focus(); message('Enter a replacement value, then save.');
        }),
        action('Rename', () => { hide(); $('rename-form').elements.name.value = secret.name; $('rename-form').elements.new_name.focus(); message('Enter the new name, then rename.'); }),
        action('Remove', async () => {
          if (!confirm(`Remove ${secret.name}? The stored value will be wiped.`)) { message('Removal canceled.'); return; }
          hide(); await api('secrets/remove', 'POST', {...selected(), names: [secret.name]}); await refresh(); message('Secret removed.');
        })
      );
    }
    tr.append(select, node('td', secret.name, 'name'), node('td', secret.hint ? secret.hint + '…' : '—'), node('td', date(secret.created_at)), node('td', date(secret.updated_at)), node('td', date(secret.removed_at)), actions);
    return tr;
  }));
  if (!rows.length) { const tr = node('tr'); const td = node('td', 'No secrets in this environment. Add one below.'); td.colSpan = 7; tr.append(td); $('secret-list').append(tr); }
}
async function history() {
  const form = $('history-form'), data = new FormData(form);
  const query = {project: String(data.get('project')), env: String(data.get('env')), secret: String(data.get('secret')), action: String(data.get('action')), limit: String(data.get('limit')), all: form.elements.all.checked};
  if (!query.all) { query.project ||= selected().project; query.env ||= selected().env; }
  const rows = await api('history?' + new URLSearchParams(query));
  $('history-list').replaceChildren(...rows.map(e => {
    const tr = node('tr'); tr.append(...[date(e.at), e.action, `${e.project}/${e.env}`, e.secret || '—', e.detail || '—'].map(x => node('td', x))); return tr;
  }));
}
async function loadTab() { if (tab === 'secrets') await secrets(); if (tab === 'history') await history(); }
async function switchTab(next) {
  navigate(); tab = next;
  for (const el of document.querySelectorAll('nav button')) { if (el.dataset.tab === tab) el.setAttribute('aria-current', 'page'); else el.removeAttribute('aria-current'); }
  for (const id of ['secrets', 'bulk', 'projects', 'history', 'generate', 'status']) $(id).hidden = id !== tab;
  await loadTab(); message('');
}
for (const el of document.querySelectorAll('nav button')) el.addEventListener('click', run(() => switchTab(el.dataset.tab)));
$('project').addEventListener('change', run(async () => { navigate(); environments(); await loadTab(); message('Selection changed.'); }));
$('environment').addEventListener('change', run(async () => { navigate(); await loadTab(); message('Selection changed.'); }));
$('refresh').addEventListener('click', run(async () => { navigate(); await refresh(); message('Refreshed.'); }));
$('removed').addEventListener('change', run(async () => { hide(); await secrets(); message(''); }));
$('use').addEventListener('click', run(async () => { await api('context', 'POST', selected()); await refresh(); message('Saved default context.'); }));
$('hide').addEventListener('click', hide);
window.addEventListener('pagehide', hide);
window.addEventListener('popstate', hide);
document.addEventListener('visibilitychange', () => { if (document.hidden) hide(); });
$('panel-copy').addEventListener('click', run(async () => { if (panel?.copy) { await panel.copy(); message('Copied on Mac with the configured clear delay.'); } }));
$('browser-copy').addEventListener('click', run(async () => {
  if (!panel) return;
  if (!navigator.clipboard) throw new Error('Browser clipboard is unavailable; use Copy on Mac.');
  await navigator.clipboard.writeText(panel.text); message('Copied to browser clipboard. This copy is not auto-cleared.');
}));
$('download').addEventListener('click', () => {
  if (!panel?.download) return;
  const url = URL.createObjectURL(new Blob([panel.text], {type: 'text/plain;charset=utf-8'}));
  const a = document.createElement('a'); a.href = url; a.download = panel.download; a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000); message('Downloaded plaintext.');
});
$('select-all').addEventListener('change', () => { for (const el of $('secret-list').querySelectorAll('input[type=checkbox]')) el.checked = $('select-all').checked; });
$('remove-selected').addEventListener('click', run(async () => {
  const names = [...$('secret-list').querySelectorAll('input:checked')].map(el => el.value);
  if (!names.length) throw new Error('Select at least one active secret.');
  if (!confirm(`Remove ${names.length} selected secrets? One Mac authentication prompt will authorize the removal.`)) { message('Removal canceled.'); return; }
  hide(); await api('secrets/remove', 'POST', {...selected(), names}); await refresh(); message('Selected secrets removed.');
}));
$('secret-form').addEventListener('submit', run(async () => {
  const form = $('secret-form'), data = Object.fromEntries(new FormData(form));
  const operation = data.operation; delete data.operation;
  data.length = Number(data.length); data.generate = form.elements.generate.checked; data.no_hint = form.elements.no_hint.checked;
  hide(); await api(operation === 'set' ? 'secrets/set' : 'secrets', operation === 'update' ? 'PUT' : 'POST', {...selected(), ...data});
  form.elements.value.value = ''; await refresh(); message('Secret saved.');
}));
$('rename-form').addEventListener('submit', run(async () => {
  hide(); await api('secrets/rename', 'POST', {...selected(), ...Object.fromEntries(new FormData($('rename-form')))}); $('rename-form').reset(); await refresh(); message('Secret renamed.');
}));
$('export-form').addEventListener('submit', run(async () => {
  hide(); const stamp = revision, form = $('export-form');
  const req = {...selected(), ...Object.fromEntries(new FormData(form))};
  req.names = list(req.names); req.lowercase = form.elements.lowercase.checked; req.tf = form.elements.tf.checked;
  const result = await api('export', 'POST', req);
  const downloads = {dotenv: '.env', json: 'secrets.json', shell: 'secrets.sh', tfvars: 'secrets.auto.tfvars', 'tfvars-json': 'secrets.tfvars.json'};
  if (stamp === revision) show(result.text, `Export · ${req.format}`, {download: downloads[req.format], copy: () => api('export', 'POST', {...req, clipboard: true, clear_after: $('clear-after').value})});
  message(result.warnings.join('; ') || 'Export revealed for 30 seconds.');
}));
function importRequest() {
  const form = $('import-form'), data = Object.fromEntries(new FormData(form));
  const existing = data.existing; delete data.existing;
  return {...selected(), ...data, filename, overwrite: existing === 'overwrite', skip_existing: existing === 'skip', expand: form.elements.expand.checked, skip_invalid: form.elements.skip_invalid.checked, no_hint: form.elements.no_hint.checked, dry_run: true};
}
$('import-form').addEventListener('input', invalidateImport);
$('import-form').addEventListener('change', invalidateImport);
$('import-file').addEventListener('change', run(async () => {
  invalidateImport(); const file = $('import-file').files[0]; filename = file?.name || '';
  if (file) { if (file.size > 5 * 1024 * 1024) throw new Error('Import file is too large (5 MiB request limit).'); $('import-form').elements.text.value = await file.text(); }
  message('File loaded. Preview the plan before applying.');
}));
$('import-form').addEventListener('submit', run(async () => {
  hide(); const req = importRequest(), result = await api('import', 'POST', req);
  if (JSON.stringify(req) !== JSON.stringify(importRequest())) throw new Error('Input changed. Preview a fresh plan.');
  reviewedImport = req; $('import-plan').textContent = JSON.stringify(result, null, 2); $('import-plan').hidden = false;
  $('import-apply').disabled = $('import-form').elements.dry_run.checked;
  message('Dry-run plan ready. Review it before applying.');
}));
$('import-apply').addEventListener('click', run(async () => {
  if (!reviewedImport || JSON.stringify(reviewedImport) !== JSON.stringify(importRequest()) || $('import-form').elements.dry_run.checked) throw new Error('Preview a fresh plan before applying.');
  const result = await api('import', 'POST', {...reviewedImport, dry_run: false});
  invalidateImport(); $('import-form').elements.text.value = ''; $('import-file').value = ''; filename = '';
  await refresh(); message(`Imported ${result.added.length} new, updated ${result.updated.length}, skipped ${result.skipped.length}. ${result.warnings.join('; ')}`);
}));
$('project-form').addEventListener('submit', run(async () => {
  const form = $('project-form'), req = Object.fromEntries(new FormData(form)); req.environments = list(req.environments);
  await api('projects', 'POST', req); form.reset(); await refresh({project: req.name, env: req.environments[0] || 'default'}); message('Project created.');
}));
$('env-form').addEventListener('submit', run(async () => {
  const form = $('env-form'), name = form.elements.name.value;
  await api('environments', 'POST', {project: selected().project, name}); form.reset(); await refresh({...selected(), env: name}); message('Environment created.');
}));
$('remove-env').addEventListener('click', run(async () => {
  const context = selected(); if (!confirm(`Remove environment ${context.project}/${context.env}?`)) { message('Removal canceled.'); return; }
  navigate(); await api('environments', 'DELETE', {...context, force: $('force').checked}); await refresh(); message('Environment removed.');
}));
$('remove-project').addEventListener('click', run(async () => {
  const name = selected().project; if (!confirm(`Remove project ${name} and all its environments?`)) { message('Removal canceled.'); return; }
  navigate(); await api('projects', 'DELETE', {name, force: $('force').checked}); await refresh(); message('Project removed.');
}));
$('history-form').addEventListener('submit', run(async () => { await history(); message('History loaded.'); }));
$('generate-form').addEventListener('submit', run(async () => {
  hide(); const stamp = revision, req = Object.fromEntries(new FormData($('generate-form'))); req.length = Number(req.length);
  const result = await api('generate', 'POST', req); if (stamp === revision) show(result.value, 'Generated value'); message('Generated without storing.');
}));
$('initialize').addEventListener('click', run(async () => { await api('init', 'POST', {}); await refresh(); message('Master key ready.'); }));
run(async () => { const session = await api('session'); csrf = session.csrf_token; $('clear-after').value = session.clear_after; await refresh(); message(''); })();

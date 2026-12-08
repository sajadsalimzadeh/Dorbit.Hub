let session;
let currentUsers = [];
let editingUser = null;
let credentialUser = null;
const el = id => document.getElementById(id);
const say = text => el('message').textContent = text;
function icon(name) {
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.classList.add('icon'); svg.setAttribute('aria-hidden', 'true');
  const use = document.createElementNS(svg.namespaceURI, 'use');
  use.setAttribute('href', '#icon-' + name); svg.append(use); return svg;
}
function actionButton(name, label, style, action) {
  const button = document.createElement('button'); button.type = 'button';
  button.className = 'icon-button ' + style; button.title = label; button.setAttribute('aria-label', label);
  button.append(icon(name));
  button.onclick = async () => { say(''); button.disabled = true; try { await action(); } catch (e) { say(e.message); } finally { button.disabled = false; } };
  return button;
}
async function api(path, body, method = body === undefined ? 'GET' : 'POST') {
  const response = await fetch('/api/' + path, { method, headers: { 'Content-Type': 'application/json', 'X-CSRF': session?.csrf || '' }, body: body === undefined ? undefined : JSON.stringify(body) });
  if (!response.ok) { let detail; try { detail = (await response.json()).error; } catch {} throw new Error(detail || `Request failed (${response.status})`); }
  const text = await response.text(); return text ? JSON.parse(text) : null;
}
async function load() {
  try { session = await api('session'); } catch { session = null; }
  el('login').hidden = !!session; el('logout').hidden = !session; el('change').hidden = !session;
  el('password').hidden = !session?.mustChangePassword; el('cancelPassword').hidden = !!session?.mustChangePassword;
  el('dashboard').hidden = !session || session.mustChangePassword;
  clearCredentials();
  closeEditor(); el('passwordForm').reset();
  if (session && !session.mustChangePassword) await refresh();
}
function closeEditor() { el('userEditor').hidden = true; el('userForm').reset(); editingUser = null; }
function openEditor(user = null) {
  const f = el('userForm'); f.reset(); editingUser = user;
  el('userFormTitle').textContent = user ? 'Edit user' : 'Add user';
  el('userSubmitText').textContent = user ? 'Save changes' : 'Add user';
  f.elements.name.value = user?.name || ''; f.elements.name.readOnly = !!user;
  f.elements.maxTunnels.value = user?.maxTunnels ?? 1; f.elements.enabled.checked = user?.enabled ?? true;
  f.elements.enabled.disabled = !!user?.admin;
  el('userFormHint').textContent = user?.admin ? 'Admin access stays enabled. Use Change password in the header to change your password.' : user ? 'Saving changes disconnects active tunnels. Use Reset password in the user list to generate a new password.' : 'A random password will be generated automatically after adding this user.';
  el('userEditor').hidden = false; el('userEditor').scrollIntoView({ behavior: 'smooth', block: 'center' });
  (user ? f.elements.maxTunnels : f.elements.name).focus({ preventScroll: true });
}
async function refresh() {
  const [users, tunnels] = await Promise.all([api('users'), api('tunnels')]);
  currentUsers = users; el('users').replaceChildren();
  for (const user of users) {
    const row = document.createElement('tr');
    for (const value of [user.name, user.maxTunnels, user.activeTunnels]) { const td = document.createElement('td'); td.textContent = value; row.append(td); }
    if (user.admin) { const badge = document.createElement('span'); badge.className = 'admin-badge'; badge.textContent = 'ADMIN'; row.firstChild.append(badge); }
    const statusCell = document.createElement('td'); const status = document.createElement('span');
    status.className = 'status' + (user.enabled ? '' : ' off'); status.textContent = user.enabled ? 'Enabled' : 'Disabled'; statusCell.append(status); row.append(statusCell);
    const td = document.createElement('td'); td.className = 'operations'; const actions = document.createElement('div'); actions.className = 'row-actions';
    actions.append(actionButton('edit', 'Edit ' + user.name, 'secondary', () => openEditor(user)));
    if (!user.admin) actions.append(actionButton('key', 'Reset password for ' + user.name, 'secondary', async () => {
      if (!confirm(`Reset the password for “${user.name}”? Their current password will stop working and active tunnels will be disconnected.`)) return;
      const result = await api('users/' + encodeURIComponent(user.name) + '/reset-password', {});
      showCredentials(result, 'Password reset');
      await refresh();
    }));
    if (!user.admin) actions.append(actionButton('delete', 'Delete ' + user.name, 'danger', async () => {
      if (!confirm(`Delete user “${user.name}”? Their active tunnels will be disconnected. This cannot be undone.`)) return;
      await api('users/' + encodeURIComponent(user.name), undefined, 'DELETE');
      if (editingUser?.name === user.name) closeEditor();
      if (credentialUser?.toLowerCase() === user.name.toLowerCase()) clearCredentials();
      await refresh(); say('User deleted.');
    }));
    td.append(actions); row.append(td); el('users').append(row);
  }
  el('tunnels').replaceChildren();
  for (const tunnel of tunnels) { const p = document.createElement('p'); p.textContent = `${tunnel.user} · /tunnels/${tunnel.id} · ${tunnel.streams} streams`; el('tunnels').append(p); }
  if (!tunnels.length) el('tunnels').textContent = 'No active tunnels.';
}
function handle(id, callback) { el(id).addEventListener('submit', async e => { e.preventDefault(); say(''); const b = e.target.querySelector('button[type="submit"]'); b.disabled = true; try { await callback(e.target); } catch (e) { say(e.message); } finally { b.disabled = false; } }); }
handle('loginForm', async f => { await api('login', Object.fromEntries(new FormData(f))); f.reset(); await load(); });
handle('passwordForm', async f => { await api('password', Object.fromEntries(new FormData(f))); f.reset(); await load(); say('Password changed. Sign in with the new password.'); });
handle('userForm', async f => {
  if (!editingUser && currentUsers.some(user => user.name.toLowerCase() === f.elements.name.value.toLowerCase())) throw new Error('This username already exists. Edit the existing user instead.');
  const data = Object.fromEntries(new FormData(f)); data.maxTunnels = Number(data.maxTunnels); data.enabled = f.elements.enabled.checked;
  const creating = !editingUser;
  const result = await api(creating ? 'users/create' : 'users', data);
  closeEditor();
  if (creating) showCredentials(result, 'User created');
  await refresh(); say(creating ? 'User created. Copy the generated password below.' : 'User saved.');
});
el('logout').onclick = async () => { try { await api('logout', {}); await load(); } catch(e) { say(e.message); } };
el('refresh').onclick = async () => { const button = el('refresh'); button.disabled = true; say(''); try { await refresh(); } catch (e) { say(e.message); } finally { button.disabled = false; } };
el('addUser').onclick = () => { say(''); openEditor(); };
el('cancelUser').onclick = el('closeEditor').onclick = closeEditor;
el('change').onclick = () => { el('password').hidden = false; el('password').scrollIntoView({ behavior: 'smooth' }); el('passwordForm').elements.currentPassword.focus({ preventScroll: true }); };
el('cancelPassword').onclick = () => { el('passwordForm').reset(); el('password').hidden = true; el('change').focus(); };
function clearCredentials() {
  el('generatedPassword').value = ''; el('generatedCredentials').hidden = true;
  el('credentialDescription').textContent = ''; credentialUser = null;
  el('copyPasswordText').textContent = 'Copy password';
}
function showCredentials(result, title) {
  credentialUser = result.name;
  el('credentialTitle').textContent = title;
  el('credentialDescription').textContent = `New password for ${result.name}`;
  el('generatedPassword').value = result.password;
  el('copyPasswordText').textContent = 'Copy password';
  el('generatedCredentials').hidden = false;
  el('generatedCredentials').scrollIntoView({ behavior: 'smooth', block: 'center' });
}
el('dismissCredentials').onclick = clearCredentials;
el('copyPassword').onclick = async () => {
  const input = el('generatedPassword');
  if (!input.value) return;
  try {
    await navigator.clipboard.writeText(input.value);
    el('copyPasswordText').textContent = 'Copied!';
  } catch {
    input.focus(); input.select();
    if (document.execCommand('copy')) el('copyPasswordText').textContent = 'Copied!';
    else say('Password selected. Press Ctrl+C (or Command+C) to copy.');
  }
};
load().catch(e => say(e.message));

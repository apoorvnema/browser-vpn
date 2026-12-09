// Popup: manages profiles in chrome.storage.local and asks the background
// worker to connect or disconnect. It redraws whenever the state changes.

const $ = (id) => document.getElementById(id);
let profiles = [];
let state = { status: 'disconnected' };
let pendingImport = null;

function detectType(text) {
  if (/^\s*\[Interface\]/im.test(text) && /^\s*\[Peer\]/im.test(text)) return 'wireguard';
  if (/^\s*(client|remote)\b/im.test(text)) return 'openvpn';
  return null;
}

function needsAuth(text) {
  return /^\s*auth-user-pass\b/im.test(text) && !/<auth-user-pass>/i.test(text);
}

// Shows text with any https:// links made clickable (built as DOM nodes, never as HTML).
function setLinkedText(el, text) {
  el.replaceChildren();
  for (const part of (text || '').split(/(https:\/\/[^\s)]+)/)) {
    if (/^https:\/\//.test(part)) {
      const a = document.createElement('a');
      a.href = part;
      a.textContent = part.replace(/^https:\/\/(www\.)?/, '').replace(/\/$/, '');
      a.addEventListener('click', (e) => { e.preventDefault(); chrome.tabs.create({ url: part }); });
      el.append(a);
    } else if (part) {
      el.append(part);
    }
  }
}

function toast(msg) {
  const t = $('toast');
  setLinkedText(t, msg);
  t.hidden = !msg;
}

async function warnIfNoDocker() {
  const res = await chrome.runtime.sendMessage({ type: 'checkDocker' }).catch(() => null);
  if (res?.ok && res.dockerInstalled === false) {
    toast('Saved. OpenVPN profiles need Docker Desktop, which isn’t installed on this PC. Install it from https://www.docker.com/products/docker-desktop/ before connecting. WireGuard profiles work without it.');
  }
}

function send(msg) {
  return chrome.runtime.sendMessage(msg).catch((e) => toast(e.message));
}

function render() {
  const busy = ['connecting', 'reconnecting'].includes(state.status);
  const pill = $('pill');
  pill.className = 'pill' + (state.status === 'connected' ? ' on' : busy ? ' busy' : state.status === 'error' ? ' err' : '');
  pill.textContent = { connected: 'On', connecting: 'Connecting', reconnecting: 'Reconnecting', error: 'Error' }[state.status] || 'Off';

  const title = $('statusTitle');
  const detail = $('statusDetail');
  const ip = $('statusIp');
  detail.classList.remove('error');
  ip.hidden = true;

  if (state.status === 'connected') {
    title.textContent = `Connected: ${state.profileName}`;
    detail.textContent = 'Only this browser profile goes through the VPN.';
    ip.hidden = false;
    ip.textContent = state.ip
      ? `Browser IP: ${state.ip}${state.country ? ` (${state.country})` : ''}`
      : state.ipError || 'Checking the browser IP…';
  } else if (busy) {
    title.textContent = `${state.status === 'connecting' ? 'Connecting' : 'Reconnecting'}: ${state.profileName}`;
    detail.textContent = state.detail || '';
  } else if (state.status === 'error') {
    title.textContent = state.profileName ? `Couldn't connect: ${state.profileName}` : 'Problem';
    setLinkedText(detail, state.error || 'Unknown error');
    detail.classList.add('error');
  } else {
    title.textContent = 'Not connected';
    detail.textContent = 'Only this browser profile uses the VPN. The rest of your PC is unaffected.';
  }

  $('statusActions').hidden = !['connected', 'connecting', 'reconnecting', 'error'].includes(state.status);
  $('reconnectBtn').hidden = state.status !== 'error' || !state.profileId;
  $('disconnectBtn').textContent =
    state.status === 'connecting' ? 'Cancel' : state.status === 'error' && !state.blocked ? 'Dismiss' : 'Disconnect';

  const list = $('profiles');
  list.replaceChildren();
  $('empty').hidden = profiles.length > 0;
  for (const p of profiles) {
    const li = document.createElement('li');
    const isActive = state.profileId === p.id && ['connected', 'connecting', 'reconnecting'].includes(state.status);
    if (isActive) li.classList.add('active');

    const badge = document.createElement('span');
    badge.className = 'badge ' + (p.type === 'wireguard' ? 'wg' : 'ovpn');
    badge.textContent = p.type === 'wireguard' ? 'WG' : 'OVPN';

    const name = document.createElement('span');
    name.className = 'name';
    name.textContent = p.name;
    name.title = p.name;

    const btn = document.createElement('button');
    btn.textContent = isActive ? 'Active' : 'Connect';
    btn.disabled = isActive || busy;
    btn.addEventListener('click', () => { toast(''); send({ type: 'connect', profileId: p.id }); });

    const del = document.createElement('button');
    del.className = 'icon';
    del.textContent = '×';
    del.title = 'Delete profile';
    del.addEventListener('click', () => removeProfile(p));

    li.append(badge, name, btn, del);
    list.append(li);
  }
}

async function saveProfiles() {
  await chrome.storage.local.set({ profiles });
}

async function removeProfile(p) {
  if (!confirm(`Delete the profile "${p.name}"?`)) return;
  if (state.profileId === p.id && state.status !== 'disconnected') await send({ type: 'disconnect' });
  profiles = profiles.filter((x) => x.id !== p.id);
  await saveProfiles();
  render();
}

async function addProfile(profile) {
  profiles.push(profile);
  await saveProfiles();
  render();
  if (profile.type === 'openvpn') warnIfNoDocker();
}

$('importBtn').addEventListener('click', () => $('fileInput').click());

$('fileInput').addEventListener('change', async (e) => {
  const file = e.target.files[0];
  e.target.value = '';
  if (!file) return;
  toast('');
  if (file.size > 512 * 1024) { toast('That file is too large to be a VPN config.'); return; }
  const text = await file.text();
  const type = detectType(text);
  if (!type) { toast("That isn't a WireGuard (.conf) or OpenVPN (.ovpn) config."); return; }
  if (type === 'wireguard' && !/^\s*PrivateKey\s*=/im.test(text)) {
    toast('This WireGuard config has no PrivateKey, so it can’t connect.');
    return;
  }
  const profile = {
    id: crypto.randomUUID(),
    name: file.name.replace(/\.(conf|ovpn|txt)$/i, ''),
    type,
    config: text,
  };
  if (type === 'openvpn' && needsAuth(text)) {
    pendingImport = profile;
    $('credsTitle').textContent = `Sign-in details: ${profile.name}`;
    $('credUser').value = '';
    $('credPass').value = '';
    $('credsForm').hidden = false;
    $('credUser').focus();
    return;
  }
  await addProfile(profile);
});

$('credsSave').addEventListener('click', async () => {
  if (!pendingImport) return;
  const username = $('credUser').value.trim();
  if (!username) { $('credUser').focus(); return; }
  await addProfile({ ...pendingImport, username, password: $('credPass').value });
  pendingImport = null;
  $('credsForm').hidden = true;
});

$('credsCancel').addEventListener('click', () => {
  pendingImport = null;
  $('credsForm').hidden = true;
});

$('disconnectBtn').addEventListener('click', () => { toast(''); send({ type: 'disconnect' }); });
$('reconnectBtn').addEventListener('click', () => {
  if (state.profileId) { toast(''); send({ type: 'connect', profileId: state.profileId }); }
});

chrome.storage.onChanged.addListener((changes, area) => {
  if (area === 'session' && changes.state) state = changes.state.newValue || { status: 'disconnected' };
  if (area === 'local' && changes.profiles) profiles = changes.profiles.newValue || [];
  render();
});

(async () => {
  ({ profiles = [] } = await chrome.storage.local.get('profiles'));
  ({ state = { status: 'disconnected' } } = await chrome.storage.session.get('state'));
  render();
  if (state.status === 'connected' && !state.ip) send({ type: 'refreshIp' });
})();

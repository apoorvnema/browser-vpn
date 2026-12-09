// Browser VPN background worker.
//
// It starts the native helper, asks it for a tunnel, and points this browser
// profile's proxy setting at the helper's local SOCKS5 port. Only this
// profile's traffic goes through the VPN.
//
// Safety: if the tunnel or helper stops while connected, the proxy setting
// is left pointing at the dead port, so pages fail to load instead of
// silently using your normal connection. Disconnect clears it.

const HOST = 'com.browservpn.host';
const TRACE_URL = 'https://1.1.1.1/cdn-cgi/trace';

let port = null;
let nextId = 1;
const pending = new Map();
let state = { status: 'disconnected' };
let connectSeq = 0;

// ---- state shared with the popup (chrome.storage.session) ----

async function setState(patch, replace = false) {
  state = replace ? { ...patch } : { ...state, ...patch };
  await chrome.storage.session.set({ state });
  const badge = { connected: 'ON', connecting: '…', reconnecting: '…', error: '!' }[state.status] || '';
  const color = { connected: '#16a34a', error: '#dc2626' }[state.status] || '#64748b';
  chrome.action.setBadgeText({ text: badge });
  chrome.action.setBadgeBackgroundColor({ color });
}

// ---- native helper ----

function friendlyHostError(msg) {
  if (/not found/i.test(msg || '')) {
    return "The Browser VPN helper isn't installed. Run install.cmd in the browser-vpn folder, then try again.";
  }
  if (/forbidden/i.test(msg || '')) {
    return 'The helper was installed for a different extension ID. Run install.cmd again.';
  }
  return msg || 'The Browser VPN helper stopped unexpectedly.';
}

function getPort() {
  if (port) return port;
  const p = chrome.runtime.connectNative(HOST);
  p.onMessage.addListener(onHostMessage);
  p.onDisconnect.addListener(() => {
    const err = friendlyHostError(chrome.runtime.lastError?.message);
    if (port === p) port = null;
    for (const { reject } of pending.values()) reject(new Error(err));
    pending.clear();
    if (['connected', 'reconnecting'].includes(state.status)) {
      setState({
        status: 'error', blocked: true,
        error: 'The VPN helper stopped. Browsing is blocked until you reconnect or disconnect.',
      });
    }
  });
  port = p;
  return p;
}

function closeHost() {
  const p = port;
  port = null;
  for (const { reject } of pending.values()) reject(new Error('cancelled'));
  pending.clear();
  if (p) try { p.disconnect(); } catch {}
}

function call(cmd, payload = {}, timeoutMs = 6 * 60 * 1000) {
  return new Promise((resolve, reject) => {
    let p;
    try { p = getPort(); } catch (e) { reject(new Error(friendlyHostError(e.message))); return; }
    const id = nextId++;
    const timer = setTimeout(() => {
      pending.delete(id);
      reject(new Error("The helper didn't respond in time."));
    }, timeoutMs);
    pending.set(id, {
      resolve: (v) => { clearTimeout(timer); resolve(v); },
      reject: (e) => { clearTimeout(timer); reject(e); },
    });
    try {
      p.postMessage({ id, cmd, ...payload });
    } catch (e) {
      pending.delete(id);
      clearTimeout(timer);
      reject(new Error(friendlyHostError(e.message)));
    }
  });
}

function onHostMessage(msg) {
  if (msg.id && pending.has(msg.id)) {
    const { resolve, reject } = pending.get(msg.id);
    pending.delete(msg.id);
    msg.ok ? resolve(msg) : reject(new Error(msg.error || 'Unknown error'));
    return;
  }
  if (msg.event === 'status') {
    if (msg.state === 'connecting' && state.status === 'connecting') {
      setState({ detail: msg.detail });
    } else if (msg.state === 'reconnecting' && state.status === 'connected') {
      setState({ status: 'reconnecting', detail: 'Connection lost. OpenVPN is reconnecting…' });
    } else if (msg.state === 'connected' && state.status === 'reconnecting') {
      setState({ status: 'connected', detail: '' }).then(() => refreshIp(connectSeq));
    }
  } else if (msg.event === 'down' && ['connected', 'reconnecting'].includes(state.status)) {
    setState({
      status: 'error', blocked: true,
      error: `${msg.error || 'The tunnel stopped.'} Browsing is blocked until you reconnect or disconnect.`,
    });
  }
}

// ---- proxy ----

async function applyProxy(portNum) {
  const cur = await chrome.proxy.settings.get({});
  if (cur.levelOfControl === 'controlled_by_other_extensions') {
    throw new Error('Another extension controls the proxy setting. Turn it off and try again.');
  }
  if (cur.levelOfControl === 'not_controllable') {
    throw new Error('Proxy settings are locked by a policy on this computer.');
  }
  await chrome.proxy.settings.set({
    scope: 'regular',
    value: {
      mode: 'fixed_servers',
      rules: {
        singleProxy: { scheme: 'socks5', host: '127.0.0.1', port: portNum },
        bypassList: ['localhost', '127.0.0.1', '[::1]'],
      },
    },
  });
  // Keep WebRTC from revealing your real IP by going around the proxy.
  try { await chrome.privacy.network.webRTCIPHandlingPolicy.set({ value: 'disable_non_proxied_udp' }); } catch {}
  await chrome.storage.local.set({ proxyActive: true });
}

async function clearProxy() {
  await chrome.proxy.settings.clear({ scope: 'regular' });
  try { await chrome.privacy.network.webRTCIPHandlingPolicy.clear({}); } catch {}
  await chrome.storage.local.set({ proxyActive: false });
}

async function refreshIp(seq) {
  try {
    const r = await fetch(TRACE_URL, { cache: 'no-store', signal: AbortSignal.timeout(10000) });
    const kv = Object.fromEntries((await r.text()).trim().split('\n').map((l) => l.split('=')));
    if (seq === connectSeq && state.status === 'connected') await setState({ ip: kv.ip, country: kv.loc, ipError: null });
  } catch {
    if (seq === connectSeq && state.status === 'connected') {
      await setState({ ip: null, ipError: "Couldn't reach the internet through the VPN. The server may not allow internet access." });
    }
  }
}

// ---- connect / disconnect ----

async function connect(profileId) {
  const seq = ++connectSeq;
  const { profiles = [], proxyActive = false } = await chrome.storage.local.get(['profiles', 'proxyActive']);
  const profile = profiles.find((p) => p.id === profileId);
  if (!profile) {
    await chrome.storage.local.set({ activeProfileId: null });
    await setState({ status: 'error', error: 'That profile no longer exists.' }, true);
    return;
  }
  closeHost(); // one tunnel per browser profile: drop any previous one
  await chrome.storage.local.set({ activeProfileId: profileId });
  await setState({ status: 'connecting', profileId, profileName: profile.name, detail: 'Starting the helper…' }, true);
  try {
    const res = await call('connect', {
      type: profile.type,
      config: profile.config,
      username: profile.username || '',
      password: profile.password || '',
    });
    if (seq !== connectSeq) return;
    await applyProxy(res.port);
    await setState({ status: 'connected', port: res.port, detail: '', since: Date.now() });
    refreshIp(seq);
  } catch (e) {
    if (seq !== connectSeq) return;
    closeHost();
    if (proxyActive) {
      // A VPN session was in effect (e.g. reconnecting after a browser
      // restart). Stay blocked rather than fall back to the normal connection.
      await setState({
        status: 'error', blocked: true, profileId, profileName: profile.name,
        error: `${e.message}\n\nBrowsing is blocked until you reconnect or disconnect.`,
      }, true);
    } else {
      await chrome.storage.local.set({ activeProfileId: null });
      await setState({ status: 'error', profileId, profileName: profile.name, error: e.message }, true);
    }
  }
}

async function disconnect() {
  ++connectSeq;
  await chrome.storage.local.set({ activeProfileId: null });
  if (port) {
    try { await call('disconnect', {}, 40000); } catch {}
  }
  closeHost();
  await clearProxy();
  await setState({ status: 'disconnected' }, true);
}

// ---- startup ----
// The helper exits when this worker's connection to it closes, so a fresh
// worker with an active profile means the tunnel is gone: reconnect.

let resumed = null;
function resume() {
  resumed ??= (async () => {
    const { activeProfileId, proxyActive } = await chrome.storage.local.get(['activeProfileId', 'proxyActive']);
    if (activeProfileId) {
      await connect(activeProfileId);
    } else if (proxyActive) {
      await clearProxy();
      await setState({ status: 'disconnected' }, true);
    } else {
      const { state: saved } = await chrome.storage.session.get('state');
      if (saved && !['connected', 'connecting', 'reconnecting'].includes(saved.status)) {
        state = saved;
      } else {
        await setState({ status: 'disconnected' }, true);
      }
    }
  })();
  return resumed;
}

chrome.runtime.onStartup.addListener(resume);
chrome.runtime.onInstalled.addListener(resume);
resume();

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (sender.id !== chrome.runtime.id) return false;
  (async () => {
    await resumed;
    if (msg.type === 'connect') await connect(msg.profileId);
    else if (msg.type === 'disconnect') await disconnect();
    else if (msg.type === 'refreshIp') await refreshIp(connectSeq);
    else if (msg.type === 'checkDocker') {
      const res = await call('hello', {}, 15000);
      // Don't leave a helper running just for this check.
      if (!['connected', 'connecting', 'reconnecting'].includes(state.status)) closeHost();
      sendResponse({ ok: true, dockerInstalled: res.dockerInstalled });
      return;
    }
    sendResponse({ ok: true });
  })().catch((e) => sendResponse({ ok: false, error: e.message }));
  return true;
});

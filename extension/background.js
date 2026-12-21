// JT Tools extension: token capture from your normal Chrome JMS tab + API bridge for the dashboard.
const DASH_BASE = 'https://mynameismalik051.github.io/jt-tools-hub/';
const DASH = DASH_BASE + 'app.html';
const JMS = 'https://jmssa.jtjms-sa.com/';
const JMS_HOST = /^https:\/\/([a-z0-9-]+\.)*jtjms-sa\.com\//i;

let tok = null, tokAt = 0, state = 'need-login';
const ready = chrome.storage.local.get(['tok', 'tokAt']).then(o => { tok = o.tok || null; tokAt = o.tokAt || 0; state = tok ? 'ok' : 'need-login'; });
const save = () => chrome.storage.local.set({ tok, tokAt });
const clean = v => String(v || '').replace(/^"|"$/g, '').trim();
const snap = () => ({ state, hasToken: !!tok, token: tok, tokenAt: tokAt });

// Requests made by this extension must look like they come from the JMS page
chrome.runtime.onInstalled.addListener(async d => {
  if (d.reason === 'install') chrome.tabs.create({ url: DASH });
  // JMS tabs opened before install never showed us their requests: reload them once so the token is seen
  try { for (const t of await chrome.tabs.query({ url: JMS + '*' })) chrome.tabs.reload(t.id); } catch (e) {}
});
async function setupRules() {
  await chrome.declarativeNetRequest.updateDynamicRules({
    removeRuleIds: [1],
    addRules: [{ id: 1, priority: 1,
      action: { type: 'modifyHeaders', requestHeaders: [
        { header: 'Origin', operation: 'set', value: 'https://jmssa.jtjms-sa.com' },
        { header: 'Referer', operation: 'set', value: 'https://jmssa.jtjms-sa.com/' } ] },
      condition: { urlFilter: '||jtjms-sa.com/', initiatorDomains: [chrome.runtime.id], resourceTypes: ['xmlhttprequest', 'other'] } }]
  });
}
setupRules().catch(() => {});

const dashTabs = () => chrome.tabs.query({ url: DASH_BASE + '*' });
async function push(msg) { for (const t of await dashTabs()) chrome.tabs.sendMessage(t.id, msg).catch(() => {}); }
function pushAll() { push({ push: 'token', token: tok }); push({ push: 'state', state: snap() }); }

// Capture the live token from JMS tabs
chrome.webRequest.onBeforeSendHeaders.addListener(d => {
  if (d.tabId < 0) return;
  for (const h of d.requestHeaders || []) {
    if (h.name.toLowerCase() === 'authtoken') {
      const v = clean(h.value);
      if (v.length >= 10 && v !== tok) { ready.then(() => { tok = v; tokAt = Date.now(); state = 'ok'; save(); pushAll(); }); }
    }
  }
}, { urls: ['https://*.jtjms-sa.com/*'] }, ['requestHeaders', 'extraHeaders']);

function expire() { if (!tok) return; tok = null; tokAt = 0; state = 'need-login'; save(); push({ push: 'state', state: snap() }); }
chrome.webRequest.onCompleted.addListener(d => {
  if (d.tabId >= 0 && d.statusCode === 401 && /\/\/gw\./.test(d.url) && d.timeStamp > tokAt + 1500) expire();
}, { urls: ['https://gw.jtjms-sa.com/*'] });

// ---- find the token when the JMS tab was already open (storage scan, then verify with JMS) ----
const TRACE = 'https://gw.jtjms-sa.com/operatingplatform/read/waybill/trace';
function scanStorage() {
  const out = [];
  const add = v => { v = String(v || '').replace(/^"|"$/g, '').trim(); if (v.length >= 16 && v.length <= 800 && !/\s/.test(v) && !out.includes(v)) out.push(v); };
  const walk = (o, d) => { if (!o || d > 4 || typeof o !== 'object') return; for (const k in o) { const v = o[k]; if (typeof v === 'string' && /token/i.test(k)) add(v); else if (v && typeof v === 'object') walk(v, d + 1); } };
  for (const st of [localStorage, sessionStorage]) {
    for (const k of ['Authtoken', 'authtoken', 'token', 'authorization', 'Authorization', 'admin_token', 'user_token', 'jt_live_token_v33']) {
      const raw = st.getItem(k); if (!raw) continue; try { const o = JSON.parse(raw); if (o && o.v) add(o.v); else if (typeof o === 'string') add(o); else walk(o, 0); } catch (e) { add(raw); }
    }
    for (let i = 0; i < st.length; i++) { try { walk(JSON.parse(st.getItem(st.key(i))), 0); } catch (e) {} }
  }
  const m = document.cookie.match(/(?:Authtoken|authtoken|token)=([^;]+)/i); if (m) add(decodeURIComponent(m[1]));
  return out;
}
async function tokenWorks(v) {
  try {
    const r = await fetch(TRACE, { method: 'POST', cache: 'no-store', headers: { 'Content-Type': 'application/json;charset=UTF-8', Authtoken: v, lang: 'en_US', langtype: 'EN' }, body: JSON.stringify({ billCodeList: ['JTE000000000000'] }) });
    const t = await r.text(); let d = null; try { d = JSON.parse(t); } catch (e) {}
    return !(r.status === 401 || r.status === 403 || (d && (d.code === 401 || d.code === 403)));
  } catch (e) { return false; }
}
let finding = null, reloaded = false;
async function findToken() {
  if (tok) return true;
  if (finding) return finding;
  finding = (async () => {
    try {
      const t = await jmsTab(); if (!t) return false;
      let cands = [];
      try { const r = await chrome.scripting.executeScript({ target: { tabId: t.id }, func: scanStorage }); cands = (r && r[0] && r[0].result) || []; } catch (e) {}
      for (const c of cands.slice(0, 12)) {
        if (await tokenWorks(c)) { tok = c; tokAt = Date.now(); state = 'ok'; save(); pushAll(); return true; }
      }
      if (!reloaded) { reloaded = true; chrome.tabs.reload(t.id); }   // last resort: the page will send API requests we can see
      state = 'need-activity'; push({ push: 'state', state: snap() });
      return false;
    } finally { finding = null; }
  })();
  return finding;
}
chrome.tabs.onUpdated.addListener((id, info, tab) => { if (info.status === 'complete' && tab.url && tab.url.startsWith(JMS)) ready.then(() => { if (!tok) setTimeout(findToken, 2500); }); });

async function jmsTab() { const t = await chrome.tabs.query({ url: JMS + '*' }); return t[0] || null; }
async function focusJms(create = true) {
  let t = await jmsTab();
  if (!t) { if (!create) return null; t = await chrome.tabs.create({ url: JMS }); return t; }
  await chrome.tabs.update(t.id, { active: true }); await chrome.windows.update(t.windowId, { focused: true }); return t;
}

async function handle(m, sender) {
  await ready;
  const fromDash = sender.url && sender.url.startsWith(DASH_BASE);
  if (m.op === 'dashOpen') return { open: (await dashTabs()).length > 0 };
  if (!fromDash) return { error: 'not allowed' };
  switch (m.op) {
    case 'state': if (!tok) { const t = await jmsTab(); if (t) findToken(); } return snap();
    case 'openJms': await focusJms(); return { ok: true };
    case 'refreshJms': { const t = await jmsTab(); if (t) chrome.tabs.reload(t.id); else await focusJms(); return { ok: true }; }
    case 'runInJms': {
      const t = await jmsTab();
      if (!t) { await focusJms(); return { ok: false, error: 'JMS tab was not open. It is open now: log in, go to the right page, then run the tool again.' }; }
      await chrome.tabs.update(t.id, { active: true }); await chrome.windows.update(t.windowId, { focused: true });
      try {
        await chrome.scripting.executeScript({ target: { tabId: t.id }, world: 'MAIN',
          func: c => { const s = document.createElement('script'); s.textContent = c; document.documentElement.appendChild(s); s.remove(); }, args: [String(m.code)] });
        return { ok: true };
      } catch (e) { return { ok: false, error: String(e.message || e) }; }
    }
    case 'fetch': {
      if (!JMS_HOST.test(m.url)) return { error: 'blocked host' };
      try {
        const r = await fetch(m.url, { method: m.method || 'GET', headers: m.headers || {}, body: m.body, cache: 'no-store' });
        // Binary answers (pictures) must not go through text(): UTF-8 decoding wrecks the bytes ("source image could not be decoded")
        const ct = r.headers.get('content-type') || '';
        let body, b64 = false;
        if (/^(text\/|application\/(json|xml|javascript|x-www-form))|\+json|\+xml/i.test(ct) || !ct) body = await r.text();
        else { const u8 = new Uint8Array(await r.arrayBuffer()); let bin = ''; for (let i = 0; i < u8.length; i += 0x8000) bin += String.fromCharCode.apply(null, u8.subarray(i, i + 0x8000)); body = btoa(bin); b64 = true; }
        if (r.status === 401 && m.headers && clean(m.headers.Authtoken || m.headers.authtoken) === tok) { expire(); focusJms(); }
        const headers = {}; r.headers.forEach((v, k) => { if (!/^(content-encoding|content-length|transfer-encoding)$/i.test(k)) headers[k] = v; });
        return { status: r.status, statusText: r.statusText, headers, body, b64 };
      } catch (e) { return { error: String(e.message || e) }; }
    }
  }
  return { error: 'unknown op' };
}
chrome.runtime.onMessage.addListener((m, sender, send) => { handle(m, sender).then(send); return true; });

// One click on the icon: open (or focus) the dashboard
chrome.action.onClicked.addListener(async () => {
  const t = (await dashTabs()).find(x => x.url.startsWith(DASH));
  if (t) { chrome.tabs.update(t.id, { active: true }); chrome.windows.update(t.windowId, { focused: true }); }
  else chrome.tabs.create({ url: DASH });
});

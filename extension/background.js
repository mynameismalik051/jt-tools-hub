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
chrome.runtime.onInstalled.addListener(d => { if (d.reason === 'install') chrome.tabs.create({ url: DASH }); });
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
    case 'state': return snap();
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
        const body = await r.text();
        if (r.status === 401 && m.headers && clean(m.headers.Authtoken || m.headers.authtoken) === tok) { expire(); focusJms(); }
        const headers = {}; r.headers.forEach((v, k) => { if (!/^(content-encoding|content-length|transfer-encoding)$/i.test(k)) headers[k] = v; });
        return { status: r.status, statusText: r.statusText, headers, body };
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

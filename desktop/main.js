// JT Tools Desktop v2: apna dashboard + JMS peeche (login/token). Tools GitHub se auto-update hote hain.
const { app, BrowserWindow, Menu, session, shell, ipcMain } = require('electron');
const path = require('path');
const fs = require('fs');

const DASH_URL = process.env.JT_DASH_URL || 'https://mynameismalik051.github.io/jt-tools-hub/app.html';
const JMS_URL = process.env.JT_JMS_URL || 'https://jmssa.jtjms-sa.com/';
const DASH_ORIGIN = new URL(DASH_URL).origin;
process.env.JT_DASH_ORIGIN = DASH_ORIGIN;

let dash, jms, externalMode = false, token = null, tokenAt = 0, state = 'starting', autoShownForLogin = false, quitting = false;

const isDashSender = e => { try { return new URL(e.senderFrame.url).origin === DASH_ORIGIN; } catch (x) { return false; } };
function setState(s) { state = s; if (dash && !dash.isDestroyed()) dash.webContents.send('jt:state', { state, hasToken: !!token, tokenAt }); }

// ---------- prompt() ke liye modal ----------
function askPrompt(parent, message, def) {
  if (process.env.JT_TEST_PROMPT) return Promise.resolve(process.env.JT_TEST_PROMPT);
  return new Promise(resolve => {
    const w = new BrowserWindow({ parent, modal: !!parent, width: 560, height: 420, title: 'JT Tools', autoHideMenuBar: true, minimizable: false,
      webPreferences: { preload: path.join(__dirname, 'prompt-preload.js') } });
    const html = `<!doctype html><meta charset=utf-8><body style="margin:0;font:14px Segoe UI,sans-serif;background:#1e1e2e;color:#cdd6f4;display:flex;flex-direction:column;height:100vh;padding:14px;box-sizing:border-box;gap:10px">
<div id=m style="white-space:pre-wrap"></div><textarea id=t style="flex:1;background:#181825;color:#cdd6f4;border:1px solid #45475a;border-radius:8px;padding:8px;font-family:Consolas,monospace"></textarea>
<div style="text-align:right"><button id=c style="padding:8px 14px;border-radius:8px;border:1px solid #45475a;background:#181825;color:#cdd6f4">Cancel</button> <button id=ok style="padding:8px 18px;border-radius:8px;border:0;background:#a6e3a1;color:#11111b;font-weight:700">OK</button></div>
<script>document.getElementById('m').textContent=${JSON.stringify(message)};const t=document.getElementById('t');t.value=${JSON.stringify(def)};t.focus();
document.getElementById('ok').onclick=()=>promptApi.done(t.value);document.getElementById('c').onclick=()=>promptApi.done(null);</script>`;
    let done = false;
    const finish = v => { if (done) return; done = true; ipcMain.removeListener('jt:prompt-done', onDone); resolve(v); if (!w.isDestroyed()) w.destroy(); };
    const onDone = (e, v) => { if (e.sender === w.webContents) finish(v); };
    ipcMain.on('jt:prompt-done', onDone);
    w.on('closed', () => finish(null));
    w.loadURL('data:text/html;charset=utf-8,' + encodeURIComponent(html));
  });
}
ipcMain.on('jt:prompt', async (e, { message, def }) => {
  const w = BrowserWindow.fromWebContents(e.sender);
  e.returnValue = await askPrompt(w, message, def);
});
ipcMain.on('jt:isDash', e => { e.returnValue = isDashSender(e); });

// ---------- JMS (peeche) ----------
function showJms() { if (jms && !jms.isDestroyed()) { jms.show(); jms.focus(); } }
function createJms() {
  const ses = session.fromPartition('persist:jms');
  ses.webRequest.onBeforeSendHeaders((d, cb) => {
    for (const k of Object.keys(d.requestHeaders)) {
      if (k.toLowerCase() === 'authtoken') {
        const v = String(d.requestHeaders[k] || '').replace(/^"|"$/g, '').trim();
        if (!externalMode && v.length >= 10 && v !== token) {
          const first = !token;
          token = v; tokenAt = Date.now();
          if (dash && !dash.isDestroyed()) dash.webContents.send('jt:token', v);
          if (first || state !== 'ok') {
            setState('ok');
            if (autoShownForLogin && jms && !jms.isDestroyed()) { jms.hide(); autoShownForLogin = false; }
          }
        }
      }
    }
    cb({ requestHeaders: d.requestHeaders });
  });
  // JMS API 401 => session expire: token hatao, login maango
  ses.webRequest.onCompleted({ urls: ['*://*.jtjms-sa.com/*'] }, d => {
    if (d.statusCode === 401 && /gw\./.test(d.url) && token && !externalMode) {
      token = null; tokenAt = 0; setState('need-login'); autoShownForLogin = true; showJms();
    }
  });
  ses.webRequest.onHeadersReceived((d, cb) => {          // CSP hatao taake tools chalein
    const h = { ...d.responseHeaders };
    for (const k of Object.keys(h)) if (/^content-security-policy(-report-only)?$/i.test(k)) delete h[k];
    cb({ responseHeaders: h });
  });
  jms = new BrowserWindow({ width: 1300, height: 850, show: false, title: 'JMS', icon: path.join(__dirname, 'icon.png'),
    webPreferences: { partition: 'persist:jms', preload: path.join(__dirname, 'preload.js'), backgroundThrottling: false, contextIsolation: true, nodeIntegration: false } });
  jms.setMenuBarVisibility(false);
  jms.on('close', e => { if (!quitting) { e.preventDefault(); jms.hide(); } });
  jms.webContents.setWindowOpenHandler(({ url }) => /jtjms-sa\.com/.test(url) ? { action: 'allow' } : (shell.openExternal(url), { action: 'deny' }));
  jms.loadURL(JMS_URL);
  // keep-alive: JMS "page long time no operation" idle timer ko reset karne ke liye har 4 min halka mouse move
  setInterval(() => { try { if (token && jms && !jms.isDestroyed()) { const wc = jms.webContents; wc.sendInputEvent({ type: 'mouseMove', x: 200 + Math.floor(Math.random() * 50), y: 200 + Math.floor(Math.random() * 50) }); } } catch (e) {} }, 4 * 60 * 1000);
  // 15 sec mein token na aaye => login chahiye => JMS window dikhao
  setTimeout(() => { if (!token && !externalMode) { setState('need-login'); autoShownForLogin = true; showJms(); } }, 15000);
}


// ---------- Dashboard session: JMS API ko wahi dikhao jo Chrome mein JMS page bhejta hai ----------
const CHROME_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/' + process.versions.chrome.split('.')[0] + '.0.0.0 Safari/537.36';
function setupDashSession() {
  const ses = session.fromPartition('persist:app');
  ses.setUserAgent(CHROME_UA);
  ses.webRequest.onBeforeSendHeaders({ urls: ['*://*.jtjms-sa.com/*'] }, (d, cb) => {
    const h = d.requestHeaders;
    for (const k of Object.keys(h)) if (/^(origin|referer|user-agent)$/i.test(k)) delete h[k];
    h['Origin'] = 'https://jmssa.jtjms-sa.com';
    h['Referer'] = 'https://jmssa.jtjms-sa.com/';
    h['User-Agent'] = CHROME_UA;
    cb({ requestHeaders: h });
  });
}
// ---------- Downloads: bina puchhe Downloads folder mein save ----------
function uniquePath(dir, name) {
  name = (name || 'download').replace(/[\\/:*?"<>|]/g, '_');
  const ext = path.extname(name), base = path.basename(name, ext);
  let p = path.join(dir, name), i = 1;
  while (fs.existsSync(p)) p = path.join(dir, `${base} (${i++})${ext}`);
  return p;
}
function setupDownloads(ses) {
  ses.on('will-download', (_e, item) => {
    const p = uniquePath(app.getPath('downloads'), item.getFilename());
    item.setSavePath(p);
    item.once('done', (_ev, st) => {
      if (st === 'completed') {
        try { const { Notification } = require('electron'); const n = new Notification({ title: 'JT Tools', body: 'Saved to Downloads: ' + path.basename(p) }); n.on('click', () => shell.showItemInFolder(p)); n.show(); } catch (e) {}
        if (dash && !dash.isDestroyed()) dash.webContents.send('jt:downloaded', path.basename(p));
      }
    });
  });
}

// ---------- Dashboard ----------
function createDash() {
  dash = new BrowserWindow({ width: 1280, height: 820, minWidth: 900, minHeight: 600, title: 'JT Tools', icon: path.join(__dirname, 'icon.png'), backgroundColor: '#0a0a0d', autoHideMenuBar: true,
    titleBarStyle: 'hidden', titleBarOverlay: { color: '#0a0a0d', symbolColor: '#cfcfd8', height: 52 },
    webPreferences: { partition: 'persist:app', preload: path.join(__dirname, 'preload.js'), contextIsolation: true, nodeIntegration: false, webSecurity: false } });
  dash.webContents.on('will-navigate', (e, url) => { if (new URL(url).origin !== DASH_ORIGIN) { e.preventDefault(); shell.openExternal(url); } });
  dash.webContents.setWindowOpenHandler(({ url }) => { shell.openExternal(url); return { action: 'deny' }; });
  dash.webContents.on('did-fail-load', (_e, code, desc, url, isMain) => {
    if (!isMain || code === -3) return;
    dash.loadURL('data:text/html;charset=utf-8,' + encodeURIComponent(`<body style="background:#11111b;color:#cdd6f4;font:16px Segoe UI;padding:40px"><h2>🌐 Internet / GitHub se connect nahi hua</h2><p>${desc}</p><button onclick="location.href='${DASH_URL}'" style="padding:10px 18px;border-radius:8px;border:0;background:#89b4fa;font-weight:700">Dobara try karein</button>`));
  });
  dash.webContents.on('did-finish-load', () => setState(state));
  dash.on('closed', () => { quitting = true; app.quit(); });
  dash.loadURL(DASH_URL + '?t=' + Date.now());
}

ipcMain.handle('jt:getState', e => isDashSender(e) ? { state, hasToken: !!token, token, tokenAt } : null);
// "Chrome mode": token Chrome ke JMS session se aata hai, is app mein JMS login nahi hota (warna Chrome logout ho jata hai)
ipcMain.handle('jt:chromeMode', (e, on) => { if (!isDashSender(e)) return; externalMode = !!on; if (externalMode && autoShownForLogin && jms && !jms.isDestroyed()) { jms.hide(); autoShownForLogin = false; } setState(externalMode ? (token ? 'ok' : 'chrome') : state); });
ipcMain.handle('jt:setToken', (e, v) => { if (!isDashSender(e)) return; v = String(v || '').replace(/^"|"$/g, '').trim(); if (v.length < 10) return false; externalMode = true; token = v; tokenAt = Date.now(); if (autoShownForLogin && jms && !jms.isDestroyed()) { jms.hide(); autoShownForLogin = false; } setState('ok'); return true; });
ipcMain.handle('jt:openJms', e => { if (isDashSender(e)) showJms(); });
ipcMain.handle('jt:refreshJms', e => { if (isDashSender(e) && jms) jms.webContents.reload(); });
ipcMain.handle('jt:runInJms', async (e, code) => {
  if (!isDashSender(e) || !jms) return { ok: false, error: 'not allowed' };
  showJms();
  try { await jms.webContents.executeJavaScript(code); return { ok: true }; }
  catch (err) { return { ok: false, error: String(err && err.message || err) }; }
});

app.whenReady().then(() => {
  Menu.setApplicationMenu(Menu.buildFromTemplate([
    { label: 'JT Tools', submenu: [
      { label: 'Dashboard reload', accelerator: 'F5', click: () => dash && dash.loadURL(DASH_URL + '?t=' + Date.now()) },
      { label: 'JMS window kholein', accelerator: 'F3', click: showJms },
      { label: 'Developer tools', accelerator: 'F12', click: () => { const w = BrowserWindow.getFocusedWindow(); w && w.webContents.toggleDevTools(); } },
      { type: 'separator' }, { role: 'quit' } ] },
    { role: 'editMenu' }, { role: 'viewMenu' }
  ]));
  setupDashSession(); setupDownloads(session.fromPartition('persist:app')); setupDownloads(session.fromPartition('persist:jms'));
  createJms(); createDash();
});
app.on('before-quit', () => { quitting = true; });
app.on('window-all-closed', () => app.quit());

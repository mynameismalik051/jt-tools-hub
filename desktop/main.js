// JT Tools desktop: JMS apni window mein kholta hai aur GitHub se latest hub.js inject karta hai.
const { app, BrowserWindow, Menu, session, shell } = require('electron');
const fs = require('fs'); const path = require('path');

const REPO = 'mynameismalik051/jt-tools-hub';
const HUB_URL = `https://raw.githubusercontent.com/${REPO}/main/hub.js`;
const START_URL = 'https://jmssa.jtjms-sa.com/';
let win;

async function getHubCode() {
  const cache = path.join(app.getPath('userData'), 'hub.cache.js');
  try {
    const r = await fetch(HUB_URL + '?t=' + Date.now(), { cache: 'no-store' });
    if (!r.ok) throw new Error('HTTP ' + r.status);
    const code = await r.text();
    fs.writeFileSync(cache, code);
    return code;
  } catch (e) {
    if (fs.existsSync(cache)) return fs.readFileSync(cache, 'utf8');   // offline: last good copy
    throw e;
  }
}

async function inject() {
  if (!win || win.isDestroyed()) return;
  let host = '';
  try { host = new URL(win.webContents.getURL()).hostname; } catch (e) {}
  if (!host.endsWith('jtjms-sa.com')) return;
  try { await win.webContents.executeJavaScript(await getHubCode()); }
  catch (e) { console.error('[JT] inject failed', e); }
}

function createWindow() {
  const ses = session.fromPartition('persist:jms');     // login yaad rehta hai
  // Page ki CSP hata do taake tools ke fetch/script block na hon
  ses.webRequest.onHeadersReceived((d, cb) => {
    const h = { ...d.responseHeaders };
    for (const k of Object.keys(h)) if (/^content-security-policy(-report-only)?$/i.test(k)) delete h[k];
    cb({ responseHeaders: h });
  });
  win = new BrowserWindow({ width: 1440, height: 900, title: 'JT Tools', icon: path.join(__dirname, 'icon.png'), autoHideMenuBar: false,
    webPreferences: { partition: 'persist:jms', contextIsolation: true, nodeIntegration: false } });
  win.webContents.setWindowOpenHandler(({ url }) => {
    if (/jtjms-sa\.com/.test(url)) return { action: 'allow' };
    shell.openExternal(url); return { action: 'deny' };
  });
  win.webContents.on('did-finish-load', inject);
  win.loadURL(START_URL);
}

app.whenReady().then(() => {
  Menu.setApplicationMenu(Menu.buildFromTemplate([
    { label: 'JT Tools', submenu: [
      { label: 'Tools menu dobara lagayein', accelerator: 'F2', click: inject },
      { label: 'Reload page', accelerator: 'F5', click: () => win && win.reload() },
      { label: 'JMS home', click: () => win && win.loadURL(START_URL) },
      { label: 'Developer tools', accelerator: 'F12', click: () => win && win.webContents.toggleDevTools() },
      { type: 'separator' }, { role: 'quit' } ] },
    { role: 'editMenu' }, { role: 'viewMenu' }
  ]));
  createWindow();
});
app.on('window-all-closed', () => app.quit());

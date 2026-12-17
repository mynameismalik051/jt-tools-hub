// Sandboxed preload: (1) prompt() polyfill (Electron mein prompt nahi hota), (2) dashboard ke liye chhota "jt" API
const { contextBridge, ipcRenderer, webFrame } = require('electron');
const DASH_ORIGIN = process.env.JT_DASH_ORIGIN || '';

contextBridge.exposeInMainWorld('__jtPrompt', (msg, def) => ipcRenderer.sendSync('jt:prompt', { message: String(msg ?? ''), def: String(def ?? '') }));
try { webFrame.executeJavaScript("window.prompt=function(m,d){var r=window.__jtPrompt(m,d);return r===null||r===undefined?null:r};"); } catch (e) {}

// Argument mein origin nahi, isliye main process "jt:isDash" se poochta hai
if (ipcRenderer.sendSync('jt:isDash')) {
  const listeners = { token: [], state: [], dl: [] };
  ipcRenderer.on('jt:downloaded', (_e, v) => listeners.dl.forEach(f => { try { f(v); } catch (e) {} }));
  ipcRenderer.on('jt:token', (_e, v) => listeners.token.forEach(f => { try { f(v); } catch (e) {} }));
  ipcRenderer.on('jt:state', (_e, v) => listeners.state.forEach(f => { try { f(v); } catch (e) {} }));
  contextBridge.exposeInMainWorld('jt', {
    isDesktop: true,
    version: '2.3.0',
    onDownload: cb => { listeners.dl.push(cb); },
    setChromeMode: on => ipcRenderer.invoke('jt:chromeMode', !!on),
    setToken: v => ipcRenderer.invoke('jt:setToken', String(v)),
    getState: () => ipcRenderer.invoke('jt:getState'),
    openJms: () => ipcRenderer.invoke('jt:openJms'),
    refreshJms: () => ipcRenderer.invoke('jt:refreshJms'),
    runInJms: code => ipcRenderer.invoke('jt:runInJms', String(code)),
    onToken: cb => { listeners.token.push(cb); },
    onState: cb => { listeners.state.push(cb); }
  });
}

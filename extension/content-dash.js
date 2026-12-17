// Bridge between the dashboard page (GitHub Pages) and the extension background.
document.documentElement.setAttribute('data-jtx', '1');
window.addEventListener('message', e => {
  if (e.source !== window || e.origin !== location.origin) return;
  const d = e.data; if (!d || d.jtx !== 1 || !d.op) return;
  chrome.runtime.sendMessage({ op: d.op, url: d.url, method: d.method, headers: d.headers, body: d.body, code: d.code })
    .then(r => window.postMessage({ jtx: 2, id: d.id, reply: r }, location.origin))
    .catch(err => window.postMessage({ jtx: 2, id: d.id, reply: { error: String(err && err.message || err) } }, location.origin));
});
chrome.runtime.onMessage.addListener(m => { if (m && m.push) window.postMessage({ jtx: 3, push: m.push, token: m.token, state: m.state }, location.origin); });

// ==UserScript==
// @name         J&T Tools Hub Loader
// @namespace    jt-tools-hub
// @version      1.0.0
// @description  Ek baar install karein. Saare J&T tools GitHub se auto-update hokar chalenge.
// @match        https://*.jtjms-sa.com/*
// @run-at       document-idle
// @grant        GM_xmlhttpRequest
// @grant        GM_getValue
// @grant        GM_setValue
// @grant        unsafeWindow
// @connect      raw.githubusercontent.com
// @updateURL    https://raw.githubusercontent.com/mynameismalik051/jt-tools-hub/main/loader.user.js
// @downloadURL  https://raw.githubusercontent.com/mynameismalik051/jt-tools-hub/main/loader.user.js
// ==/UserScript==
(function () {
    'use strict';
    if (window.top !== window.self || document.getElementById('jt-hub-launcher')) return;

    const BASE = 'https://raw.githubusercontent.com/mynameismalik051/jt-tools-hub/main/';

    // ---- network (cache-bust => hamesha latest code) ----
    function get(path) {
        return new Promise((resolve, reject) => {
            GM_xmlhttpRequest({
                method: 'GET', url: BASE + path + '?t=' + Date.now(), timeout: 20000,
                onload: r => (r.status >= 200 && r.status < 300) ? resolve(r.responseText) : reject(new Error('HTTP ' + r.status + ' ' + path)),
                onerror: () => reject(new Error('Network error ' + path)),
                ontimeout: () => reject(new Error('Timeout ' + path))
            });
        });
    }
    // Live code lao; na mile to last-good cached copy chalao
    async function getCode(tool) {
        const key = 'code:' + tool.file;
        try {
            const code = await get(tool.file);
            GM_setValue(key, code);
            return { code, src: 'live' };
        } catch (e) {
            const cached = GM_getValue(key, '');
            if (cached) return { code: cached, src: 'cache (offline)' };
            throw e;
        }
    }

    // ---- page context mein chalao (tools ko page ka fetch/localStorage/Vue chahiye) ----
    function runInPage(code) {
        let blocked = false;
        const onViol = () => { blocked = true; };
        document.addEventListener('securitypolicyviolation', onViol);
        try {
            const s = document.createElement('script');
            s.textContent = code + '\n//# sourceURL=jt-hub-tool.js';
            document.documentElement.appendChild(s);
            s.remove();
        } catch (e) { blocked = true; }
        document.removeEventListener('securitypolicyviolation', onViol);
        if (blocked) (unsafeWindow || window).eval(code);   // CSP fallback
    }

    async function launch(tool, how) {
        setMsg('⏳ ' + tool.name + ' load ho raha hai...');
        try {
            const { code, src } = await getCode(tool);
            runInPage(code);
            setMsg('✅ ' + tool.name + ' v' + tool.version + ' (' + src + ')');
        } catch (e) {
            console.error('[JT Hub]', e);
            setMsg('❌ ' + tool.name + ': ' + (e.message || e));
        }
    }

    // ---- UI: chhota floating button + menu ----
    const css = 'position:fixed;z-index:2147483000;font-family:Segoe UI,Tahoma,sans-serif;font-size:13px;';
    const root = document.createElement('div');
    root.id = 'jt-hub-launcher';
    root.style.cssText = css + 'left:14px;bottom:14px;';
    root.innerHTML =
        '<button id="jth-btn" style="background:#89b4fa;color:#11111b;border:none;border-radius:20px;padding:8px 14px;font-weight:bold;cursor:pointer;box-shadow:0 4px 14px rgba(0,0,0,.4)">🧰 J&T Tools</button>' +
        '<div id="jth-menu" style="display:none;position:absolute;left:0;bottom:44px;width:340px;max-height:70vh;overflow:auto;background:#1e1e2e;color:#cdd6f4;border:1px solid #45475a;border-radius:10px;padding:8px;box-shadow:0 10px 30px rgba(0,0,0,.5)"></div>';
    document.body.appendChild(root);
    const menu = root.querySelector('#jth-menu');
    root.querySelector('#jth-btn').onclick = () => { menu.style.display = menu.style.display === 'none' ? 'block' : 'none'; };
    let msgEl;
    function setMsg(t) { if (msgEl) msgEl.textContent = t; }

    async function init() {
        menu.innerHTML = '<div style="padding:6px;color:#a6adc8">Tools list la raha hoon...</div>';
        let reg;
        try { reg = JSON.parse(await get('registry.json')); GM_setValue('registry', JSON.stringify(reg)); }
        catch (e) { const c = GM_getValue('registry', ''); if (!c) { menu.innerHTML = '<div style="padding:6px;color:#f38ba8">❌ ' + e.message + '</div>'; return; } reg = JSON.parse(c); }

        const tools = reg.tools.filter(t => t.type === 'script');
        menu.innerHTML = '<div style="padding:4px 6px 8px;color:#89b4fa;font-weight:bold">' + (reg.hubName || 'Tools') + '</div>';
        tools.forEach(t => {
            const b = document.createElement('button');
            b.style.cssText = 'display:block;width:100%;text-align:left;background:#181825;color:#cdd6f4;border:1px solid #313244;border-radius:8px;padding:8px;margin-bottom:6px;cursor:pointer';
            b.innerHTML = '<div style="font-weight:bold"></div><div style="font-size:11px;color:#a6adc8;margin-top:2px"></div>';
            b.firstChild.textContent = (t.icon || '🔧') + ' ' + t.name + '  · v' + t.version;
            b.lastChild.textContent = t.desc || '';
            b.onclick = () => launch(t);
            menu.appendChild(b);
        });
        msgEl = document.createElement('div');
        msgEl.style.cssText = 'padding:6px;font-size:11px;color:#a6adc8;border-top:1px solid #313244;margin-top:4px';
        msgEl.textContent = 'Updated: ' + (reg.updated || '-');
        menu.appendChild(msgEl);

        // auto-run tools (jaise Pickup Assigner)
        tools.filter(t => t.run === 'auto').forEach(t => launch(t));
    }
    init();
})();

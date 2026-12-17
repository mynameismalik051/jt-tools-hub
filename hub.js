// J&T Tools Hub — bookmark version (Tampermonkey ke bina). Page context mein chalta hai.
(function () {
    'use strict';
    const old = document.getElementById('jt-hub-launcher');
    if (old) { old.remove(); }

    const BASE = 'https://raw.githubusercontent.com/mynameismalik051/jt-tools-hub/main/';
    const store = {
        get: (k, d) => { try { const v = localStorage.getItem('jthub:' + k); return v === null ? d : v; } catch (e) { return d; } },
        set: (k, v) => { try { localStorage.setItem('jthub:' + k, v); } catch (e) {} }
    };
    const NF = window.__NATIVE_FETCH__ || window.fetch.bind(window);

    async function get(path) {
        const ctl = new AbortController(); const tm = setTimeout(() => ctl.abort(), 20000);
        try {
            const r = await NF(BASE + path + '?t=' + Date.now(), { signal: ctl.signal, cache: 'no-store' });
            if (!r.ok) throw new Error('HTTP ' + r.status + ' ' + path);
            return await r.text();
        } finally { clearTimeout(tm); }
    }
    async function getCode(tool) {
        const key = 'code:' + tool.file;
        try { const code = await get(tool.file); store.set(key, code); return { code, src: 'live' }; }
        catch (e) { const c = store.get(key, ''); if (c) return { code: c, src: 'cache (offline)' }; throw e; }
    }
    function runInPage(code) {
        let blocked = false;
        const onViol = () => { blocked = true; };
        document.addEventListener('securitypolicyviolation', onViol);
        try { const s = document.createElement('script'); s.textContent = code + '\n//# sourceURL=jt-hub-tool.js'; document.documentElement.appendChild(s); s.remove(); }
        catch (e) { blocked = true; }
        document.removeEventListener('securitypolicyviolation', onViol);
        if (blocked) (0, eval)(code);
    }
    async function launch(tool, auto) {
        setMsg('⏳ ' + tool.name + ' load ho raha hai...');
        try { const { code, src } = await getCode(tool); runInPage(code); setMsg('✅ ' + tool.name + ' v' + tool.version + ' (' + src + ')'); if (!auto) menu.style.display = 'none'; }
        catch (e) { console.error('[JT Hub]', e); setMsg('❌ ' + tool.name + ': ' + (e.message || e)); }
    }

    const root = document.createElement('div');
    root.id = 'jt-hub-launcher';
    root.style.cssText = 'position:fixed;z-index:2147483000;font-family:Segoe UI,Tahoma,sans-serif;font-size:13px;left:14px;bottom:14px;';
    root.innerHTML =
        '<button id="jth-btn" style="background:#89b4fa;color:#11111b;border:none;border-radius:20px;padding:8px 14px;font-weight:bold;cursor:pointer;box-shadow:0 4px 14px rgba(0,0,0,.4)">🧰 J&T Tools</button>' +
        '<div id="jth-menu" style="display:block;position:absolute;left:0;bottom:44px;width:340px;max-height:70vh;overflow:auto;background:#1e1e2e;color:#cdd6f4;border:1px solid #45475a;border-radius:10px;padding:8px;box-shadow:0 10px 30px rgba(0,0,0,.5)"></div>';
    document.body.appendChild(root);
    const menu = root.querySelector('#jth-menu');
    root.querySelector('#jth-btn').onclick = () => { menu.style.display = menu.style.display === 'none' ? 'block' : 'none'; };
    let msgEl;
    function setMsg(t) { if (msgEl) msgEl.textContent = t; }

    (async function init() {
        menu.innerHTML = '<div style="padding:6px;color:#a6adc8">Tools list la raha hoon...</div>';
        let reg;
        try { reg = JSON.parse(await get('registry.json')); store.set('registry', JSON.stringify(reg)); }
        catch (e) { const c = store.get('registry', ''); if (!c) { menu.innerHTML = '<div style="padding:6px;color:#f38ba8">❌ ' + e.message + '</div>'; return; } reg = JSON.parse(c); }
        const tools = reg.tools.filter(t => t.type === 'script');
        menu.innerHTML = '<div style="padding:4px 6px 8px;color:#89b4fa;font-weight:bold"></div>';
        menu.firstChild.textContent = reg.hubName || 'Tools';
        tools.forEach(t => {
            const b = document.createElement('button');
            b.style.cssText = 'display:block;width:100%;text-align:left;background:#181825;color:#cdd6f4;border:1px solid #313244;border-radius:8px;padding:8px;margin-bottom:6px;cursor:pointer';
            b.innerHTML = '<div style="font-weight:bold"></div><div style="font-size:11px;color:#a6adc8;margin-top:2px"></div>';
            b.firstChild.textContent = (t.icon || '🔧') + ' ' + t.name + '  · v' + t.version;
            b.lastChild.textContent = t.desc || '';
            b.onclick = () => launch(t, false);
            menu.appendChild(b);
        });
        msgEl = document.createElement('div');
        msgEl.style.cssText = 'padding:6px;font-size:11px;color:#a6adc8;border-top:1px solid #313244;margin-top:4px';
        msgEl.textContent = 'Updated: ' + (reg.updated || '-');
        menu.appendChild(msgEl);
        tools.filter(t => t.run === 'auto').forEach(t => launch(t, true));
    })();
})();

(function () {
    'use strict';

    // ============================================================
    // 0. Native fetch (our own calls are never hooked)
    // ============================================================
    if (!window.__NATIVE_FETCH__) {
        window.__NATIVE_FETCH__ = window.fetch.bind(window);
    }
    const NATIVE_FETCH = window.__NATIVE_FETCH__;
    const TRACE_URL = 'https://gw.jtjms-sa.com/operatingplatform/read/waybill/trace';
    const LS_KEY = 'jt_live_token_v33';
    const sleep = ms => new Promise(r => setTimeout(r, ms));

    // ============================================================
    // 1. LIVE TOKEN SNIFFER
    //    Website khud jo requests bhejti hai unse naya Authtoken pakad leta hai.
    // ============================================================
    window.__JT_TOK__ = window.__JT_TOK__ || { value: null, at: 0, listeners: [] };

    function setLiveToken(v) {
        if (!v || typeof v !== 'string') return;
        v = v.replace(/^"|"$/g, '').trim();
        if (v.length < 10) return;
        const T = window.__JT_TOK__;
        if (T.value !== v) {
            T.value = v;
            T.at = Date.now();
            try { localStorage.setItem(LS_KEY, JSON.stringify({ v: v, at: T.at })); } catch (e) {}
            T.listeners.slice().forEach(fn => { try { fn(v); } catch (e) {} });
        }
    }

    if (!window.__JT_HOOKED__) {
        window.__JT_HOOKED__ = true;

        const origFetch = window.fetch;
        window.fetch = function (input, init) {
            try {
                let h = init && init.headers;
                if (!h && input && typeof input === 'object' && input.headers) h = input.headers;
                let val = null;
                if (h) {
                    if (typeof h.get === 'function') val = h.get('authtoken');
                    else for (const k in h) { if (k.toLowerCase() === 'authtoken') val = h[k]; }
                }
                if (val) setLiveToken(val);
            } catch (e) {}
            return origFetch.apply(this, arguments);
        };

        const origSetHeader = XMLHttpRequest.prototype.setRequestHeader;
        XMLHttpRequest.prototype.setRequestHeader = function (name, value) {
            try { if (String(name).toLowerCase() === 'authtoken') setLiveToken(value); } catch (e) {}
            return origSetHeader.apply(this, arguments);
        };
    }

    // ---- Page ki apni trace request/response capture (sirf diagnosis ke liye) ----
    if (!window.__JT_TRACE_SNIFF__) {
        window.__JT_TRACE_SNIFF__ = true;
        const isTraceUrl = u => /trace/i.test(String(u || ''));
        const pf = window.fetch;
        window.fetch = function (input, init) {
            const pr = pf.apply(this, arguments);
            try {
                const url = typeof input === 'string' ? input : (input && input.url);
                if (isTraceUrl(url)) {
                    const body = init && typeof init.body === 'string' ? init.body.slice(0, 400) : '';
                    pr.then(r => r.clone().text().then(t => {
                        window.__JT_PAGE_TRACE__ = { url: url, body: body, resp: t.slice(0, 700) };
                    })).catch(() => {});
                }
            } catch (e) {}
            return pr;
        };
        const oOpen = XMLHttpRequest.prototype.open, oSend = XMLHttpRequest.prototype.send;
        XMLHttpRequest.prototype.open = function (m, u) { this.__jt_u = u; return oOpen.apply(this, arguments); };
        XMLHttpRequest.prototype.send = function (b) {
            try {
                if (isTraceUrl(this.__jt_u)) {
                    const body = typeof b === 'string' ? b.slice(0, 400) : '';
                    this.addEventListener('load', () => {
                        try { window.__JT_PAGE_TRACE__ = { url: this.__jt_u, body: body, resp: String(this.responseText || '').slice(0, 700) }; } catch (e) {}
                    });
                }
            } catch (e) {}
            return oSend.apply(this, arguments);
        };
    }

    // ============================================================
    // 2. Storage token hunter (fallback source)
    // ============================================================
    function findTokenInObject(obj, depth = 0) {
        if (!obj || typeof obj !== 'object' || depth > 4) return null;
        for (let key in obj) {
            const lKey = key.toLowerCase();
            if ((lKey.includes('token') || lKey.includes('auth')) && typeof obj[key] === 'string' && obj[key].length > 15) {
                return obj[key];
            }
            if (typeof obj[key] === 'object') {
                const found = findTokenInObject(obj[key], depth + 1);
                if (found) return found;
            }
        }
        return null;
    }

    function getAuthToken() {
        const directKeys = ['Authtoken', 'authtoken', 'token', 'authorization', 'Authorization', 'admin_token', 'user_token'];
        for (let k of directKeys) {
            let val = localStorage.getItem(k) || sessionStorage.getItem(k);
            if (val && val.length > 10) return val.replace(/^"|"$/g, '').trim();
        }
        for (const store of [localStorage, sessionStorage]) {
            for (let i = 0; i < store.length; i++) {
                const k = store.key(i);
                if (k === LS_KEY) continue;
                try {
                    const found = findTokenInObject(JSON.parse(store.getItem(k)));
                    if (found) return found;
                } catch (e) {}
            }
        }
        const match = document.cookie.match(/(?:Authtoken|authtoken|token)=([^;]+)/i);
        if (match && match[1]) return decodeURIComponent(match[1]).trim();
        return null;
    }

    function savedLiveToken() {
        try {
            const o = JSON.parse(localStorage.getItem(LS_KEY));
            return o && o.v ? o.v : null;
        } catch (e) { return null; }
    }

    // ============================================================
    // 2b. FULL CANDIDATE SCANNER (storage + cookies + Vue/Pinia store)
    // ============================================================
    const JWT_RE = /^eyJ[\w-]+\.[\w-]+\.[\w-]*$/;
    function keyScore(key) {
        const k = String(key).toLowerCase();
        let sc = 1;
        if (k.includes('authtoken')) sc += 10;
        else if (k.includes('token')) sc += 6;
        else if (k.includes('auth')) sc += 4;
        else if (k.includes('jwt') || k.includes('session') || k.includes('credential')) sc += 3;
        if (k.includes('refresh') || k.includes('captcha') || k.includes('csrf')) sc -= 5;
        return sc;
    }
    function looksLikeToken(key, val) {
        if (typeof val !== 'string') return false;
        const v = val.replace(/^"|"$/g, '').trim();
        if (v.length < 16 || v.length > 900 || /\s/.test(v) || v.includes('://')) return false;
        return /token|auth|jwt|session|credential|sign/i.test(key) || /^[a-f0-9]{32}$/i.test(v) || JWT_RE.test(v);
    }
    function walkForTokens(obj, path, out, seen, depth) {
        if (!obj || typeof obj !== 'object' || depth > 6 || seen.has(obj)) return;
        seen.add(obj);
        let keys; try { keys = Object.keys(obj); } catch (e) { return; }
        for (const key of keys.slice(0, 300)) {
            let val; try { val = obj[key]; } catch (e) { continue; }
            if (typeof val === 'string') {
                if (looksLikeToken(key, val)) out.push({ v: val.replace(/^"|"$/g, '').trim(), src: path + '.' + key, score: keyScore(key) });
            } else if (val && typeof val === 'object') {
                walkForTokens(val, path + '.' + key, out, seen, depth + 1);
            }
        }
    }
    function collectCandidates() {
        const out = [];
        const seen = new WeakSet();
        const T = window.__JT_TOK__;
        if (T.value) out.push({ v: T.value, src: 'live-hook', score: 100 });
        const sv = savedLiveToken();
        if (sv) out.push({ v: sv, src: 'saved-last-good', score: 90 });
        for (const [name, store] of [['localStorage', localStorage], ['sessionStorage', sessionStorage]]) {
            for (let i = 0; i < store.length; i++) {
                const k = store.key(i);
                if (k === LS_KEY) continue;
                const raw = store.getItem(k);
                if (looksLikeToken(k, raw)) out.push({ v: raw.replace(/^"|"$/g, '').trim(), src: name + '.' + k, score: keyScore(k) });
                try { walkForTokens(JSON.parse(raw), name + '.' + k, out, seen, 0); } catch (e) {}
            }
        }
        document.cookie.split(';').forEach(c => {
            const idx = c.indexOf('=');
            if (idx < 1) return;
            const k = c.slice(0, idx).trim();
            let v = c.slice(idx + 1).trim();
            try { v = decodeURIComponent(v); } catch (e) {}
            if (looksLikeToken(k, v)) out.push({ v: v, src: 'cookie.' + k, score: keyScore(k) });
        });
        try {
            const root = document.querySelector('#app') || document.body.firstElementChild;
            const v2 = root && root.__vue__;
            const v3 = root && root.__vue_app__;
            const store = (v2 && v2.$store) || (v3 && v3.config.globalProperties.$store);
            if (store && store.state) walkForTokens(store.state, 'vuex', out, seen, 0);
            const pinia = v3 && v3.config.globalProperties.$pinia;
            if (pinia && pinia.state && pinia.state.value) walkForTokens(pinia.state.value, 'pinia', out, seen, 0);
        } catch (e) {}
        const best = new Map();
        out.forEach(c => { const o = best.get(c.v); if (!o || c.score > o.score) best.set(c.v, c); });
        return Array.from(best.values()).sort((a, b) => b.score - a.score);
    }

    // ============================================================
    // 3. Chinese status translation
    // ============================================================
    const STATUS_MAP = {
        '派件扫描': 'Delivery scan', '到件扫描': 'Station arrival', '中心到件': 'DC arrival',
        '发件扫描': 'DC sending', '站点发件': 'Station sending', '退件扫描': 'Returned parcel scan',
        '上架扫描': 'Shelving scan', '建包扫描': 'Bagging scan', '拆包扫描': 'Unbagging scan',
        '签收扫描': 'Signed / Delivered', '问题件扫描': 'Abnormal scan', '拒收扫描': 'Rejected scan',
        '留仓扫描': 'Warehouse hold scan', '拦截扫描': 'Interception scan',
        '转运扫描': 'Transfer scan', '分拣扫描': 'Sorting scan'
    };

    function translateStatus(text) {
        if (!text) return 'N/A';
        let translated = text;
        for (const [cn, en] of Object.entries(STATUS_MAP)) {
            if (translated.includes(cn)) translated = translated.replace(new RegExp(cn, 'g'), en);
        }
        return translated;
    }

    // ============================================================
    // 4. UI
    // ============================================================
    ['jt-last-status-panel', 'jt-sla-perfect-panel', 'jt-sla-v37-panel'].forEach(id => {
        const old = document.getElementById(id);
        if (old) old.remove();
    });

    const panel = document.createElement('div');
    panel.id = 'jt-sla-v37-panel';
    panel.style.cssText = `
        position: fixed; top: 20px; right: 20px; z-index: 999999;
        width: 440px; background: #1e1e2e; color: #cdd6f4;
        border-radius: 12px; box-shadow: 0 10px 30px rgba(0,0,0,0.5);
        font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
        padding: 20px; border: 1px solid #45475a; font-size: 13px;
    `;

    panel.innerHTML = `
        <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:8px;">
            <h3 style="margin:0; color:#89b4fa; font-size:16px;">⏱️ J&T 30-Day Pickup SLA Tracker (v39 Date-Only)</h3>
            <button id="jt-close-btn" style="background:none; border:none; color:#f38ba8; font-size:18px; cursor:pointer;">✖</button>
        </div>
        <div id="jt-token-line" style="margin-bottom:10px; padding:6px 8px; border-radius:6px; background:#181825; font-size:12px; color:#a6adc8;">🔑 Token: checking...</div>
        <textarea id="jt-input-bill" placeholder="Paste Waybill Tracking Numbers here (e.g. JTE39000...)"
            style="width:100%; height:110px; background:#181825; color:#a6adc8; border:1px solid #45475a; border-radius:6px; padding:8px; box-sizing:border-box; font-family:monospace; resize:vertical;"></textarea>

        <div style="margin-top:12px; display:flex; gap:8px;">
            <button id="jt-start-btn" style="flex:2; background:#a6e3a1; color:#11111b; font-weight:bold; border:none; padding:10px; border-radius:6px; cursor:pointer;">▶ START 30-DAY SLA TRACKING</button>
            <button id="jt-copy-btn" style="flex:1; background:#89b4fa; color:#11111b; font-weight:bold; border:none; padding:10px; border-radius:6px; cursor:pointer; display:none;">📋 COPY</button>
            <button id="jt-csv-btn" style="flex:1; background:#fab387; color:#11111b; font-weight:bold; border:none; padding:10px; border-radius:6px; cursor:pointer; display:none;">💾 CSV</button>
        </div>

        <div id="jt-progress-container" style="margin-top:12px; display:none;">
            <div style="display:flex; justify-content:space-between; margin-bottom:4px; font-weight:bold; color:#b4befe;">
                <span id="jt-status-text">Processing...</span>
                <span id="jt-percent-text">0%</span>
            </div>
            <div style="width:100%; background:#313244; height:8px; border-radius:4px; overflow:hidden;">
                <div id="jt-progress-bar" style="width:0%; background:#a6e3a1; height:100%; transition:width 0.2s;"></div>
            </div>
        </div>

        <div id="jt-console-log" style="margin-top:10px; max-height:170px; user-select:text; overflow-y:auto; background:#11111b; padding:8px; border-radius:6px; font-family:monospace; font-size:11px; color:#a6adc8;">
            Ready to fetch last statuses.
        </div>
    `;
    document.body.appendChild(panel);
    const $ = id => panel.querySelector('#' + id);
    try {
        const inputBillEl = $('jt-input-bill');
        const savedBills = localStorage.getItem('JT_SLA_SAVED_WAYBILLS');
        if (savedBills) inputBillEl.value = savedBills;
        inputBillEl.addEventListener('input', () => localStorage.setItem('JT_SLA_SAVED_WAYBILLS', inputBillEl.value));
    } catch (e) {}

    let cancelled = false;
    const baseTitle = document.title.replace(/^⚠️ TOKEN NEEDED — /, '');
    $('jt-close-btn').onclick = () => {
        cancelled = true;
        document.title = baseTitle;
        panel.remove();
    };

    const logBox = $('jt-console-log');
    function log(msg, isError = false) {
        const div = document.createElement('div');
        div.style.color = isError ? '#f38ba8' : '#a6adc8';
        div.textContent = `> ${msg}`;
        logBox.appendChild(div);
        logBox.scrollTop = logBox.scrollHeight;
    }

    const tokenLine = $('jt-token-line');
    function setTokenUI(state, msg) {
        const colors = { ok: '#a6e3a1', warn: '#f9e2af', bad: '#f38ba8' };
        tokenLine.style.color = colors[state] || '#a6adc8';
        tokenLine.textContent = msg;
        panel.style.borderColor = state === 'bad' ? '#f38ba8' : '#45475a';
        document.title = state === 'bad' ? '⚠️ TOKEN NEEDED — ' + baseTitle : baseTitle;
    }
    const clock = () => new Date().toLocaleTimeString();

    // jab bhi page naya token bheje, UI update ho jaye
    window.__JT_TOK__.listeners.push(() => {
        if ($('jt-token-line')) setTokenUI('ok', `🟢 Live token updated ${clock()}`);
    });

    // initial token state
    (function initTokenUI() {
        if (window.__JT_TOK__.value) setTokenUI('ok', `🟢 Live token ready (${clock()})`);
        else if (savedLiveToken() || getAuthToken()) setTokenUI('warn', '🟡 Stored token mil gaya (page activity par live token pakad liya jayega)');
        else setTokenUI('warn', '🟡 Abhi token nahi mila — page par koi bhi Inquire/Search karein');
    })();

    // ============================================================
    // 5. Auth helpers + AUTO TOKEN RECOVERY
    // ============================================================
    let PROBE_BILL = null;

    function isAuthError(d) {
        if (!d || typeof d !== 'object') return false;
        if (d.code === 401 || d.code === '401') return true;
        const msg = String(d.msg || d.message || '').toLowerCase();
        return d.succ === false && /token|login|expire|unauthor|session|auth/.test(msg);
    }

    const deadTokens = new Set();
    let lastFail = '';
    function apiHeaders(token) {
        return { 'accept': 'application/json, text/plain, */*', 'Content-Type': 'application/json;charset=UTF-8', 'Authtoken': token, 'lang': 'en_US', 'langtype': 'EN' };
    }
    async function testToken(token, probe) {
        probe = probe || PROBE_BILL;
        if (!token || !probe) return false;
        try {
            const res = await NATIVE_FETCH(TRACE_URL, { method: 'POST', headers: apiHeaders(token), body: JSON.stringify({ billCodeList: [probe] }) });
            const text = await res.text();
            let d = null; try { d = JSON.parse(text); } catch (e) {}
            if (res.status === 401 || res.status === 403 || isAuthError(d)) {
                deadTokens.add(token);
                lastFail = 'HTTP ' + res.status + ' ' + text.slice(0, 160);
                return false;
            }
            if (!res.ok) { lastFail = 'HTTP ' + res.status + ' ' + text.slice(0, 160); return false; }
            return true;
        } catch (e) { lastFail = String(e.message || e); return false; }
    }

    // sab candidates test karke pehla valid token uthata hai
    async function autoFindToken(probe, skipToken, silent) {
        const cands = collectCandidates().filter(c => c.v !== skipToken && !deadTokens.has(c.v)).slice(0, 30);
        if (!cands.length) { if (!silent) log('Koi naya token-jaisa candidate nahi mila (storage/cookie/store).', true); return null; }
        if (!silent) log(cands.length + ' token candidates test kar raha hoon...');
        for (const c of cands) {
            if (cancelled) return null;
            if (await testToken(c.v, probe)) {
                setLiveToken(c.v);
                log('✅ Kaam karne wala token mil gaya (' + c.src + ')');
                return c;
            }
        }
        if (!silent) log('Koi candidate valid nahi. Server ka jawab: ' + lastFail, true);
        return null;
    }

    function waitForNewToken(badToken, timeoutMs) {
        return new Promise(resolve => {
            const T = window.__JT_TOK__;
            if (T.value && T.value !== badToken) return resolve(T.value);
            let timer = null;
            const fn = v => { if (v !== badToken) done(v); };
            function done(v) {
                clearTimeout(timer);
                const i = T.listeners.indexOf(fn);
                if (i > -1) T.listeners.splice(i, 1);
                resolve(v);
            }
            T.listeners.push(fn);
            timer = setTimeout(() => done(null), timeoutMs);
        });
    }

    let refreshPromise = null;
    function refreshToken(badToken) {
        const T = window.__JT_TOK__;
        if (T.value && T.value !== badToken) return Promise.resolve(T.value); // kisi ne naya token pakad liya
        if (refreshPromise) return refreshPromise;

        refreshPromise = (async () => {
            setTokenUI('bad', '🔴 Token expire — naya token khud dhoondh raha hoon...');
            log('Token expire hua. Storage/cookies/store se naya token dhoondh raha hoon...', true);
            let c = await autoFindToken(PROBE_BILL, badToken);
            if (c) { setTokenUI('ok', '🟢 Naya token mil gaya (' + c.src + ') ' + clock()); return c.v; }

            log('⏳ Abhi koi valid token nahi. Page par ek Inquire/Search ya login karein — main har 15 sec rescan karta rahunga aur token milte hi resume ho jaunga.', true);
            setTokenUI('bad', '🔴 Intezar: page par ek Inquire/Search ya login karein — auto resume hoga');
            const deadline = Date.now() + 30 * 60 * 1000; // 30 minute
            let bad = badToken, tick = 0;
            while (!cancelled && Date.now() < deadline) {
                const t = await waitForNewToken(bad, 5000);
                if (t) {
                    if (await testToken(t)) {
                        setLiveToken(t);
                        setTokenUI('ok', '🟢 Fresh token mil gaya ' + clock() + ' — resume');
                        log('✅ Fresh token mil gaya! Kaam resume ho raha hai.');
                        return t;
                    }
                    bad = t;
                }
                if (++tick % 3 === 0) {
                    c = await autoFindToken(PROBE_BILL, badToken, true);
                    if (c) { setTokenUI('ok', '🟢 Token mil gaya (' + c.src + ') ' + clock()); return c.v; }
                }
            }
            return null;
        })();

        refreshPromise.then(() => { refreshPromise = null; }, () => { refreshPromise = null; });
        return refreshPromise;
    }

    // ============================================================
    // 5b. FLEXIBLE TRACE PARSER (response shape badal jaye tab bhi chale)
    // ============================================================
    const BILL_KEYS = ['billCode', 'waybillNo', 'waybillId', 'billcode', 'trackingNo', 'trackingNumber', 'mailNo', 'keyword'];
    function parseTraceRows(root, chunk) {
        const want = new Set(chunk);
        const rowsByBill = new Map();
        const seen = new WeakSet();
        (function walk(n, bill, depth) {
            if (!n || typeof n !== 'object' || depth > 14 || seen.has(n)) return;
            seen.add(n);
            if (Array.isArray(n)) { n.forEach(x => walk(x, bill, depth + 1)); return; }
            let b = bill;
            for (const k of BILL_KEYS) {
                const v = n[k];
                if (typeof v === 'string' && want.has(v.trim())) { b = v.trim(); break; }
            }
            if (n.scanTime !== undefined || n.scanTypeName !== undefined || n.scanNetworkName !== undefined) {
                const key = b || (chunk.length === 1 ? chunk[0] : null);
                if (key) {
                    if (!rowsByBill.has(key)) rowsByBill.set(key, []);
                    rowsByBill.get(key).push(n);
                }
                return;
            }
            for (const k of Object.keys(n)) walk(n[k], b, depth + 1);
        })(root, null, 0);
        return rowsByBill;
    }

    const rowTime = r => String(r.scanTime || '');
    const rowType = r => String(r.scanTypeName || r.scanType || r.statusName || '') + ' ' + String(r.scanTypeNameCN || '');
    function isPickupRow(r) {
        const t = rowType(r);
        if (/fail|no answer|reschedul|cancel|失败|取消/i.test(t)) return false;
        // sirf asli "Pickup scan" (揽收扫描) row; "Pickup order/request" jaisi pehli rows ab count nahi hongi
        return /pick\s*-?\s*up\s*scan|揽收扫描|攬收掃描/i.test(t);
    }

    function buildSlaRow(bill, rows) {
        if (!rows || !rows.length) {
            return { waybill: bill, pickupTime: 'No Trace', daysElapsed: 'N/A', daysRemaining: 'N/A', slaStatus: 'No Trace',
                     status: 'No Trace Found', location: 'N/A', timestamp: 'N/A' };
        }
        const sorted = rows.slice().sort((a, b) => rowTime(a).localeCompare(rowTime(b)));
        const last = sorted[sorted.length - 1];
        const pick = sorted.find(isPickupRow); // sab se pehla pickup scan

        let pickupTime = 'No Pickup Scan', daysElapsed = 'N/A', daysRemaining = 'N/A', slaStatus = 'No Pickup';
        if (pick && pick.scanTime) {
            pickupTime = pick.scanTime;
            const pDate = new Date(String(pickupTime).replace(/-/g, '/'));
            if (!isNaN(pDate.getTime())) {
                // FIX: sirf DATE count hoti hai, time (ghante/minute) ignore.
                // Dono dates ko calendar-day (UTC midnight) mein convert karke farq nikalte hain.
                const today = new Date();
                const d1 = Date.UTC(pDate.getFullYear(), pDate.getMonth(), pDate.getDate());
                const d2 = Date.UTC(today.getFullYear(), today.getMonth(), today.getDate());
                daysElapsed = Math.round((d2 - d1) / 86400000);
                daysRemaining = 30 - daysElapsed;
                slaStatus = daysElapsed > 30 ? '🔴 BREACHED (>30 Days)'
                          : daysElapsed >= 25 ? '🟡 WARNING (25-30 Days)'
                          : '🟢 NORMAL (<25 Days)';
            }
        }
        return {
            waybill: bill, pickupTime: pickupTime, daysElapsed: daysElapsed, daysRemaining: daysRemaining, slaStatus: slaStatus,
            pickupRow: pick ? translateStatus(String(pick.scanTypeName || pick.scanType || 'Pickup')) : 'N/A',
            status: translateStatus(String(last.scanTypeName || last.scanType || last.statusName || 'N/A')),
            location: last.scanNetworkName || last.scantradingName || last.networkName || last.stationName || 'N/A',
            timestamp: last.scanTime || 'N/A'
        };
    }

    let traceMode = 'A';
    let diagLogged = false;

    // ============================================================
    // 6. Batch fetch with retry + auto-resume
    // ============================================================
    async function fetchBatchTrace(billList, mode) {
        let netTries = 0, authTries = 0;
        for (;;) {
            if (cancelled) throw new Error('Cancelled');
            const token = window.__JT_TOK__.value;
            try {
                const response = await NATIVE_FETCH(TRACE_URL, {
                    method: 'POST',
                    headers: apiHeaders(token),
                    body: JSON.stringify(mode === 'B' ? { keywordList: billList, trackingTypeEnum: 'WAYBILL', countryId: '1', source: 1 } : { billCodeList: billList })
                });
                const text = await response.text();
                let resData = null; try { resData = JSON.parse(text); } catch (e) {}
                if (response.status === 401 || response.status === 403 || isAuthError(resData)) {
                    deadTokens.add(token);
                    log('Auth error: HTTP ' + response.status + ' ' + text.slice(0, 120), true);
                    const e = new Error('AUTH'); e.isAuth = true; throw e;
                }
                if (!response.ok) throw new Error('HTTP Error: ' + response.status);
                return resData || {};
            } catch (err) {
                if (err.isAuth) {
                    if (++authTries > 8) throw new Error('Token baar baar fail ho raha hai');
                    const fresh = await refreshToken(token);
                    if (!fresh) throw new Error('Naya token nahi mil saka (timeout)');
                    continue;
                }
                if (++netTries > 3) throw err;
                await sleep(1500 * netTries);
            }
        }
    }

    // ============================================================
    // 7. Main run
    // ============================================================
    let finalResults = [];

    $('jt-start-btn').onclick = () => runTracker().catch(e => {
        log('ERROR: ' + ((e && e.message) || e), true);
        try { $('jt-start-btn').disabled = false; } catch (x) {}
    });

    async function runTracker() {
        const rawText = $('jt-input-bill').value;
        const bills = Array.from(new Set(rawText.split('\n').map(s => s.trim()).filter(Boolean)));

        if (bills.length === 0) {
            alert('Please paste at least one Waybill Tracking Number!');
            return;
        }
        PROBE_BILL = bills[0];
        log('START: ' + bills.length + ' waybills');

        if (!window.__JT_TOK__.value) {
            const c = await autoFindToken(PROBE_BILL, null);
            if (!c) log('Token abhi nahi mila — kaam shuru kar raha hoon, token milte hi chal parega.', true);
        }

        finalResults = [];
        const startBtn = $('jt-start-btn');
        startBtn.disabled = true;
        $('jt-copy-btn').style.display = 'none';
        $('jt-csv-btn').style.display = 'none';

        const progContainer = $('jt-progress-container');
        const progBar = $('jt-progress-bar');
        const statusText = $('jt-status-text');
        const percentText = $('jt-percent-text');
        progContainer.style.display = 'block';
        progBar.style.background = '#a6e3a1';

        const BATCH_SIZE = 100;
        const CONCURRENCY = 6;

        const chunks = [];
        for (let i = 0; i < bills.length; i += BATCH_SIZE) chunks.push(bills.slice(i, i + BATCH_SIZE));

        log(`Starting download for ${bills.length} waybills (${chunks.length} batches)...`);

        const resultMap = new Map();
        const queue = chunks.slice();
        let completed = 0;

        async function worker() {
            while (queue.length && !cancelled) {
                const chunk = queue.shift();
                try {
                    let raw = await fetchBatchTrace(chunk, traceMode);
                    let parsed = parseTraceRows(raw, chunk);
                    if (parsed.size === 0) {
                        const other = traceMode === 'A' ? 'B' : 'A';
                        const raw2 = await fetchBatchTrace(chunk, other);
                        const parsed2 = parseTraceRows(raw2, chunk);
                        if (parsed2.size > 0) {
                            traceMode = other;
                            parsed = parsed2;
                            log('Request format ' + other + ' kaam kar gaya, ab wahi use hoga.');
                        } else if (!diagLogged) {
                            diagLogged = true;
                            log('Trace khali aaya. Hamara jawab: ' + JSON.stringify(raw).slice(0, 300), true);
                            const pt = window.__JT_PAGE_TRACE__;
                            log(pt ? 'Page ki apni request: ' + pt.url + ' | body: ' + pt.body + ' | jawab: ' + pt.resp : 'Page ki apni trace request abhi pakdi nahi: page par ek tracking Inquire karein, phir START dobara dabayein.', true);
                        }
                    }

                    chunk.forEach(billCode => {
                        resultMap.set(billCode, buildSlaRow(billCode, parsed.get(billCode)));
                    });
                } catch (err) {
                    log(`Batch error: ${err.message}`, true);
                    chunk.forEach(billCode => resultMap.set(billCode, {
                        waybill: billCode, status: `ERROR: ${err.message}`, location: 'N/A', timestamp: 'N/A'
                    }));
                } finally {
                    completed++;
                    const pct = Math.round((completed / chunks.length) * 100);
                    progBar.style.width = `${pct}%`;
                    percentText.textContent = `${pct}%`;
                    statusText.textContent = `Processed ${completed}/${chunks.length} Batches`;
                }
            }
        }

        const workers = [];
        for (let i = 0; i < Math.min(CONCURRENCY, chunks.length); i++) workers.push(worker());
        await Promise.all(workers);

        startBtn.disabled = false;
        if (cancelled) return;

        // input order mein results
        finalResults = bills.map(b => resultMap.get(b)).filter(Boolean);
        const errCount = finalResults.filter(r => String(r.status).startsWith('ERROR')).length;
        const cnt = k => finalResults.filter(r => String(r.slaStatus || '').includes(k)).length;
        log('SLA: 🔴 Breached ' + cnt('BREACHED') + ' | 🟡 Warning ' + cnt('WARNING') + ' | 🟢 Normal ' + cnt('NORMAL') + ' | No pickup ' + cnt('No Pickup'));

        if (errCount) {
            progBar.style.background = '#f9e2af';
            log(`⚠️ ${errCount} waybills mein error aaya. START dobara dabayein — token ab theek hai.`, true);
        } else {
            log(`🎉 Successfully processed ${finalResults.length} waybills!`);
        }
        $('jt-copy-btn').style.display = 'block';
        $('jt-csv-btn').style.display = 'block';
    }

    const g = v => (v === undefined || v === null ? 'N/A' : v);
    $('jt-copy-btn').onclick = () => {
        let text = 'Waybill\tPickup Date\tDays Passed\tDays Left (30 SLA)\tSLA Status\tLast Status\tLast Location\tLast Scan Time\tPickup Row Matched\n';
        text += finalResults.map(r => [r.waybill, g(r.pickupTime), g(r.daysElapsed), g(r.daysRemaining), g(r.slaStatus), r.status, r.location, r.timestamp, g(r.pickupRow)].join('\t')).join('\n');
        navigator.clipboard.writeText(text).then(() => alert('✅ Table Copied to Clipboard!'));
    };

    $('jt-csv-btn').onclick = () => {
        let csvContent = '\uFEFFWaybill,Pickup Date,Days Passed,Days Left (30 SLA),SLA Status,Last Status,Last Location,Last Scan Time,Pickup Row Matched\n';
        finalResults.forEach(r => {
            csvContent += [r.waybill, g(r.pickupTime), g(r.daysElapsed), g(r.daysRemaining), g(r.slaStatus), r.status, r.location, r.timestamp, g(r.pickupRow)]
                .map(v => '"' + String(v).replace(/"/g, '""') + '"').join(',') + '\n';
        });
        const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = 'JT_30Day_Pickup_SLA_Report_' + new Date().toISOString().slice(0, 10) + '.csv';
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
    };

    // ---- Panel khulte hi token khud dhoond lo (START se pehle) ----
    (async () => {
        const dummy = 'JTE000000000000';
        if (!PROBE_BILL) PROBE_BILL = dummy;
        const c = await autoFindToken(PROBE_BILL, null);
        if (PROBE_BILL === dummy) PROBE_BILL = null;
        if (c) setTokenUI('ok', '🟢 Token khud mil gaya (' + c.src + ') ' + clock());
        else setTokenUI('warn', '🟡 Token abhi nahi mila — START dabayein, script khud dhoondhti rahegi');
    })();


})();
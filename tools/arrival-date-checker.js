(function () {
    'use strict';

    // ============================================================
    // 0. Settings
    // ============================================================
    const DEFAULT_STATION = 'Al Baha Station';

    // Native fetch (our own calls are never hooked)
    if (!window.__NATIVE_FETCH__) window.__NATIVE_FETCH__ = window.fetch.bind(window);
    const NATIVE_FETCH = window.__NATIVE_FETCH__;
    const TRACE_URL = 'https://gw.jtjms-sa.com/operatingplatform/read/waybill/trace';
    const LS_KEY = 'jt_live_token_v33';          // same token store as the SLA tracker
    const LS_BILLS = 'JT_ARRIVAL_SAVED_WAYBILLS';
    const LS_STATION = 'JT_ARRIVAL_STATION';
    const sleep = ms => new Promise(r => setTimeout(r, ms));

    // ============================================================
    // 1. LIVE TOKEN SNIFFER (same as SLA tracker)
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

    // ============================================================
    // 2. Token candidates (storage + cookies + Vue store)
    // ============================================================
    function savedLiveToken() {
        try { const o = JSON.parse(localStorage.getItem(LS_KEY)); return o && o.v ? o.v : null; } catch (e) { return null; }
    }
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
    // 3. Status translation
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
        let t = text;
        for (const [cn, en] of Object.entries(STATUS_MAP)) if (t.includes(cn)) t = t.replace(new RegExp(cn, 'g'), en);
        return t;
    }

    // ============================================================
    // 4. UI
    // ============================================================
    ['jt-last-arrival-panel'].forEach(id => { const old = document.getElementById(id); if (old) old.remove(); });

    const panel = document.createElement('div');
    panel.id = 'jt-last-arrival-panel';
    panel.style.cssText = `
        position: fixed; top: 20px; right: 20px; z-index: 999999;
        width: 460px; max-height: 92vh; overflow-y: auto; background: #1e1e2e; color: #cdd6f4;
        border-radius: 12px; box-shadow: 0 10px 30px rgba(0,0,0,0.5);
        font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
        padding: 20px; border: 1px solid #45475a; font-size: 13px;
    `;
    panel.innerHTML = `
        <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:8px;">
            <h3 style="margin:0; color:#89b4fa; font-size:16px;">📍 J&T Last Station Arrival Tracker</h3>
            <button id="jt-close-btn" style="background:none; border:none; color:#f38ba8; font-size:18px; cursor:pointer;">✖</button>
        </div>
        <div id="jt-token-line" style="margin-bottom:10px; padding:6px 8px; border-radius:6px; background:#181825; font-size:12px; color:#a6adc8;">🔑 Token: checking...</div>
        <div style="display:flex; gap:8px; align-items:center; margin-bottom:8px;">
            <span style="color:#a6adc8; white-space:nowrap;">Station:</span>
            <input id="jt-station" style="flex:1; background:#181825; color:#cdd6f4; border:1px solid #45475a; border-radius:6px; padding:6px 8px;">
        </div>
        <textarea id="jt-input-bill" placeholder="Paste Waybill Tracking Numbers here (one per line)"
            style="width:100%; height:110px; background:#181825; color:#a6adc8; border:1px solid #45475a; border-radius:6px; padding:8px; box-sizing:border-box; font-family:monospace; resize:vertical;"></textarea>

        <div style="margin-top:12px; display:flex; gap:8px;">
            <button id="jt-start-btn" style="flex:2; background:#a6e3a1; color:#11111b; font-weight:bold; border:none; padding:10px; border-radius:6px; cursor:pointer;">▶ START</button>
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

        <div id="jt-result" style="margin-top:10px;"></div>

        <div id="jt-console-log" style="margin-top:10px; max-height:140px; user-select:text; overflow-y:auto; background:#11111b; padding:8px; border-radius:6px; font-family:monospace; font-size:11px; color:#a6adc8;">
            Ready.
        </div>
    `;
    document.body.appendChild(panel);
    const $ = id => panel.querySelector('#' + id);
    try {
        const inputBillEl = $('jt-input-bill');
        const savedBills = localStorage.getItem(LS_BILLS);
        if (savedBills) inputBillEl.value = savedBills;
        inputBillEl.addEventListener('input', () => localStorage.setItem(LS_BILLS, inputBillEl.value));
        const st = $('jt-station');
        st.value = localStorage.getItem(LS_STATION) || DEFAULT_STATION;
        st.addEventListener('input', () => localStorage.setItem(LS_STATION, st.value));
    } catch (e) {}
    ['keydown', 'keyup', 'keypress'].forEach(ev => panel.addEventListener(ev, e => e.stopPropagation()));

    let cancelled = false;
    $('jt-close-btn').onclick = () => { cancelled = true; panel.remove(); };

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
    }
    const clock = () => new Date().toLocaleTimeString();
    window.__JT_TOK__.listeners.push(() => { if ($('jt-token-line')) setTokenUI('ok', `🟢 Live token updated ${clock()}`); });
    if (window.__JT_TOK__.value) setTokenUI('ok', `🟢 Live token ready (${clock()})`);
    else setTokenUI('warn', '🟡 Checking saved token...');

    // ============================================================
    // 5. Auth helpers + auto token recovery (same as SLA tracker)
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
            if (res.status === 401 || res.status === 403 || isAuthError(d)) { deadTokens.add(token); lastFail = 'HTTP ' + res.status + ' ' + text.slice(0, 160); return false; }
            if (!res.ok) { lastFail = 'HTTP ' + res.status + ' ' + text.slice(0, 160); return false; }
            return true;
        } catch (e) { lastFail = String(e.message || e); return false; }
    }
    async function autoFindToken(probe, skipToken, silent) {
        const cands = collectCandidates().filter(c => c.v !== skipToken && !deadTokens.has(c.v)).slice(0, 30);
        if (!cands.length) { if (!silent) log('No token candidate found yet.', true); return null; }
        if (!silent) log(cands.length + ' token candidates test kar raha hoon...');
        for (const c of cands) {
            if (cancelled) return null;
            if (await testToken(c.v, probe)) { setLiveToken(c.v); log('✅ Kaam karne wala token mil gaya (' + c.src + ')'); return c; }
        }
        if (!silent) log('Koi candidate valid nahi. Server: ' + lastFail, true);
        return null;
    }
    function waitForNewToken(badToken, timeoutMs) {
        return new Promise(resolve => {
            const T = window.__JT_TOK__;
            if (T.value && T.value !== badToken) return resolve(T.value);
            let timer = null;
            const fn = v => { if (v !== badToken) done(v); };
            function done(v) { clearTimeout(timer); const i = T.listeners.indexOf(fn); if (i > -1) T.listeners.splice(i, 1); resolve(v); }
            T.listeners.push(fn);
            timer = setTimeout(() => done(null), timeoutMs);
        });
    }
    let refreshPromise = null;
    function refreshToken(badToken) {
        const T = window.__JT_TOK__;
        if (T.value && T.value !== badToken) return Promise.resolve(T.value);
        if (refreshPromise) return refreshPromise;
        refreshPromise = (async () => {
            setTokenUI('bad', '🔴 Token expire — naya token dhoondh raha hoon...');
            let c = await autoFindToken(PROBE_BILL, badToken);
            if (c) { setTokenUI('ok', '🟢 Naya token mil gaya ' + clock()); return c.v; }
            log('⏳ Page par ek Inquire/Search karein — token milte hi kaam khud resume hoga.', true);
            setTokenUI('bad', '🔴 Intezar: page par ek Inquire/Search karein');
            const deadline = Date.now() + 30 * 60 * 1000;
            let bad = badToken, tick = 0;
            while (!cancelled && Date.now() < deadline) {
                const t = await waitForNewToken(bad, 5000);
                if (t) {
                    if (await testToken(t)) { setLiveToken(t); setTokenUI('ok', '🟢 Fresh token ' + clock() + ' — resume'); return t; }
                    bad = t;
                }
                if (++tick % 3 === 0) {
                    c = await autoFindToken(PROBE_BILL, badToken, true);
                    if (c) { setTokenUI('ok', '🟢 Token mil gaya ' + clock()); return c.v; }
                }
            }
            return null;
        })();
        refreshPromise.then(() => { refreshPromise = null; }, () => { refreshPromise = null; });
        return refreshPromise;
    }

    // ============================================================
    // 6. Trace parser (same as SLA tracker)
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
                if (key) { if (!rowsByBill.has(key)) rowsByBill.set(key, []); rowsByBill.get(key).push(n); }
                return;
            }
            for (const k of Object.keys(n)) walk(n[k], b, depth + 1);
        })(root, null, 0);
        return rowsByBill;
    }

    // ============================================================
    // 7. NEW: last arrival at the chosen station
    // ============================================================
    const rowTime = r => String(r.scanTime || '');
    const rowType = r => String(r.scanTypeName || r.scanType || r.statusName || '') + ' ' + String(r.scanTypeNameCN || '');
    const rowPlace = r => String(r.scanNetworkName || r.scantradingName || r.networkName || r.stationName || '');
    const rowAllText = r => Object.values(r).filter(v => v != null && typeof v !== 'object').join(' | ');
    const norm = s => String(s || '').toLowerCase().replace(/[\s_-]+/g, ' ').trim();

    function isArrivalAt(r, station) {
        const st = norm(station);
        const type = rowType(r);
        // Station arrival (到件扫描). DC arrival (中心到件) is NOT a station arrival.
        const typeOk = /station\s*arrival|arrival\s*scan|到件扫描/i.test(type) && !/中心到件|dc\s*arrival/i.test(type);
        const placeOk = norm(rowPlace(r)) === st || norm(rowPlace(r)).includes(st);
        if (typeOk && placeOk) return true;
        // fallback: description text "The parcel arrived at [Al Baha Station]"
        const esc = station.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        return new RegExp('arrived at\\s*[\\[【]?\\s*' + esc + '\\s*[\\]】]', 'i').test(rowAllText(r));
    }

    function buildRow(bill, rows, station) {
        if (!rows || !rows.length) {
            return { waybill: bill, lastArrival: 'No Trace', arrivals: 0, status: 'No Trace Found', location: 'N/A', timestamp: 'N/A' };
        }
        const sorted = rows.slice().sort((a, b) => rowTime(a).localeCompare(rowTime(b)));
        const last = sorted[sorted.length - 1];
        const arrivals = sorted.filter(r => isArrivalAt(r, station));
        const lastArr = arrivals.length ? arrivals[arrivals.length - 1] : null;
        return {
            waybill: bill,
            lastArrival: lastArr ? rowTime(lastArr) : 'Not arrived',
            arrivals: arrivals.length,
            status: translateStatus(String(last.scanTypeName || last.scanType || last.statusName || 'N/A')),
            location: rowPlace(last) || 'N/A',
            timestamp: last.scanTime || 'N/A'
        };
    }

    // ============================================================
    // 8. Batch fetch with retry + auto-resume (same as SLA tracker)
    // ============================================================
    let traceMode = 'A';
    let diagLogged = false;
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
    // 9. Main run
    // ============================================================
    let finalResults = [];
    let station = DEFAULT_STATION;

    $('jt-start-btn').onclick = () => runTracker().catch(e => {
        log('ERROR: ' + ((e && e.message) || e), true);
        try { $('jt-start-btn').disabled = false; } catch (x) {}
    });

    async function runTracker() {
        station = ($('jt-station').value || DEFAULT_STATION).trim();
        const bills = Array.from(new Set($('jt-input-bill').value.split(/[\s,;]+/).map(s => s.trim().toUpperCase()).filter(Boolean)));
        if (!bills.length) { alert('Please paste at least one tracking number!'); return; }
        PROBE_BILL = bills[0];
        log('START: ' + bills.length + ' waybills · station: ' + station);

        if (!window.__JT_TOK__.value) {
            const c = await autoFindToken(PROBE_BILL, null);
            if (!c) log('Token abhi nahi mila — page par ek Inquire karein, kaam khud chal parega.', true);
        }

        finalResults = [];
        const startBtn = $('jt-start-btn');
        startBtn.disabled = true;
        $('jt-copy-btn').style.display = 'none';
        $('jt-csv-btn').style.display = 'none';
        $('jt-result').innerHTML = '';
        const progBar = $('jt-progress-bar'), statusText = $('jt-status-text'), percentText = $('jt-percent-text');
        $('jt-progress-container').style.display = 'block';
        progBar.style.background = '#a6e3a1';

        const BATCH_SIZE = 100, CONCURRENCY = 6;
        const chunks = [];
        for (let i = 0; i < bills.length; i += BATCH_SIZE) chunks.push(bills.slice(i, i + BATCH_SIZE));
        log(`Downloading ${bills.length} waybills (${chunks.length} batches)...`);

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
                        if (parsed2.size > 0) { traceMode = other; parsed = parsed2; log('Request format ' + other + ' kaam kar gaya.'); }
                        else if (!diagLogged) { diagLogged = true; log('Trace khali aaya: ' + JSON.stringify(raw).slice(0, 300), true); }
                    }
                    chunk.forEach(b => resultMap.set(b, buildRow(b, parsed.get(b), station)));
                } catch (err) {
                    log(`Batch error: ${err.message}`, true);
                    chunk.forEach(b => resultMap.set(b, { waybill: b, lastArrival: 'ERROR', arrivals: '', status: `ERROR: ${err.message}`, location: 'N/A', timestamp: 'N/A' }));
                } finally {
                    completed++;
                    const pct = Math.round((completed / chunks.length) * 100);
                    progBar.style.width = `${pct}%`;
                    percentText.textContent = `${pct}%`;
                    statusText.textContent = `Processed ${completed}/${chunks.length} batches`;
                }
            }
        }
        const workers = [];
        for (let i = 0; i < Math.min(CONCURRENCY, chunks.length); i++) workers.push(worker());
        await Promise.all(workers);
        startBtn.disabled = false;
        if (cancelled) return;

        finalResults = bills.map(b => resultMap.get(b)).filter(Boolean);
        const arrived = finalResults.filter(r => /^\d{4}-/.test(r.lastArrival)).length;
        const notArr = finalResults.filter(r => r.lastArrival === 'Not arrived').length;
        const noTrace = finalResults.filter(r => r.lastArrival === 'No Trace').length;
        const errs = finalResults.filter(r => r.lastArrival === 'ERROR').length;
        log(`✅ Arrived at ${station}: ${arrived} | Not arrived: ${notArr} | No trace: ${noTrace} | Errors: ${errs}`, errs > 0);
        if (errs) progBar.style.background = '#f9e2af';
        renderTable();
        $('jt-copy-btn').style.display = 'block';
        $('jt-csv-btn').style.display = 'block';
        console.table(finalResults);
    }

    function renderTable() {
        const rows = finalResults.slice(0, 300).map(r => {
            const c = /^\d{4}-/.test(r.lastArrival) ? '#a6e3a1' : r.lastArrival === 'ERROR' ? '#f38ba8' : '#f9e2af';
            return `<tr><td style="padding:3px 6px;border-bottom:1px solid #313244">${r.waybill}</td>
                <td style="padding:3px 6px;border-bottom:1px solid #313244;color:${c}">${r.lastArrival}</td>
                <td style="padding:3px 6px;border-bottom:1px solid #313244;text-align:center">${r.arrivals}</td></tr>`;
        }).join('');
        $('jt-result').innerHTML = `<div style="max-height:220px;overflow:auto;background:#181825;border-radius:6px">
            <table style="width:100%;border-collapse:collapse;font-size:12px;color:#cdd6f4">
            <tr><th style="text-align:left;padding:4px 6px;color:#a6adc8">Waybill</th><th style="text-align:left;padding:4px 6px;color:#a6adc8">Last arrival</th><th style="padding:4px 6px;color:#a6adc8">#</th></tr>
            ${rows}</table></div>` + (finalResults.length > 300 ? `<div style="color:#a6adc8;margin-top:4px">Showing first 300 — COPY/CSV has all ${finalResults.length}.</div>` : '');
    }

    const g = v => (v === undefined || v === null ? 'N/A' : v);
    const HEAD = () => ['Waybill', 'Last ' + station + ' Arrival', 'Times Arrived', 'Last Status', 'Last Location', 'Last Scan Time'];
    const rowArr = r => [r.waybill, g(r.lastArrival), g(r.arrivals), g(r.status), g(r.location), g(r.timestamp)];

    $('jt-copy-btn').onclick = () => {
        const text = [HEAD().join('\t'), ...finalResults.map(r => rowArr(r).join('\t'))].join('\n');
        navigator.clipboard.writeText(text).then(() => alert('✅ Copied! Excel mein Ctrl+V karein.'), () => { console.log(text); alert('Copy blocked — Console mein print kar diya.'); });
    };
    $('jt-csv-btn').onclick = () => {
        let csv = '\uFEFF' + HEAD().join(',') + '\n';
        finalResults.forEach(r => { csv += rowArr(r).map(v => '"' + String(v).replace(/"/g, '""') + '"').join(',') + '\n'; });
        const a = document.createElement('a');
        a.href = URL.createObjectURL(new Blob([csv], { type: 'text/csv;charset=utf-8;' }));
        a.download = 'JT_Last_Arrival_' + station.replace(/\s+/g, '_') + '_' + new Date().toISOString().slice(0, 10) + '.csv';
        document.body.appendChild(a); a.click(); document.body.removeChild(a);
    };

    // Find a token as soon as the panel opens
    (async () => {
        const dummy = 'JTE000000000000';
        if (!PROBE_BILL) PROBE_BILL = dummy;
        const c = await autoFindToken(PROBE_BILL, null);
        if (PROBE_BILL === dummy) PROBE_BILL = null;
        if (c) setTokenUI('ok', '🟢 Token mil gaya (' + c.src + ') ' + clock());
        else setTokenUI('warn', '🟡 Token abhi nahi mila — page par ek Inquire karein, ya START dabayein');
    })();
})();
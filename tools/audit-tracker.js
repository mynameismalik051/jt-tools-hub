(function () {
    'use strict';
    // J&T Fake Abnormal Detector v14.0 — paste in Console on JMS
    // Result: 100 = OK, 0 = FAKE, MANUAL = proof not clear, check by hand
    if (!window.__NATIVE_FETCH__) window.__NATIVE_FETCH__ = window.fetch.bind(window);
    const NATIVE_FETCH = window.__NATIVE_FETCH__;
    const TRACE_URL = 'https://gw.jtjms-sa.com/operatingplatform/read/waybill/trace';
    const ABN_URL = 'https://gw.jtjms-sa.com/operatingplatform/abnormalPieceScanList/pageList';
    const LS_KEY = 'jt_live_token_v33';
    const sleep = ms => new Promise(r => setTimeout(r, ms));
    const MAX_PICS = 8;        // read up to 8 pictures per abnormal (was 4)
    const MIN_CONF = 55;       // OCR line confidence needed to trust a word

    // ============================================================
    // 1. LIVE TOKEN SNIFFER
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
    // 2. Token candidates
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
                if (k === LS_KEY || /^FAD_/.test(k)) continue;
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
    // 3. Auth helpers + auto token recovery
    // ============================================================
    let PROBE_BILL = null;
    let cancelled = false;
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
        if (!silent) log(cands.length + ' token candidates — testing...');
        for (const c of cands) {
            if (cancelled) return null;
            if (await testToken(c.v, probe)) { setLiveToken(c.v); log('✅ Working token found (' + c.src + ')'); return c; }
        }
        if (!silent) log('No valid token. Server: ' + lastFail, true);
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
            setTokenUI('bad', '🔴 Token expired — looking for a new one...');
            let c = await autoFindToken(PROBE_BILL, badToken);
            if (c) { setTokenUI('ok', '🟢 New token found ' + clock()); return c.v; }
            log('⏳ Do one Inquire/Search on the page — work resumes automatically.', true);
            setTokenUI('bad', '🔴 Waiting: do one Inquire/Search on the page');
            const deadline = Date.now() + 30 * 60 * 1000;
            let bad = badToken, tick = 0;
            while (!cancelled && Date.now() < deadline) {
                const t = await waitForNewToken(bad, 5000);
                if (t) {
                    if (await testToken(t)) { setLiveToken(t); setTokenUI('ok', '🟢 Fresh token ' + clock() + ' — resuming'); return t; }
                    bad = t;
                }
                if (++tick % 3 === 0) {
                    c = await autoFindToken(PROBE_BILL, badToken, true);
                    if (c) { setTokenUI('ok', '🟢 Token found ' + clock()); return c.v; }
                }
            }
            return null;
        })();
        refreshPromise.then(() => { refreshPromise = null; }, () => { refreshPromise = null; });
        return refreshPromise;
    }

    // ============================================================
    // A. Settings & helpers
    // ============================================================
    const LS_SET = 'FAD_SETTINGS', LS_CALLT = 'FAD_CALL_TEMPLATE', LS_CHECKS = 'FAD_CHECKS_V7', LS_BILLS = 'FAD_BILLS', LS_NUMT = 'FAD_NUM_TEMPLATE', LS_UNMT = 'FAD_UNMASK_TEMPLATE';
    const DEF = { minCalls: 2, blockedMinCalls: 3, afterTalkCalls: 1, ringLimit: 15, cutLimit: 5, nightFrom: 21, nightTo: 7, burstCount: 5, burstMin: 10 };
    const DEF_AREAS = 'القنفذة, قنفذه, الباحة, بلجرشي, المخواة, العقيق, قلوة, المندق, الحجرة, غامد, الجلمة, Qunfudhah, Qunfudah, Baha, Baljurashi, Makhwah, Aqiq, Qilwah, Mandaq';
    const defaultWorkers = () => Math.max(2, Math.min(4, (navigator.hardwareConcurrency || 4) - 2));
    let SET = Object.assign({}, DEF);
    try { Object.assign(SET, JSON.parse(localStorage.getItem(LS_SET) || '{}')); } catch (e) {}
    Object.keys(DEF).forEach(k => { if (typeof SET[k] !== 'number' || isNaN(SET[k])) SET[k] = DEF[k]; });
    if (SET.areas == null) SET.areas = DEF_AREAS;
    if (SET.aiModel == null) SET.aiModel = 'gemini-3.8-flash';
    if (!SET.v114) { if (/^gemini-2\.5/.test(SET.aiModel || '')) SET.aiModel = 'gemini-3.8-flash'; SET.v114 = true; }
    if (SET.geminiKey == null) SET.geminiKey = '';
    // v13.1: the customer answered earlier (morning) but did NOT answer the LAST call (evening) = "No answer" is right: 1 unanswered call after the talk is enough
    if (!SET.v131) { SET.afterTalkCalls = 1; SET.v131 = true; }
    if (!SET.v7) {
        SET.readImages = true; SET.readNA = true; SET.useAI = false; SET.picFake = false;
        SET.workers = defaultWorkers(); SET.v7 = true;
    }
    if (SET.aiFake == null) SET.aiFake = true;
    if (SET.sameDay == null) SET.sameDay = true;
    if (SET.aiAllChats == null) SET.aiAllChats = true;
    if (SET.fastMode == null) SET.fastMode = true;   // v13.4: with a Gemini key, Gemini reads every picture and the slow OCR is skipped
    if (SET.aiPar == null) SET.aiPar = 3;            // v13.4: Gemini cases read at the same time   // v12.9: Gemini reads the MEANING of every chat (Arabic in any wording), not only the hard cases   // v11.6: customer's cancel / reschedule must be written on the audit day
    const saveSet = () => { try { localStorage.setItem(LS_SET, JSON.stringify(SET)); } catch (e) {} };
    saveSet();
    let CHECKS = {};
    try { CHECKS = JSON.parse(localStorage.getItem(LS_CHECKS) || '{}'); } catch (e) {}
    const saveChecks = () => { try { localStorage.setItem(LS_CHECKS, JSON.stringify(CHECKS)); } catch (e) {} };
    const chkKey = c => c.bill + '|' + c.date + '|' + (c.time || '');
    const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
    const nk = k => String(k).toLowerCase().replace(/[^a-z0-9]/g, '');
    const dateStr = d => d.getFullYear() + '-' + String(d.getMonth() + 1).padStart(2, '0') + '-' + String(d.getDate()).padStart(2, '0');
    const todayStr = () => dateStr(new Date());
    // after midnight the work is still "yesterday's": default to the previous day until 6 AM
    const defaultAuditDate = () => { const d = new Date(); if (d.getHours() < 6) d.setDate(d.getDate() - 1); return dateStr(d); };
    const withTimeout = (p, ms, what) => Promise.race([p, new Promise((_, rej) => setTimeout(() => rej(new Error(what + ' timeout (' + Math.round(ms / 1000) + 's)')), ms))]);
    function limiter(n) {
        let active = 0; const q = [];
        const next = () => {
            while (active < n && q.length) {
                const job = q.shift(); active++;
                Promise.resolve().then(job.fn).then(job.res, job.rej).finally(() => { active--; next(); });
            }
        };
        return fn => new Promise((res, rej) => { q.push({ fn: fn, res: res, rej: rej }); next(); });
    }

    // ============================================================
    // B. Learn the Delivery Call Rate request
    // ============================================================
    let callTemplate = null;
    try { callTemplate = JSON.parse(localStorage.getItem(LS_CALLT) || 'null'); } catch (e) {}
    const callLooks = t => t && t.length > 50 && /waiting|courier_?state|courier_?count/i.test(t) && /bill_?code|waybill/i.test(t);
    // v11.7: customer numbers (IB Mgt list: "Receiver phone No." + "Receiver Alternate Phone No.", shown masked, only the last 4 digits)
    let numTemplate = null, NUMS = new Map(), numsLoaded = false, numsBills = '', NUMS_ERR = '';
    try { numTemplate = JSON.parse(localStorage.getItem(LS_NUMT) || 'null'); } catch (e) {}
    const numLooks = t => t && t.length > 50 && /receiverMobilePhone/i.test(t) && /waybillNo/i.test(t) && /"data"\s*:\s*\[/.test(t);
    // the eye icon (unmask) answers with ONE object that holds the FULL numbers: {"data":{"waybillNo":..,"receiverMobilePhone":"+966-5...","receiverTelphone":".."}}
    let unmaskTemplate = null;
    try { unmaskTemplate = JSON.parse(localStorage.getItem(LS_UNMT) || 'null'); } catch (e) {}
    const unmaskLooks = t => {
        if (!t || t.length < 40 || !/receiverMobilePhone/i.test(t) || /"data"\s*:\s*\[/.test(t)) return false;
        try { const d = JSON.parse(t).data; return !!d && typeof d === 'object' && 'receiverMobilePhone' in d && !/\*/.test(String(d.receiverMobilePhone || '') + String(d.receiverTelphone || '')); } catch (e) { return false; }
    };
    function learnUnmask(req) {
        const headers = {};
        Object.keys(req.headers || {}).forEach(k => { if (k.toLowerCase() !== 'authtoken') headers[k] = req.headers[k]; });
        unmaskTemplate = { url: req.url, method: req.method, body: req.body, headers: headers };
        try { localStorage.setItem(LS_UNMT, JSON.stringify(unmaskTemplate)); } catch (e) {}
        numsLoaded = false;
        try { log('📱 Unmask request learned ✔ (the eye icon) — full numbers will be loaded'); } catch (e) {}
    }
    function learnNum(req) {
        const headers = {};
        Object.keys(req.headers || {}).forEach(k => { if (k.toLowerCase() !== 'authtoken') headers[k] = req.headers[k]; });
        numTemplate = { url: req.url, method: req.method, body: req.body, headers: headers };
        try { localStorage.setItem(LS_NUMT, JSON.stringify(numTemplate)); } catch (e) {}
        numsLoaded = false;
        try { log('📱 Customer numbers request learned ✔ (IB Mgt list)'); } catch (e) {}
    }
    function learnCall(req, text) {
        if (unmaskLooks(text)) { learnUnmask(req); return; }
        if (numLooks(text)) { learnNum(req); return; }
        if (!callLooks(text)) return;
        const headers = {};
        Object.keys(req.headers || {}).forEach(k => { if (k.toLowerCase() !== 'authtoken') headers[k] = req.headers[k]; });
        callTemplate = { url: req.url, method: req.method, body: req.body, headers: headers };
        try { localStorage.setItem(LS_CALLT, JSON.stringify(callTemplate)); } catch (e) {}
        if (window.__FAD_UI_CALL__) window.__FAD_UI_CALL__();
    }
    if (!window.__FAD_SNIFF__) {
        window.__FAD_SNIFF__ = true;
        const absUrl = u => { try { return new URL(u, location.href).href; } catch (e) { return String(u); } };
        const pf = window.fetch;
        window.fetch = function (input, init) {
            init = init || {};
            const pr = pf.apply(this, arguments);
            try {
                const req = { url: absUrl(typeof input === 'string' ? input : input && input.url), method: String(init.method || (input && input.method) || 'GET').toUpperCase(), headers: {}, body: typeof init.body === 'string' ? init.body : null };
                try { new Headers(init.headers || (input && input.headers) || {}).forEach((v, k) => (req.headers[k] = v)); } catch (e) {}
                pr.then(r => r.clone().text().then(t => window.__FAD_LEARN__ && window.__FAD_LEARN__(req, t))).catch(() => {});
            } catch (e) {}
            return pr;
        };
        const X = XMLHttpRequest.prototype, oO = X.open, oS = X.send, oH = X.setRequestHeader;
        X.open = function (m, u) { this.__fad = { method: String(m).toUpperCase(), url: absUrl(u), headers: {} }; return oO.apply(this, arguments); };
        X.setRequestHeader = function (k, v) { if (this.__fad) this.__fad.headers[k] = v; return oH.apply(this, arguments); };
        X.send = function (b) {
            if (this.__fad) {
                this.__fad.body = typeof b === 'string' ? b : null;
                this.addEventListener('load', () => {
                    try {
                        const t = this.responseType === '' || this.responseType === 'text' ? this.responseText : this.responseType === 'json' ? JSON.stringify(this.response) : null;
                        if (window.__FAD_LEARN__) window.__FAD_LEARN__(this.__fad, t);
                    } catch (e) {}
                });
            }
            return oS.apply(this, arguments);
        };
    }
    window.__FAD_LEARN__ = learnCall;

    // ============================================================
    // C. Download call records
    // ============================================================
    function findRecords(obj, depth) {
        depth = depth || 0;
        if (!obj || typeof obj !== 'object' || depth > 6) return null;
        let best = null;
        if (Array.isArray(obj)) {
            if (obj.length && obj[0] && typeof obj[0] === 'object' && !Array.isArray(obj[0]) && Object.keys(obj[0]).some(k => /billcode|waybill/.test(nk(k)))) best = obj;
            for (const x of obj.slice(0, 3)) { const r = findRecords(x, depth + 1); if (r && (!best || r.length > best.length)) best = r; }
            return best;
        }
        for (const v of Object.values(obj)) { const r = findRecords(v, depth + 1); if (r && (!best || r.length > best.length)) best = r; }
        return best;
    }
    function findTotal(obj, depth) {
        depth = depth || 0;
        if (!obj || typeof obj !== 'object' || depth > 4 || Array.isArray(obj)) return null;
        for (const [k, v] of Object.entries(obj)) if (/^(total|totalcount|totalnum|totalsize|totalrecords)$/.test(nk(k)) && typeof v === 'number') return v;
        for (const v of Object.values(obj)) { const t = findTotal(v, depth + 1); if (t != null) return t; }
        return null;
    }
    function mapCallFields(rec) {
        const keys = Object.keys(rec);
        const f = (tests, not) => { for (const t of tests) { const k = keys.find(k => t.test(nk(k)) && !(not && not.test(nk(k)))); if (k) return k; } return undefined; };
        return {
            bill: f([/^billcode$/, /^waybillno$/, /billcode/, /waybillno/, /waybill/, /trackingno/]),
            courier: f([/^scanusername$/, /^scanuser$/, /couriername/, /dispatchname/, /deliveryname/, /staffname/, /scanuser/], /code|id$|position/),
            called: f([/^courierstate$/, /iscall/, /callstate/, /whethercall/, /courierstate/, /^called$/], /through|connect/),
            through: f([/throughstate/, /whetherconnect/, /isconnect/, /connectstate/, /connected/]),
            wait: f([/maxwaiting/, /maximumwaiting/, /waitingtime/, /waittime/, /ringtime/, /ringduration/, /waiting/], /min|avg|average|latest|last/),
            minWait: f([/minwaiting/, /minimumwaiting/, /minwait/, /minring/]),
            avgWait: f([/avgwaiting/, /averagewaiting/, /avgwait/, /averagewait/, /avgring/]),
            count: f([/couriercount/, /callcount/, /callnum/, /calltimes/, /numberofcalls/, /dialcount/], /wait/),
            // the LONGEST talk ("Maximum Call Duration"), never the minimum / average / latest one
            talk: f([/maxcallduration/, /maximumcallduration/, /maxtalk/, /talktime/, /talkduration/, /callduration/, /conversationtime/, /throughtime/, /connecttime/, /calltime/, /duration/], /wait|ring|count|state|min|avg|average|latest|last/)
        };
    }
    const truthy = v => v === true || v === 1 || /^(1|yes|y|true|是)$/i.test(String(v == null ? '' : v).trim());
    const num = v => {
        const t = String(v == null ? '' : v).trim();
        const m = t.match(/^(\d+):(\d{1,2})(?::(\d{1,2}))?$/);   // hh:mm:ss or mm:ss
        if (m) return m[3] != null ? (+m[1]) * 3600 + (+m[2]) * 60 + (+m[3]) : (+m[1]) * 60 + (+m[2]);
        const n = parseFloat(t.replace(/[^0-9.\-]/g, '')); return isNaN(n) ? 0 : n;
    };
    const PAGE_KEYS = ['current', 'pagenum', 'pageno', 'page', 'pageindex', 'curpage'];
    const SIZE_KEYS = ['size', 'pagesize', 'limit', 'rows', 'pagerows'];
    function shape(t, page, size, date) {
        const r = { url: t.url, method: t.method, body: t.body, headers: Object.assign({}, t.headers) };
        if (date) {
            r.url = r.url.replace(/\d{4}-\d{2}-\d{2}/g, date);
            if (r.body) r.body = r.body.replace(/\d{4}-\d{2}-\d{2}/g, date);
        }
        let changed = false;
        try {
            const u = new URL(r.url);
            for (const [k] of [...u.searchParams]) {
                if (PAGE_KEYS.includes(nk(k))) { u.searchParams.set(k, String(page)); changed = true; }
                if (SIZE_KEYS.includes(nk(k))) { u.searchParams.set(k, String(size)); changed = true; }
            }
            r.url = u.href;
        } catch (e) {}
        if (r.body) {
            try {
                const b = JSON.parse(r.body);
                (function walk(o) {
                    if (!o || typeof o !== 'object') return;
                    for (const k of Object.keys(o)) {
                        if (PAGE_KEYS.includes(nk(k)) && typeof o[k] !== 'object') { o[k] = typeof o[k] === 'string' ? String(page) : page; changed = true; }
                        else if (SIZE_KEYS.includes(nk(k)) && typeof o[k] !== 'object') { o[k] = typeof o[k] === 'string' ? String(size) : size; changed = true; }
                        else if (o[k] && typeof o[k] === 'object') walk(o[k]);
                    }
                })(b);
                r.body = JSON.stringify(b);
            } catch (e) {}
        }
        return { req: r, changed: changed };
    }
    function billKey(body) {
        let found = null;
        (function walk(o, path) {
            if (!o || typeof o !== 'object' || found) return;
            for (const k of Object.keys(o)) {
                const v = o[k], n = nk(k);
                if (/^(billcode|billcodes|billcodelist|waybillno|waybillnos|waybillnolist|waybillid|trackingno|trackingnumber|keywordlist|billnos)$/.test(n) && (typeof v === 'string' || Array.isArray(v))) { found = { path: path.concat(k), array: Array.isArray(v) }; return; }
                if (v && typeof v === 'object' && !Array.isArray(v)) walk(v, path.concat(k));
            }
        })(body, []);
        return found;
    }
    function setPath(o, path, val) { let x = o; for (let i = 0; i < path.length - 1; i++) x = x[path[i]]; x[path[path.length - 1]] = val; }
    async function callRequest(tmpl, page, size, date, bills, bk) {
        const t = Object.assign({}, tmpl);
        if (bills && bk && t.body) {
            try { const b = JSON.parse(t.body); setPath(b, bk.path, bk.array ? bills : bills.join(',')); t.body = JSON.stringify(b); } catch (e) {}
        }
        const { req, changed } = shape(t, page, size, date);
        for (let tries = 0; tries < 4; tries++) {
            if (cancelled) throw new Error('Cancelled');
            const token = window.__JT_TOK__.value;
            const headers = Object.assign({}, req.headers);
            if (token) headers['Authtoken'] = token;
            let res, text;
            try {
                res = await NATIVE_FETCH(req.url, { method: req.method, headers: headers, body: req.method === 'GET' ? undefined : req.body });
                text = await res.text();
            } catch (e) { if (tries >= 2) throw e; await sleep(1500 * (tries + 1)); continue; }
            let json = null; try { json = JSON.parse(text); } catch (e) {}
            if (res.status === 401 || res.status === 403 || isAuthError(json)) {
                deadTokens.add(token);
                const fresh = await refreshToken(token);
                if (!fresh) throw new Error('Token not found');
                continue;
            }
            if (!res.ok || !json) throw new Error('Call data HTTP ' + res.status);
            return { json: json, changed: changed };
        }
        throw new Error('Token keeps failing');
    }
    let CALLS = new Map(), CALL_FIELDS = null, callsDate = '', callsLoaded = false, callsBills = '';
    const callFieldsOk = () => !!(CALL_FIELDS && CALL_FIELDS.bill && CALL_FIELDS.wait && CALL_FIELDS.through);
    async function loadCalls(date, bills) {
        if (!callTemplate) throw new Error('Call Rate request not set');
        const map = new Map();
        let fmap = null, got = 0;
        const add = (recs) => {
            if (!fmap && recs.length) { fmap = mapCallFields(recs[0]); log('📞 Call fields: ' + Object.keys(recs[0]).slice(0, 40).join(', ')); }
            if (!fmap || !fmap.bill) return;
            for (const r of recs) {
                const b = String(r[fmap.bill] || '').trim().toUpperCase();
                if (!b) continue;
                const cur = map.get(b) || { courier: '', called: fmap.called ? 0 : 1, through: 0, wait: 0, count: 0, rows: 0, waits: [] };
                cur.rows++;
                if (fmap.courier && !cur.courier) cur.courier = String(r[fmap.courier] || '').trim();
                if (fmap.called) cur.called = Math.max(cur.called, truthy(r[fmap.called]) ? 1 : 0);
                if (fmap.through) cur.through = Math.max(cur.through, truthy(r[fmap.through]) ? 1 : 0);
                if (fmap.wait) { const wv = num(r[fmap.wait]); cur.wait = Math.max(cur.wait, wv); if (cur.waits.length < 30) cur.waits.push(wv); }
                if (fmap.count) cur.count = Math.max(cur.count, num(r[fmap.count]));
                if (fmap.talk) cur.talk = Math.max(cur.talk || 0, num(r[fmap.talk]));
                if (fmap.minWait && String(r[fmap.minWait] == null ? '' : r[fmap.minWait]).replace(/-/g, '').trim()) cur.minWait = num(r[fmap.minWait]);
                if (fmap.avgWait && String(r[fmap.avgWait] == null ? '' : r[fmap.avgWait]).replace(/-/g, '').trim()) cur.avgWait = num(r[fmap.avgWait]);
                map.set(b, cur);
            }
            got += recs.length;
        };
        let bk = null;
        try { bk = callTemplate.body ? billKey(JSON.parse(callTemplate.body)) : null; } catch (e) {}
        if (bills && bills.length && bk) {
            for (let i = 0; i < bills.length && !cancelled; i += 200) {
                const chunk = bills.slice(i, i + 200);
                let gotChunk = 0;   // FIX: count per chunk (old code mixed totals across chunks)
                for (let page = 1; page <= 20; page++) {
                    const { json, changed } = await callRequest(callTemplate, page, 200, date, chunk, bk);
                    const recs = findRecords(json) || [];
                    const total = findTotal(json);
                    add(recs); gotChunk += recs.length;
                    setCallUI('ok', '📞 Call data: ' + got + ' records…');
                    if (!recs.length || !changed) break;   // FIX: no paging key = stop (no duplicates)
                    if (total != null ? gotChunk >= total : recs.length < 200) break;
                }
            }
        } else {
            let total = null;
            for (let page = 1; page <= 400 && !cancelled; page++) {
                const { json, changed } = await callRequest(callTemplate, page, 500, date, null, null);
                const recs = findRecords(json) || [];
                if (total == null) total = findTotal(json);
                add(recs);
                setCallUI('ok', '📞 Call data: ' + got + (total ? '/' + total : '') + ' records…');
                if (!recs.length || !changed) break;
                if (total != null ? got >= total : recs.length < 500) break;
                await sleep(200);
            }
        }
        // one line per shipment: rebuild each call's ring from max / min / average (exact for 1, 2 and 3 calls)
        map.forEach(cur => {
            if (cur.rows !== 1 || !cur.count) return;
            const n = Math.round(cur.count), mx = cur.wait;
            if (n === 1) cur.waits = [mx];
            else if (n === 2 && cur.minWait != null) cur.waits = [mx, cur.minWait];
            else if (n === 3 && cur.minWait != null && cur.avgWait != null) cur.waits = [mx, Math.max(0, Math.round(cur.avgWait * 3 - mx - cur.minWait)), cur.minWait];
            else if (n > 3 && cur.minWait != null) cur.ringRange = 'max ' + mx + 's, min ' + cur.minWait + 's' + (cur.avgWait != null ? ', avg ' + Math.round(cur.avgWait) + 's' : '');
        });
        CALLS = map; CALL_FIELDS = fmap; callsDate = date; callsLoaded = true; callsBills = bills ? bills.join(',') : '';
        log('📞 Call data ' + date + ': ' + map.size + ' shipments' + (bk && bills ? ' (filtered by tracking)' : ' (whole day)') + (fmap ? ' · mapped ' + JSON.stringify(fmap) : ''));
        if (fmap && !callFieldsOk()) log('⚠️ Call data: ring / connected column not found — "No answer" cases will go to MANUAL', true);
        const multi = [...map.values()].filter(x => x.rows > 1).length;
        log(multi ? '📞 Report has one line per call for ' + multi + ' shipment(s): ring time per call is shown'
            : fmap && fmap.minWait ? '📞 Report gives max + min' + (fmap.avgWait ? ' + average' : '') + ' ring per shipment: ring per call rebuilt for up to ' + (fmap.avgWait ? 3 : 2) + ' calls'
            : '📞 Report gives one line per shipment: only the longest ring ("max ring") is available, not per call');
        return map;
    }

    // ============================================================
    // D. Reason categories
    // ============================================================
    // ---------- Customer numbers from IB Mgt (both numbers, last 4 digits) ----------
    const last4 = v => { const d = String(v == null ? '' : v).replace(/\D/g, ''); return d.length >= 4 ? d.slice(-4) : ''; };
    function numFromRecord(r) {
        const gk = rx => { const k = Object.keys(r).find(k => rx.test(nk(k))); return k ? r[k] : undefined; };
        const bill = String(gk(/^waybillno$/) || '').trim().toUpperCase();
        const p1 = gk(/^receivermobilephone$|^receivermobile$|^receiverphone$/), p2 = gk(/^receivertelphone$|^receiveralternatephone|^alternatephone/);
        return { bill: bill, p1: String(p1 == null ? '' : p1), p2: String(p2 == null ? '' : p2), l1: last4(p1), l2: last4(p2), desc: String(gk(/^abnormaldesc$/) || ''), id: String(gk(/^id$/) || '') };
    }
    // "+966-553403301" / "+966-0508152552" / "00966..." -> 0553403301 / 0508152552
    const localNum = v => { let d = String(v == null ? '' : v).replace(/\D/g, ''); if (d.length < 7) return ''; if (d.startsWith('00')) d = d.slice(2); if (d.startsWith('966')) d = d.slice(3); if (!d.startsWith('0')) d = '0' + d; return d; };
    // one unmask call per shipment: the sample tracking number (and the long record id, if the request has one) inside the learned request are swapped for this shipment's
    // Saudi mobile = 05xxxxxxxx (+9665xxxxxxxx). A full registered number that is not like that (e.g. +9663…, +92…, wrong length) is a real wrong number.
    const isSaudiMobile = v => /^05\d{8}$/.test(String(v || ''));
    function badRegNumbers(bill) {
        const n = NUMS.get(bill); if (!n) return null;
        const full = [n.f1, n.f2].filter(Boolean).filter((x, i, a) => a.indexOf(x) === i);   // only FULL (unmasked) numbers can be judged
        if (!full.length) return null;
        const bad = full.filter(x => !isSaudiMobile(x));
        return { all: bad.length === full.length, bad: bad, full: full };
    }
    async function unmaskOne(bill, n) {
        const raw = String(unmaskTemplate.url || '') + ' ' + String(unmaskTemplate.body || '');
        const hasId = /\b\d{15,}\b/.test(raw.replace(/[A-Z]{3}\d{12,}/g, ''));
        if (hasId && !n.id) return false;   // the request needs the record id and it is unknown: never send the sample's id
        const sub = s => s == null ? s : String(s).replace(/[A-Z]{3}\d{12,}/g, bill).replace(/(?<![A-Za-z\d])\d{15,}(?!\d)/g, n.id);
        const t = Object.assign({}, unmaskTemplate, { url: sub(unmaskTemplate.url), body: sub(unmaskTemplate.body) });
        const { json } = await callRequest(t, 1, 20, null, null, null);
        const d = json && json.data;
        if (!d || typeof d !== 'object' || String(d.waybillNo || '').toUpperCase() !== bill) return false;   // answer is for another shipment: discard
        n.f1 = localNum(d.receiverMobilePhone); n.f2 = localNum(d.receiverTelphone);
        n.raw1 = String(d.receiverMobilePhone || ''); n.raw2 = String(d.receiverTelphone || '');
        if (n.f1) n.l1 = last4(n.f1); if (n.f2) n.l2 = last4(n.f2);
        return true;
    }
    async function unmaskAll(map) {
        const todo = [...map.values()].filter(n => n.bill), lim = limiter(4);
        let done = 0, ok = 0, fail = 0;
        await Promise.all(todo.map(n => lim(async () => {
            if (cancelled) return;
            try { if (await unmaskOne(n.bill, n)) ok++; else fail++; } catch (e) { fail++; if (fail <= 3) log(n.bill + ': unmask failed — ' + e.message, true); }
            done++; if (done % 5 === 0 || done === todo.length) setCallUI('ok', '📱 Full numbers: ' + done + '/' + todo.length);
        })));
        log('📱 Full numbers loaded for ' + ok + '/' + todo.length + ' shipments' + (fail ? ' · ' + fail + ' not unmasked (shown as last 4 digits)' : ''), !!fail);
    }
    // no unmask request yet: click an eye icon on the IB Mgt table by itself, the sniffer learns the request it makes
    async function autoLearnUnmask() {
        if (unmaskTemplate) return true;
        const cands = [];
        const add = el => { if (el && !cands.includes(el)) cands.push(el); };
        document.querySelectorAll('td, .el-table__body td, [role="gridcell"]').forEach(td => {
            if (!/\*{2,}|\d\*+|\*+\d/.test(td.textContent || '')) return;
            td.querySelectorAll('[class*="eye"], [class*="view"], [class*="show"], i, svg, button, span').forEach(e => {
                const c = String(e.getAttribute('class') || '') + ' ' + String(e.getAttribute('title') || '') + ' ' + String(e.getAttribute('aria-label') || '') + ' ' + (e.innerHTML || '').slice(0, 200);
                if (/eye|view|show|display|visible|look/i.test(c)) add(e);
            });
        });
        if (!cands.length) { log('📱 Eye icon not found on this page. Open Station Management > IB Mgt, Inquire, then run again (or click one eye icon yourself).', true); return false; }
        for (const el of cands.slice(0, 4)) {
            try { el.click(); } catch (e) {}
            for (let t = 0; t < 12 && !unmaskTemplate; t++) await sleep(250);
            if (unmaskTemplate) return true;
        }
        log('📱 Clicked the eye icon but no unmask request was seen. Click one eye icon yourself once (panel open).', true);
        return false;
    }
    // v13.2: the learned IB Mgt request still has the date range of the day it was learned. Move that range to the audit date:
    // from 14 days before (the parcel can arrive days earlier) to the day after. The time part of each date stays as it was.
    function widenDates(t, date) {
        if (!date || !/^\d{4}-\d{2}-\d{2}$/.test(date)) return t;
        const shift = d => { const x = new Date(date + 'T00:00:00Z'); x.setUTCDate(x.getUTCDate() + d); return x.toISOString().slice(0, 10); };
        const from = shift(-14), to = shift(1);
        const fix = str => {
            if (!str) return str;
            const all = [...String(str).matchAll(/\d{4}-\d{2}-\d{2}/g)];
            if (all.length < 2) return str;
            const first = all[0].index, last = all[all.length - 1].index;
            return str.slice(0, first) + from + str.slice(first + 10, last) + to + str.slice(last + 10);
        };
        const u = fix(t.url), b = fix(t.body);
        return (u === t.url && b === t.body) ? t : Object.assign({}, t, { url: u, body: b });
    }
    // v13.3: one GET per shipment to the same request the eye icon in IB Mgt makes. It gives BOTH full numbers directly,
    // needs no "Set Customer numbers request", no date range and no IB Mgt list. 6 shipments at once.
    const SENS_URL = 'https://gw.jtjms-sa.com/networkmanagement/dispatchWaybill/getSensitiveData?waybillNo=';
    const SENS_HEADERS = { 'accept': 'application/json, text/plain, */*', 'content-type': 'application/json;charset=utf-8', 'lang': 'en_US', 'langtype': 'EN', 'routename': 'dispatchWaybill',
        'routernamelist': '%E7%BD%91%E7%82%B9%E7%BB%8F%E8%90%A5%3E%E8%BF%90%E5%8D%95%E7%AE%A1%E7%90%86%3E%E6%B4%BE%E4%BB%B6%E8%BF%90%E5%8D%95%E7%AE%A1%E7%90%86', 'timezone': 'GMT+0300' };
    async function sensOne(bill) {
        const { json } = await callRequest({ url: SENS_URL + encodeURIComponent(bill), method: 'GET', body: null, headers: SENS_HEADERS }, 1, 20, null, null, null);
        const d = json && json.data;
        if (!d || typeof d !== 'object') return null;
        if (d.waybillNo && String(d.waybillNo).trim().toUpperCase() !== bill) return null;   // answer for another shipment: discard
        let p1 = d.receiverMobilePhone, p2 = d.receiverTelphone;
        if (p1 == null && p2 == null) { const ks = Object.keys(d).filter(k => /receiver/i.test(k) && /mobile|phone|tel/i.test(k)); p1 = d[ks[0]]; p2 = d[ks[1]]; }
        if (p1 == null && p2 == null) return null;
        const n = { bill: bill, p1: String(p1 == null ? '' : p1), p2: String(p2 == null ? '' : p2), raw1: String(p1 == null ? '' : p1), raw2: String(p2 == null ? '' : p2), desc: '', id: '' };
        n.f1 = localNum(p1); n.f2 = localNum(p2); n.l1 = last4(n.f1 || p1); n.l2 = last4(n.f2 || p2);
        return n;
    }
    async function loadNumbers(bills, date) {
        NUMS_ERR = '';
        const map = new Map(), lim = limiter(6);
        let done = 0, firstErr = '';
        await Promise.all(bills.map(b => lim(async () => {
            if (cancelled) return;
            try { const n = await sensOne(b); if (n) map.set(b, n); } catch (e) { if (!firstErr) firstErr = e.message; }
            done++; setCallUI('ok', '📱 Customer numbers ' + done + '/' + bills.length + '…');
        })));
        // shipments the direct request did not answer: the old IB Mgt list request, if one was learned
        const left = bills.filter(b => !map.has(b));
        if (left.length && numTemplate && numTemplate.body) { try { const m2 = await loadNumbersIbm(left, date); m2.forEach((v, k) => { if (!map.has(k)) map.set(k, v); }); } catch (e) { log('📱 IB Mgt list: ' + e.message, true); } }
        NUMS = map; numsLoaded = true;
        const two = [...map.values()].filter(x => x.l1 && x.l2 && x.l1 !== x.l2).length, miss = bills.filter(b => !map.has(b)).length;
        log('📱 Customer numbers: ' + map.size + '/' + bills.length + ' shipments (full numbers), ' + two + ' with 2 different numbers' + (miss ? ' · ' + miss + ' not found' + (firstErr ? ' (' + firstErr + ')' : '') : ''), !!miss);
        if (!map.size && firstErr) throw new Error(firstErr);
        return map;
    }
    async function loadNumbersIbm(bills, date) {
        if (!numTemplate) throw new Error('Numbers request not set');
        NUMS_ERR = '';
        let bk = null; try { bk = numTemplate.body ? billKey(JSON.parse(numTemplate.body)) : null; } catch (e) {}
        if (!bk) throw new Error('tracking number field not found in the learned IB Mgt request');
        const map = new Map();
        const fetchSet = async (tmpl, list) => {
            for (let i = 0; i < list.length && !cancelled; i += 200) {
                const chunk = list.slice(i, i + 200);
                for (let page = 1; page <= 10; page++) {
                    const { json, changed } = await callRequest(tmpl, page, 200, null, chunk, bk);   // date = null: the dates were set by widenDates
                    const recs = findRecords(json) || [];
                    recs.forEach(r => { const n = numFromRecord(r); if (n.bill && !map.has(n.bill)) map.set(n.bill, n); });
                    setCallUI('ok', '📱 Customer numbers: ' + map.size + ' shipments…');
                    if (recs.length < 200 || !changed) break;
                }
            }
        };
        const wide = widenDates(numTemplate, date);
        try { await fetchSet(wide, bills); } catch (e) { log('📱 Numbers with the audit-date range failed (' + e.message + ') — trying the request as learned', true); }
        const left = bills.filter(b => !map.has(b));
        if (left.length && wide !== numTemplate) { try { await fetchSet(numTemplate, left); } catch (e) { log('📱 ' + e.message, true); } }
        { const noField = [...map.values()].filter(n => !n.p1 && !n.p2).length; if (noField) log('📱 ' + noField + ' shipment(s) found in IB Mgt but without a phone field (the phone field names are not recognised)', true); }
        if (!unmaskTemplate && map.size) { try { await autoLearnUnmask(); } catch (e) {} }
        if (unmaskTemplate && map.size) await unmaskAll(map);
        NUMS = map; numsLoaded = true; numsBills = bills.join(',');
        const two = [...map.values()].filter(x => x.l1 && x.l2 && x.l1 !== x.l2).length;
        const miss = bills.filter(b => !map.has(b)).length;
        log('📱 Customer numbers: ' + map.size + '/' + bills.length + ' shipments found, ' + two + ' with 2 different numbers' + (miss ? ' · ' + miss + ' not found (check the date filter of the learned request)' : ''), !!miss);
        return map;
    }
    const NA_RX = /no\s*answer|unanswer|not\s*answer|无人接听|未接/i;
    // 44 Customer rejection group: cancelled with seller, open package, no longer required, no money, duplicate, out of city, damaged, not as expected, no reason for reject
    const CANCEL_RX = /cancel|no\s*longer|not\s*required|refus|reject|don.?t\s*want|no\s*money|duplicate|out\s*of\s*(?:city|town)|damaged|not\s*as\s*expected|open\s*package|拒/i;
    // 16 Reschedule group: unsuitable time, not home, holiday, office closed, no reason for reschedule
    const RESCH_RX = /resched|postpone|appointment|another\s*(day|time)|delay|unsuitable|not\s*(?:at\s*)?home|holiday|office\s*closed|约/i;
    // 90 Bad address group: change address, unclear address, address correct / not courier area
    const ADDR_RX = /address|area|location|not\s*courier|改/i;
    const WRONG_RX = /wrong\s*number|wrong\s*no\b|رقم\s*(?:غلط|خطا|خاطئ)|错号/i;
    // "Call rejected by customer" and "Switch off": only the calls are checked
    const REJECT_RX = /call\s*(?:was\s*)?(?:rejected|declined|cut|hung)|rejected\s*(?:by\s*)?(?:the\s*)?customer|customer\s*(?:rejected|declined|cut)\s*(?:the\s*)?call|switch(?:ed)?\s*off|phone\s*(?:is\s*)?off|powered\s*off|رفض\s*(?:المكالمه|الاتصال)|مغلق|مقفل|拒接|关机/i;
    const SILENT_RX = /silent|no\s*response\s*(?:after|on)\s*(?:connect|answer)|صامت|سكوت|无应答/i;
    const BLOCKED_RX = /block|barred|محظور|حظر|黑名单/i;
    function category(reason) {
        if (WRONG_RX.test(reason)) return 'WRONG';
        if (REJECT_RX.test(reason)) return 'REJECT';
        if (SILENT_RX.test(reason)) return 'SILENT';
        if (BLOCKED_RX.test(reason)) return 'BLOCKED';
        if (NA_RX.test(reason)) return 'NA';
        if (CANCEL_RX.test(reason)) return 'CANCEL';
        if (RESCH_RX.test(reason)) return 'RESCH';
        if (ADDR_RX.test(reason)) return 'ADDR';
        return 'OTHER';
    }
    const QUESTION = {
        NA:     { q: 'Asked customer: did a call come?',            yes: 'Yes, call came',      no: 'No call',            yesTxt: 'call was received',          noTxt: 'no call received' },
        CANCEL: { q: 'Asked customer: did you cancel?',             yes: 'Yes, cancelled',      no: 'No, did not cancel', yesTxt: 'confirmed cancel',           noTxt: 'did NOT cancel' },
        RESCH:  { q: 'Asked customer: did you ask to reschedule?', yes: 'Yes, rescheduled',    no: 'No',                 yesTxt: 'confirmed reschedule',       noTxt: 'did NOT ask to reschedule' },
        ADDR:   { q: 'Asked customer: is the address the problem?', yes: 'Yes, address issue', no: 'No, address is fine', yesTxt: 'confirmed address issue',  noTxt: 'address was fine' },
        REJECT: { q: 'Asked customer: did you reject the calls?',  yes: 'Yes, I rejected',    no: 'No call came',       yesTxt: 'confirmed rejecting the calls', noTxt: 'said no call came' },
        SILENT: { q: 'Asked customer: did you answer the call?',  yes: 'Yes, answered',      no: 'No call came',       yesTxt: 'confirmed answering',           noTxt: 'said no call came' },
        BLOCKED:{ q: 'Asked customer: did you block the number?', yes: 'Yes, blocked',       no: 'No, not blocked',    yesTxt: 'confirmed blocking',            noTxt: 'did NOT block' },
        WRONG:  { q: 'Asked customer: is the number wrong?',      yes: 'Yes, wrong number',  no: 'No, number is mine', yesTxt: 'confirmed wrong number',        noTxt: 'said the number is correct' },
        OTHER:  { q: 'Asked customer: is the reason true?',         yes: 'Yes, true',           no: 'No, not true',       yesTxt: 'confirmed the reason',       noTxt: 'reason NOT true' }
    };
    const WHO = { customer: 'by customer', courier: 'by courier', unknown: 'in picture', maps: 'maps screenshot' };

    // ============================================================
    // E. Decision: OK (100) / FAKE (0) / MANUAL
    // ============================================================
    // calls = [{time: minutes-of-day|null, talk: seconds, out: bool}] -> how many unanswered OUTGOING calls came AFTER the last connected call
    function sequenceFacts(calls) {
        const talks = calls.filter(r => r.talk > 0 && r.time != null);
        if (!talks.length) return { afterTalk: 0, lastTalkAt: '', known: calls.some(r => r.time != null) };
        const lastT = Math.max(...talks.map(r => r.time));
        const hm = t => String(Math.floor(t / 60)).padStart(2, '0') + ':' + String(t % 60).padStart(2, '0');
        const after = calls.filter(r => r.out && r.talk === 0 && r.time != null && r.time > lastT);
        return { afterTalk: after.length, lastTalkAt: hm(lastT), lastCallAt: after.length ? hm(Math.max(...after.map(r => r.time))) : '', known: true };
    }
    const fmtDur = s => s === 1 ? 'connected (time unreadable)' : s >= 60 ? Math.floor(s / 60) + 'm ' + (s % 60) + 's' : s + 's';
    function picLine(it, i) {
        const p = 'Pic' + (i + 1) + ' (' + it.kind + '): ';
        if (it.ai != null) return p + (it.ai || 'no description');
        if (it.kind === 'not opened') return p + 'could not open — ' + (it.err || '');
        if (it.empty) return p + 'no readable text';
        const f = [];
        if (it.kind === 'call log') f.push((it.callsToday ? it.callsToday + ' outgoing call(s) today, ' : '') + (it.talkSec > 0 ? (it.durUnknown ? 'call CONNECTED (duration too small to read)' : 'talked ' + fmtDur(it.talkSec) + (it.lastTalkAt ? ' at ' + it.lastTalkAt : '')) + (it.afterTalk ? ', then ' + it.afterTalk + ' call(s) not answered' : '') : 'no answer (no call duration)'));
        if (it.kind === 'app screen') f.push(it.badNumber ? 'customer number ' + it.badNumber + ' is NOT a Saudi number' : 'customer numbers look valid');
        if (it.old) f.push('old date (yesterday)');
        if (it.staleDate) f.push(/^an earlier day/.test(it.staleDate) ? 'customer message is from ' + it.staleDate : 'customer message dated ' + it.staleDate + ' (earlier day)');
        if (it.cancelBy) f.push('cancel written ' + WHO[it.cancelBy]);
        if (it.reschBy) f.push('reschedule written ' + WHO[it.reschBy]);
        if (it.locationBy) f.push('location ' + (it.locationBy === 'maps' ? 'maps screenshot' : 'sent ' + WHO[it.locationBy]));
        if (it.area) f.push('customer wrote area/place');
        if (it.weak && it.weak.length) f.push('blurry text');
        return p + (f.length ? f.join(', ') : 'nothing about the reason found');
    }
    function assess(c) {
        const notes = [], proof = [];
        const call = CALLS.get(c.bill);
        const ev = c.ev, cat = category(c.reason);
        const callOk = callsLoaded && callFieldsOk();
        const companyTalk = !!(callOk && call && call.through >= 1);
        const noCompanyCall = callOk && (!call || (CALL_FIELDS.called && !call.called) || (CALL_FIELDS.count && call.count === 0));
        const wantPics = c.images > 0 && SET.readImages && (cat !== 'NA' || SET.readNA);
        const pending = wantPics && !ev;
        const picsRead = !!(ev && ev.read > 0);
        const picsFailedAll = c.images > 0 && !!ev && !ev.read;
        const imgTalk = picsRead && ev.talkSec > 0 && !ev.old;
        if (ev && ev.items) ev.items.forEach((it, i) => proof.push(picLine(it, i)));
        { const cw = sideWords(c, 'customer'), kw = sideWords(c, 'courier');
          if (cw.orig) proof.push('🗣 Customer wrote: ' + cw.orig + '  →  ' + (cw.en || noTr()));
          if (kw.orig) proof.push('✍ Courier wrote: ' + kw.orig + '  →  ' + (kw.en || noTr())); }
        if (ev && ev.texts && ev.texts.length) proof.push((ev.ai ? '🤖 ' : '📝 ') + ev.texts.join(' · '));
        if (companyTalk) proof.push('Company data: customer answered (connected)');
        if (ev && ev.failed && ev.read) notes.push(ev.failed + ' picture(s) could not be opened');
        if (c.images > MAX_PICS) notes.push('Only first ' + MAX_PICS + ' of ' + c.images + ' pictures read');
        const weakTxt = ev && ev.weak && ev.weak.length ? ' (some text in the pictures was blurry)' : '';
        const talkTxt = companyTalk ? 'customer answered, company call data' + (call.talk ? ', talked ' + fmtDur(call.talk) : '') : imgTalk ? (ev.durUnknown ? 'call log: call connected today' : 'call log: talked ' + fmtDur(ev.talkSec) + ' today') : '';
        const callState = !callsLoaded ? 'call data not loaded' : !callFieldsOk() ? 'call columns not recognised' : !call || !call.called ? 'no call in company app' : companyTalk ? 'connected' : 'company call not connected (ring ' + call.wait + 's)';
        const R = (v, t) => ({ v: v, t: t });
        // Gemini really looks at the picture -> its finding decides. Free OCR can misread -> only MANUAL (unless you switch that on)
        const picSignal = t => (ev && ev.ai && SET.aiFake) ? R('FAKE', t + ' (Gemini read the pictures)')
            : SET.picFake ? R('FAKE', t + ' (OCR only — Gemini did not check)') : R('MANUAL', 'Probably FAKE — ' + t + ' (from picture reading, please confirm)');

        let d = (function () {
            if (cat === 'NA') {
                // customer answered in the chat with cancel / reschedule => "No answer" is the wrong reason
                // (Gemini also tells if it was written TODAY; free OCR cannot see dates, so its finding goes to MANUAL for a look)
                const custSaid = picsRead && (ev.ai ? !!ev.custSaidToday : ((ev.cancelBy === 'customer' || ev.reschBy === 'customer') && ev.custWroteToday !== false));
                const saidWhat = ev && (ev.cancelBy === 'customer' ? 'CANCEL' : 'RESCHEDULE');
                const wrongReason = () => picSignal('customer wrote ' + saidWhat + ' in the chat TODAY, but courier registered "No answer" (wrong reason)');
                if (!callsLoaded) return R('MANUAL', 'Call data not loaded — press "Load call data"');
                if (!callFieldsOk()) return R('MANUAL', 'Call data columns not recognised — cannot judge "No answer"');
                // the customer answered EARLIER (e.g. "come after 4 pm") and then did not pick up the later calls -> No answer is right
                const laterOk = picsRead && ev.talkSec > 0 && (ev.afterTalk || 0) >= SET.afterTalkCalls;
                const laterTxt = () => 'Customer answered earlier at ' + (ev.lastTalkAt || '?') + ' (' + (ev.durUnknown ? 'connected' : fmtDur(ev.talkSec)) + '), but did NOT answer the ' + (ev.afterTalk > 1 ? ev.afterTalk + ' later calls' : 'later call') + (ev.lastCallAt ? ' (last call ' + ev.lastCallAt + ')' : '') + ' — No answer is right';
                // company data says "connected" but the courier's call log for today shows only unanswered calls: the call log (with its times) wins
                const logClean = picsRead && ev.seqKnown && ev.talkSec === 0 && ev.callsToday >= SET.minCalls && (ev.items || []).some(it => it.kind === 'call log');
                const companyTalkTxt = () => 'company data said connected' + (call && call.talk ? ' ' + fmtDur(call.talk) : '');
                if (companyTalk) {
                    if (pending) return R('WAIT', 'Reading pictures…');
                    if (laterOk) return R('OK', laterTxt() + ' (company data: connected)');
                    if (logClean) return Object.assign(R('OK', 'Call log shows ' + ev.callsToday + ' outgoing calls today, none answered — call log trusted (' + companyTalkTxt() + ')'), { verify: !ev.ai });
                    return R('FAKE', 'Marked No answer, but company call data shows the customer ANSWERED' + (call.talk ? ' (talked ' + fmtDur(call.talk) + ')' : '') + (picsRead && ev.talkSec > 0 && ev.afterTalk ? ' — only ' + ev.afterTalk + ' call after the talk (needs ' + SET.afterTalkCalls + ')' : ''));
                }
                if (noCompanyCall) {
                    // no call in the company app: the courier's own call log (picture) can still prove the calls
                    if (pending) return R('WAIT', 'Reading pictures…');
                    if (imgTalk && laterOk) return Object.assign(R('OK', laterTxt()), { verify: !ev.ai });
                    if (imgTalk) return picSignal('Marked No answer, but the call log shows a connected call today (talked ' + fmtDur(ev.talkSec) + (ev.afterTalk ? ', only ' + ev.afterTalk + ' call after it' : ', no call after it') + ')');
                    if (custSaid) return wrongReason();
                    if (picsRead && ev.callsToday >= SET.minCalls) return Object.assign(R('OK', 'No company-app call, but the call log shows ' + ev.callsToday + ' outgoing calls today, none answered'), { verify: !ev.ai });
                    if (picsRead && ev.callsToday > 0) return R('MANUAL', 'Call log shows only ' + ev.callsToday + ' call(s) today (minimum ' + SET.minCalls + ')');
                    if (c.images === 0) return R('FAKE', 'Marked No answer, but no call from the company app and no picture');
                    if (picsFailedAll) return R('MANUAL', 'No company-app call; pictures could not be opened — check by hand');
                    return picSignal('Marked No answer, but no call from the company app and no call log with calls today in the pictures');
                }
                if (SET.cutLimit > 0 && call.wait < SET.cutLimit) return R('FAKE', 'Marked No answer, but the call rang only ' + call.wait + 's — courier cut it');
                if (pending) return R('WAIT', 'Reading pictures…');
                if (imgTalk && laterOk) return Object.assign(R('OK', laterTxt()), { verify: !ev.ai });
                if (imgTalk) return picSignal('Marked No answer, but the call log shows a connected call today (talked ' + fmtDur(ev.talkSec) + (ev.afterTalk ? ', only ' + ev.afterTalk + ' call after it' : ', no call after it') + ')');
                if (custSaid) return wrongReason();
                // "No answer" is decided by the CALLS only. A chat message is not proof the customer answered a call (and chat sides are easy to misread),
                // so it is shown as a note and never changes the result.
                if (picsRead && ev.customerMsgs > 0) notes.push('Picture may show a customer chat message — calls decide "No answer"');
                if (call.wait < SET.ringLimit) return R('MANUAL', 'Short ring: ' + call.wait + 's (limit ' + SET.ringLimit + 's)');
                if (CALL_FIELDS.count && call.count < SET.minCalls) return R('MANUAL', 'Only ' + call.count + ' call(s), minimum is ' + SET.minCalls);
                if (picsFailedAll) notes.push('Pictures could not be opened (company call data is fine)');
                return R('OK', 'Called ' + (CALL_FIELDS.count ? call.count + ' time(s), ' : '') + 'ring ' + call.wait + 's, customer did not answer');
            }
            if (cat === 'WRONG') {
                // WRONG NUMBER: someone wrote "wrong number" in the chat (customer or courier) -> OK; otherwise the call alone is not enough
                const rn = badRegNumbers(c.bill);
                if (rn && rn.all) return R('OK', 'Wrong number is true: the number registered in the system (' + rn.bad.join(' / ') + ') is not a Saudi mobile number (must be 05xxxxxxxx = +9665…)');
                if (rn && rn.bad.length) notes.push('One registered number (' + rn.bad.join(' / ') + ') is not a Saudi mobile number; the other (' + rn.full.filter(x => !rn.bad.includes(x)).join(' / ') + ') is');
                if (pending) return R('WAIT', 'Reading pictures…');
                if (ev && ev.badNumber) return R('OK', 'Wrong number is true: the number is not a Saudi number (' + ev.badNumber + ')');
                if (ev && ev.wrongBy) return R('OK', '"Wrong number" written in the chat (' + (WHO[ev.wrongBy] || ev.wrongBy) + ')');
                if (c.images === 0) return R('FAKE', 'No picture: nothing shows a wrong number');
                if (picsFailedAll) return R('MANUAL', 'Pictures could not be opened — check by hand');
                return picSignal('nothing in the pictures says "wrong number"' + (companyTalk || imgTalk ? ' (a call was connected, but the courier must also write it)' : '') + weakTxt);
            }
            if (cat === 'REJECT' || cat === 'SILENT' || cat === 'BLOCKED') {
                // REJECT  = customer keeps cutting the calls: only the calls are checked (short rings are normal)
                // SILENT  = customer answered but stayed quiet: a connected call with a duration is needed
                // BLOCKED = only the number of calls counts
                const custSaid = picsRead && (ev.ai ? !!ev.custSaidToday : ((ev.cancelBy === 'customer' || ev.reschBy === 'customer') && ev.custWroteToday !== false));
                if (custSaid) return picSignal('customer wrote ' + (ev.cancelBy === 'customer' ? 'CANCEL' : 'RESCHEDULE') + ' in the chat, but courier registered "' + c.reason + '" (wrong reason)');
                if (!callsLoaded) return R('MANUAL', 'Call data not loaded — press "Load call data"');
                if (!callFieldsOk()) return R('MANUAL', 'Call data columns not recognised — cannot check the calls');
                const compCalls = call && call.called ? (CALL_FIELDS.count ? call.count : 1) : 0;
                const picCalls = picsRead ? (ev.callsToday || 0) : 0;
                const calls = Math.max(compCalls, picCalls);
                const callsTxt = calls + ' call(s) (company app ' + compCalls + (picCalls ? ', call log ' + picCalls : '') + ')';
                if (cat === 'SILENT') {
                    if (companyTalk) return R('OK', 'Connected call in company data' + (call.talk ? ', ' + fmtDur(call.talk) : '') + ' — customer answered');
                    if (pending) return R('WAIT', 'Reading pictures…');
                    if (imgTalk) return R('OK', 'Call log shows a connected call today (' + (ev.durUnknown ? 'time too small to read' : fmtDur(ev.talkSec)) + ')');
                    if (c.images === 0) return R('FAKE', 'Marked connected-silent, but no connected call (' + callState + ') and no picture');
                    if (picsFailedAll) return R('MANUAL', 'No connected call in company data; pictures could not be opened');
                    return picSignal('marked connected-silent, but no connected call: ' + callState + ', and no call duration in the pictures');
                }
                const need = cat === 'BLOCKED' ? SET.blockedMinCalls : SET.minCalls;
                const laterOk2 = picsRead && ev.talkSec > 0 && (ev.afterTalk || 0) >= SET.afterTalkCalls;
                const laterTxt2 = () => 'Customer answered at ' + (ev.lastTalkAt || 'earlier') + ' (' + (ev.durUnknown ? 'connected' : fmtDur(ev.talkSec)) + '), then ' + ev.afterTalk + ' later call(s) not connected';
                const logClean2 = picsRead && ev.seqKnown && ev.talkSec === 0 && calls >= need && (ev.items || []).some(it => it.kind === 'call log');
                if (companyTalk) {
                    if (pending) return R('WAIT', 'Reading pictures…');
                    if (laterOk2) return R('OK', laterTxt2() + ' (company data: connected)');
                    if (logClean2) return Object.assign(R('OK', callsTxt + ', none connected — call log trusted (company data said connected' + (call.talk ? ' ' + fmtDur(call.talk) : '') + ')'), { verify: !ev.ai });
                    return R('FAKE', 'Marked "' + c.reason + '", but company call data shows the call was CONNECTED' + (call.talk ? ' (talked ' + fmtDur(call.talk) + ')' : ''));
                }
                if (pending && c.images > 0) return R('WAIT', 'Reading pictures…');
                if (imgTalk && laterOk2) return Object.assign(R('OK', laterTxt2()), { verify: !ev.ai });
                if (imgTalk) return picSignal('marked "' + c.reason + '", but the call log shows a connected call today (talked ' + fmtDur(ev.talkSec) + (ev.afterTalk ? ', only ' + ev.afterTalk + ' call after it' : ', no call after it') + ')');
                if (calls >= need) return Object.assign(R('OK', callsTxt + ', not connected'), { verify: !ev || !ev.ai ? picCalls > compCalls : false });
                if (c.images === 0) return R('FAKE', 'Only ' + callsTxt + ' — minimum ' + need + ', and no picture');
                if (picsFailedAll) return R('MANUAL', 'Only ' + callsTxt + '; pictures could not be opened');
                return picSignal('only ' + callsTxt + ' — minimum ' + need);
            }
            if (cat === 'CANCEL' || cat === 'RESCH') {
                // RULES (cancel and reschedule):
                // 1. customer wrote the SAME thing that was registered            -> OK (one proof is enough)
                //    (reschedule also = a day / "tomorrow" / "I'm not at home" / "travelling")
                // 2. customer wrote the OPPOSITE (cancel <-> reschedule)          -> FAKE, wrong reason
                // 3. customer wrote nothing: courier needs BOTH a connected call AND the same word written by him in the chat -> OK
                //    one of the two missing                                       -> FAKE
                // Findings that depend on reading pictures go through Gemini first (picSignal); with no picture at all it is FAKE directly.
                const word = cat === 'CANCEL' ? 'cancel' : 'reschedule';
                const other = cat === 'CANCEL' ? 'reschedule' : 'cancel';
                if (pending) return R('WAIT', 'Reading pictures…');
                const sameBy = ev ? (cat === 'CANCEL' ? ev.cancelBy : ev.reschBy) : null;
                const otherBy = ev ? (cat === 'CANCEL' ? ev.reschBy : ev.cancelBy) : null;
                const talked = companyTalk || imgTalk;
                // v11.6: the customer's message must be from the AUDIT DAY. A cancel / reschedule written on an earlier day (e.g. yesterday before midnight) is not proof for today.
                if (SET.sameDay && isStaleCust(ev) && (sameBy === 'customer' || otherBy === 'customer')) {
                    const when = ev.staleDate || 'an earlier day', cd = String(c.date);
                    const t = 'customer wrote ' + (sameBy === 'customer' ? word : other) + ' on ' + when + ', not on the audit day ' + cd.slice(8, 10) + '-' + cd.slice(5, 7) + ' (not written today)';
                    if (ev.dateByZoom) notes.push('Date stamp is tiny text read by OCR — please look at the picture to be sure');
                    if (talked) return R('MANUAL', 'Customer wrote ' + (sameBy === 'customer' ? word : other) + ' on ' + when + ' (earlier day), but a call was connected today — check if the customer confirmed it today');
                    return ev.dateSure ? R('FAKE', t.charAt(0).toUpperCase() + t.slice(1)) : picSignal(t);
                }
                if (sameBy === 'customer') return R('OK', 'Customer wrote ' + word + ' in the chat');
                if (otherBy === 'customer') return picSignal('customer wrote ' + other.toUpperCase() + ', but courier registered "' + c.reason + '" (wrong reason)');
                if (c.images === 0) {
                    if (!callOk) return R('MANUAL', 'No picture, and call data not loaded');
                    return R('FAKE', 'No picture: nothing written by the customer, and no ' + word + ' written by the courier' + (talked ? ' (call was connected, but the courier must also write ' + word + ')' : ''));
                }
                if (picsFailedAll) return R('MANUAL', 'Pictures could not be opened (' + (ev.err || '?') + ') — check by hand');
                const courierWrote = sameBy === 'courier' || sameBy === 'unknown';
                if (courierWrote && talked) return R('OK', 'Courier wrote ' + word + ' in the chat AND talked to the customer (' + talkTxt + ')');
                if (!callOk && !imgTalk) return R('MANUAL', (courierWrote ? 'Courier wrote ' + word : 'No ' + word + ' written') + ' — call data not loaded, cannot check the call' + weakTxt);
                if (courierWrote) return picSignal('courier wrote ' + word + ', but there was no connected call with the customer (' + callState + ')');
                if (talked) return picSignal('call was connected (' + talkTxt + '), but nobody wrote ' + word + ' in the chat' + weakTxt);
                return picSignal('no ' + word + ' written by the customer or the courier, and no connected call (' + callState + ')' + weakTxt);
            }
            if (cat === 'ADDR') {
                if (pending) return R('WAIT', 'Reading pictures…');
                if (ev && (ev.locationBy === 'customer' || ev.areaByCustomer)) return R('OK', 'Customer sent location / wrote the area');
                if (ev && ev.locationBy === 'maps') return R('OK', 'Maps screenshot of the customer location');
                if (c.images === 0) return R('FAKE', 'No picture — no customer location or area to prove the address problem');
                if (picsFailedAll) return R('MANUAL', 'Pictures could not be opened (' + (ev.err || '?') + ') — check by hand');
                if (ev && ev.locationBy === 'courier') return picSignal('location was sent by the courier, not by the customer');
                if (ev && ev.locationBy === 'unknown') return R('MANUAL', 'A location is in the picture but the sender is unclear');
                return picSignal('no customer location and no area name written by the customer' + weakTxt);
            }
            // OTHER reasons
            if (!callOk) return R('MANUAL', 'Reason "' + c.reason + '" — call data not loaded');
            if (noCompanyCall) return R('MANUAL', '"' + c.reason + '" without calling the customer from the company app');
            return R('OK', 'Reason "' + c.reason + '" — customer was called (' + callState + ')');
        })();

        // Same picture on several shipments
        if (c.dup > 1) {
            if (d.v === 'OK') d = R('MANUAL', 'Same picture used on ' + c.dup + ' shipments — check if it is the same customer');
            else notes.push('Same picture used on ' + c.dup + ' shipments');
        }
        if (picsRead && ev.old) notes.push('Call log in the picture is from an earlier day');
        if (ev && ev.ocrNoTalk) notes.push('OCR did not see a call duration, Gemini read a connected call twice — please look at the call log');
        const hr = parseInt(String(c.time || '').slice(11, 13), 10);
        if (!isNaN(hr) && (hr >= SET.nightFrom || hr < SET.nightTo)) notes.push('Registered at night ' + c.time.slice(11, 16));
        if (c.burst >= SET.burstCount) notes.push(c.burst + ' abnormals by same courier within ' + SET.burstMin + ' min');
        if (c.earlier && c.earlier.length) notes.push('Earlier the same day (replaced by this one): ' + c.earlier.join(', '));
        if (cat === 'NA' && c.naDays >= 3) notes.push('No answer on ' + c.naDays + ' different days');
        { const nm = NUMS.get(c.bill); if (nm && nm.l1 && nm.l2 && nm.l1 !== nm.l2 && ev && ev.perNumber) [nm.l1, nm.l2].forEach(l => { if (!ev.perNumber[l]) notes.push('Number …' + l + ': no call found in the call-log pictures (the customer has 2 different numbers)'); }); }

        // Customer answer (from your phone check) overrides everything
        const chk = CHECKS[chkKey(c)];
        const Q = QUESTION[cat] || QUESTION.OTHER;
        if (chk === 'no') d = R('FAKE', 'CUSTOMER SAID: ' + Q.noTxt);
        else if (chk === 'yes') d = R('OK', 'Customer ' + Q.yesTxt);
        else if (chk === 'na') notes.push('Customer not reachable');

        if (ev && ev.conflict && d.v === 'FAKE') d = R('MANUAL', 'OCR read the customer writing "' + ev.conflict + '", but Gemini did not see it — please check the picture');
        if (ev && ev.secondFailed && d.v === 'FAKE') d = R('MANUAL', 'Probably fake — ' + d.t.replace(/\s*\(Gemini read the pictures\)/, '') + ' (Gemini\'s second look failed, please confirm)');
        // the call log shows a number next to a call that could not be read for sure: it may be a talk -> never a silent OK
        if (ev && ev.durUncertain && !ev.ai && d.v === 'OK' && /^(NA|REJECT|BLOCKED)$/.test(cat)) {
            if (aiOn()) { notes.push('A call duration in the call log was too small to read — Gemini checks it'); d.verify = true; }
            else d = R('MANUAL', 'A call in the call log shows a duration that is too small to read — check if the customer talked');
        }
        const level = { OK: 'ok', FAKE: 'fake', MANUAL: 'manual', WAIT: 'wait' }[d.v];
        return {
            verify: !!d.verify,   // OK that rests on a call-log picture read by OCR: Gemini double-checks it when available
            verdict: d.v === 'WAIT' ? 'READING' : d.v,
            level: level,
            score: d.v === 'OK' ? 100 : d.v === 'FAKE' ? 0 : '',
            flags: [d.t].concat(notes.map(n => '⚠ ' + n)),
            proof: proof, call: call, cat: cat
        };
    }

    // ============================================================
    // H. Abnormal list
    // ============================================================
    async function apiPost(url, bodyObj) {
        let authTries = 0, netTries = 0;
        for (;;) {
            if (cancelled) throw new Error('Cancelled');
            const token = window.__JT_TOK__.value;
            try {
                const res = await NATIVE_FETCH(url, { method: 'POST', headers: apiHeaders(token), body: JSON.stringify(bodyObj) });
                const text = await res.text();
                let d = null; try { d = JSON.parse(text); } catch (e) {}
                if (res.status === 401 || res.status === 403 || isAuthError(d)) {
                    deadTokens.add(token);
                    if (++authTries > 6) throw new Error('Token fail');
                    const fresh = await refreshToken(token);
                    if (!fresh) throw new Error('Token not found');
                    continue;
                }
                if (!res.ok) throw new Error('HTTP ' + res.status);
                return d || {};
            } catch (e) {
                if (/Token|Cancelled/.test(e.message)) throw e;
                if (++netTries > 3) throw e;
                await sleep(1200 * netTries);
            }
        }
    }
    const KNOWN_R = window.__FAD_KNOWN_R__ || (window.__FAD_KNOWN_R__ = new Set(['Wrong Number', 'No longer required', 'No answer', 'Customer rejected', 'Call rejected by customer', 'Switch off', 'Change address', 'Unclear address', 'Not at home', 'Unsuitable time', 'Cancelled with seller', 'Open package', 'No money', 'Duplicate order', 'Out of city', 'Damaged', 'Not as expected', 'Holiday', 'Office closed']));
    async function fetchAbnormals(bill) {
        const d = await apiPost(ABN_URL, { current: 1, size: 100, waybillId: bill, countryId: '1' });
        const recs = (d.data && (d.data.records || d.data.list || d.data.rows)) || [];
        recs.forEach(x => { const r = String(x.abnormalPieceName || x.probleTypeName || '').trim(); if (r.length > 2) KNOWN_R.add(r); });
        return recs.map(x => ({
            time: String(x.scanTime || x.dataCollectionTime || ''),
            reason: String(x.abnormalPieceName || x.probleTypeName || x.remark || 'Abnormal').trim(),
            operator: String(x.operatorName || x.scanByName || '').trim(),
            operatorCode: String(x.operatorCode || x.scanByCode || '').trim(),
            remark: String(x.remark || '').trim(),
            images: splitImages(x.images)
        }));
    }
    // ---------- Tracker (waybill trace): the courier's LAST abnormal exactly as the tracker shows it ----------
    // The tracker line reads: "... the operator is [NAME], abnormal reason is [REASON]."  Found by its text, wherever it sits in the answer.
    async function fetchTraceAbn(bill) {
        const d = await apiPost(TRACE_URL, { billCodeList: [bill] });
        (window.__FAD_TRACE_RAW__ = window.__FAD_TRACE_RAW__ || {})[bill] = d;
        const out = [], seen = new Set();
        const DT = /^\d{4}[-\/]\d{2}[-\/]\d{2}[ T]\d{2}:\d{2}/;
        const SENT = /abnormal\s*(?:parcel\s*scan|reason)|problem\s*(?:parcel|piece)\s*scan/i;
        const norm = x => String(x).toLowerCase().replace(/[^a-z0-9؀-ۿ]/g, '');
        const known = [...KNOWN_R].sort((a, b) => b.length - a.length);
        const clean = x => String(x).replace(/<[^>]*>/g, '').replace(/\s+/g, ' ').trim();
        function strVals(o, acc) { if (typeof o === 'string') acc.push(o); else if (o && typeof o === 'object') Object.values(o).forEach(v => strVals(v, acc)); return acc; }
        // the event's OWN time = its scan time: the earliest date-like text directly in the event row
        (function walk(o, depth) {
            if (!o || typeof o !== 'object' || depth > 10) return;
            if (Array.isArray(o)) { o.forEach(x => walk(x, depth + 1)); return; }
            const ent = Object.entries(o);
            const tm = ent.map(e => e[1]).filter(v => typeof v === 'string' && DT.test(v)).map(v => v.replace('T', ' ').replace(/\//g, '-').slice(0, 19)).sort();
            if (tm.length) {
                const sent = ent.map(e => e[1]).filter(v => typeof v === 'string' && SENT.test(clean(v)));
                for (const raw of sent) {
                    const txt = clean(raw);
                    let rs = txt.match(/abnormal\s*reason\s*is\s*\[\s*([^\]]+?)\s*\]/i), reason = rs ? rs[1] : '';
                    let op = txt.match(/operator\s*is\s*\[\s*([^\]]*?)\s*\]/i);
                    if (!reason && /abnormal\s*reason\s*is\s*(?:\{\d+\}|%s|\[?\s*\]?\s*$)/i.test(txt)) {   // placeholder form: the reason travels in a parameter list
                        const all = strVals(o, []).filter(v => !DT.test(v) && v !== raw);
                        const nt = all.map(norm).join('|');
                        reason = (known.find(k => norm(k).length > 3 && nt.includes(norm(k))) || '');
                    }
                    if (!reason) continue;
                    const key = tm[0] + '|' + norm(reason);
                    if (!seen.has(key)) { seen.add(key); out.push({ time: tm[0], reason: reason.trim(), operator: op ? op[1].trim() : '' }); }
                }
            }
            ent.forEach(e => { if (e[1] && typeof e[1] === 'object') walk(e[1], depth + 1); });
        })(d, 0);
        out.sort((a, b) => a.time.localeCompare(b.time));
        if (!out.length && !window.__FAD_TRACE_SHOWN__) {
            window.__FAD_TRACE_SHOWN__ = true;
            let raw = ''; try { raw = JSON.stringify(d); } catch (e) {}
            log('🧭 Tracker: ' + bill + ' — no abnormal line found in the trace answer. Send me this: ' + raw.slice(0, 1800), true);
        }
        return out;
    }
    const normR = s => String(s || '').toLowerCase().replace(/[^a-z0-9؀-ۿ]/g, '');
    const secsOf = s => { const t = new Date(String(s).replace(/-/g, '/')).getTime(); return isNaN(t) ? null : t / 1000; };
    // the tracker decides WHICH abnormal counts (the last one of the audit day); the abnormal list only brings its pictures.
    function mergeTracker(list, tr, date) {
        if (!list || !tr || !tr.length) return list;                  // tracker unreadable: the abnormal list as before
        const trToday = tr.filter(x => x.time.slice(0, 10) === date);
        const rest = list.filter(a => a.time.slice(0, 10) !== date);
        if (!trToday.length) return rest;                              // the tracker has no abnormal on this date
        const last = trToday[trToday.length - 1], day = list.filter(a => a.time.slice(0, 10) === date), tt = secsOf(last.time);
        const m = day.find(a => { const s = secsOf(a.time); return s != null && tt != null && Math.abs(s - tt) <= 120; }) || day.find(a => normR(a.reason) === normR(last.reason));
        const chosen = m ? Object.assign({}, m, { reason: last.reason || m.reason, operator: m.operator || last.operator })
            : { time: last.time, reason: last.reason, operator: last.operator, operatorCode: '', remark: '', images: [], trackerOnly: true };
        chosen.earlierTxt = trToday.slice(0, -1).map(x => x.reason + ' at ' + x.time.slice(11, 16));
        return rest.concat([chosen]);
    }
    function splitImages(v) {
        if (!v) return [];
        if (Array.isArray(v)) return v.map(String).filter(s => /^https?:/i.test(s));
        const s = String(v);
        return s.split(/[,;\s]+(?=https?:\/\/)/i).map(x => x.trim()).filter(x => /^https?:/i.test(x));
    }

    // ============================================================
    // I. Picture download (shared, parallel, with retry)
    // ============================================================
    const imgKey = u => String(u).split('?')[0];
    const dlLimit = limiter(6);
    const BLOBS = new Map();
    function fetchBlob(url) {
        const k = imgKey(url);
        if (BLOBS.has(k)) return BLOBS.get(k);
        const p = dlLimit(async () => {
            let lastErr = null;
            for (let t = 0; t < 3; t++) {
                try {
                    const res = await withTimeout(NATIVE_FETCH(url), 30000, 'download');
                    if (!res.ok) throw new Error('image HTTP ' + res.status);
                    return await res.blob();
                } catch (e) {
                    lastErr = e;
                    if (/HTTP 4\d\d/.test(e.message)) break;
                    await sleep(1000 * (t + 1));
                }
            }
            throw lastErr;
        });
        BLOBS.set(k, p);
        p.catch(() => BLOBS.delete(k));
        return p;
    }

    // v14.0: tolerant picture decoder. "The source image could not be decoded" came from createImageBitmap(blob) when the
    // download was not a clean image (wrong/empty type, HTML or JSON error body, cut-off file). Now: sniff the real type,
    // re-download once if the body is not an image, and fall back to an <img> element before giving up.
    function sniffImage(buf) {
        const b = new Uint8Array(buf.slice(0, 16)), a = (i, s) => s.split('').every((c, k) => b[i + k] === c.charCodeAt(0));
        if (b[0] === 0xFF && b[1] === 0xD8) return 'image/jpeg';
        if (b[0] === 0x89 && a(1, 'PNG')) return 'image/png';
        if (a(0, 'GIF8')) return 'image/gif';
        if (a(0, 'RIFF') && a(8, 'WEBP')) return 'image/webp';
        if (a(0, 'BM')) return 'image/bmp';
        if (a(4, 'ftyp')) return /avif|avis/.test(String.fromCharCode.apply(null, b.slice(8, 12))) ? 'image/avif' : 'image/heic';
        return '';
    }
    // v14.1: the real picture can start a few bytes late (junk/BOM in front) or arrive UTF-8-mangled (FF D8 -> C3 BF C3 98).
    // findImage looks for a real picture signature in the first 64 bytes; only jpeg/png/gif/webp are accepted away from byte 0.
    function findImage(u8) {
        for (let i = 0; i < Math.min(u8.length - 4, 64); i++) {
            const t = sniffImage(u8.slice(i, i + 16).buffer);
            if (t && (i === 0 || /jpeg|png|gif|webp/.test(t))) return { type: t, off: i };
        }
        // a JPEG whose first bytes are damaged but whose JFIF/Exif tag sits at byte 6 (as in every normal JPEG): the file is a JPEG, repair the 6-byte start
        const tag = String.fromCharCode.apply(null, u8.slice(6, 10));
        if (tag === 'JFIF' || tag === 'Exif') return { type: 'image/jpeg', off: 0, fix: true, tagExif: tag === 'Exif' };
        return null;
    }
    async function decodeImage(url) {
        let lastErr = '';
        for (let attempt = 0; attempt < 2; attempt++) {
            let blob;
            if (attempt) {   // second try: throw the cached download away and fetch fresh
                BLOBS.delete(imgKey(url));
                const res = await withTimeout(NATIVE_FETCH(url, { cache: 'no-store' }), 30000, 'download');
                if (!res.ok) throw new Error('image HTTP ' + res.status);
                blob = await res.blob();
            } else blob = await fetchBlob(url);
            const buf = await blob.arrayBuffer();
            let u8 = new Uint8Array(buf);
            if (u8[0] === 0xC3 && u8[1] === 0xBF && u8[2] === 0xC3 && u8[3] === 0x98) {   // "ÿØ" = a JPEG that was read as text and re-encoded
                try { u8 = Uint8Array.from(new TextDecoder().decode(u8), c => c.charCodeAt(0) & 255); } catch (e) {}
            }
            const hit = findImage(u8), type = hit ? hit.type : '';
            if (!type) {
                const head = new TextDecoder().decode(u8.slice(0, 60)).replace(/[^\x20-\x7e]/g, '.');
                const hex = Array.from(u8.slice(0, 12)).map(x => x.toString(16).padStart(2, '0')).join(' ');
                lastErr = 'not an image (' + blob.size + ' bytes, ' + (blob.type || 'no type') + ', starts "' + head + '" [' + hex + '])';
                continue;
            }
            if (hit.fix) { u8 = u8.slice(); u8.set([0xFF, 0xD8, 0xFF, hit.tagExif ? 0xE1 : 0xE0], 0); }   // repaired start; the length bytes after it are left as they are
            const typed = new Blob([hit.off ? u8.slice(hit.off) : u8], { type: type });
            try { return await createImageBitmap(typed); } catch (e) { lastErr = type + ': ' + (e.message || e); }
            try {   // fallback: let the browser's <img> decoder try (same-origin blob URL, canvas stays clean)
                const u = URL.createObjectURL(typed);
                try {
                    const im = new Image(); im.src = u; await im.decode();
                    const cv = document.createElement('canvas'); cv.width = im.naturalWidth; cv.height = im.naturalHeight;
                    cv.getContext('2d').drawImage(im, 0, 0);
                    return await createImageBitmap(cv);
                } finally { URL.revokeObjectURL(u); }
            } catch (e) { lastErr = type + ' (' + typed.size + ' bytes) could not be decoded' + (type === 'image/heic' ? ' — HEIC photo, Chrome cannot open this format' : ''); }
        }
        throw new Error(lastErr || 'picture could not be decoded');
    }
    async function blobHash(blob) {
        try {
            const h = await crypto.subtle.digest('SHA-256', await blob.arrayBuffer());
            return Array.from(new Uint8Array(h)).slice(0, 12).map(b => b.toString(16).padStart(2, '0')).join('');
        } catch (e) { return 'size' + blob.size; }
    }

    // ============================================================
    // J. OCR engine (free, English + Arabic)
    // ============================================================
    // Tesseract prints harmless notes for tiny specks ("Image too small to scale", "Line cannot be recognized"). Hide only those.
    if (!window.__FAD_CONSOLE_FILTER__) {
        window.__FAD_CONSOLE_FILTER__ = true;
        const NOISE = /Image too small to scale|Line cannot be recognized|Empty page|Estimating resolution/i;
        ['warn', 'log', 'error'].forEach(k => {
            const orig = console[k].bind(console);
            console[k] = function () { try { if (arguments.length && NOISE.test(String(arguments[0]))) return; } catch (e) {} return orig.apply(null, arguments); };
        });
    }
    // OCR readers live on the page (window.__FAD_TESS__) and are REUSED when the script is pasted again,
    // so memory does not fill up. If the browser still runs out of memory, OCR stops cleanly and Gemini takes over.
    const TG = window.__FAD_TESS__ || (window.__FAD_TESS__ = { sched: null, n: 0, loading: null, ara: null, araLoading: null, broken: false, onBroken: [] });
    let ocrSched = TG.sched, ocrCount = TG.n;
    function ocrWorkers() { return Math.max(1, Math.min(SET.workers || 2, 3)); }   // max 3 readers (memory)
    function markOcrBroken(why) {
        if (TG.broken) return;
        TG.broken = true;
        try { log('📷 Picture reader stopped: browser memory is full (' + why + '). Gemini reads the rest. Press F5 on the page before the next run.', true); } catch (e) {}
        TG.onBroken.splice(0).forEach(fn => { try { fn(); } catch (e) {} });
    }
    if (!window.__FAD_OOM_WATCH__) {
        window.__FAD_OOM_WATCH__ = true;
        const isOom = x => /out of memory|Cannot allocate Wasm|WebAssembly\.instantiate|Aborted\(/i.test(String(x && (x.message || x)));
        window.addEventListener('unhandledrejection', e => { if (isOom(e.reason) && window.__FAD_TESS__) window.__FAD_TESS__.markBroken && window.__FAD_TESS__.markBroken('wasm'); });
        window.addEventListener('error', e => { if (isOom(e.error || e.message) && window.__FAD_TESS__) window.__FAD_TESS__.markBroken && window.__FAD_TESS__.markBroken('wasm'); });
    }
    TG.markBroken = markOcrBroken;
    // every OCR job: ends on its own timeout OR as soon as OCR is known to be broken (never hangs)
    function ocrJob(promise, ms, what) {
        if (TG.broken) return Promise.reject(new Error('OCR stopped (memory full)'));
        return Promise.race([withTimeout(promise, ms, what), new Promise((_, rej) => TG.onBroken.push(() => rej(new Error('OCR stopped (memory full)'))))]);
    }
    function loadOCR() {
        if (TG.broken) return Promise.reject(new Error('OCR stopped (memory full) — press F5'));
        if (TG.sched) { ocrSched = TG.sched; ocrCount = TG.n; return Promise.resolve(TG.sched); }
        if (TG.loading) return TG.loading;
        TG.loading = (async () => {
            if (!window.Tesseract) {
                log('📷 Downloading OCR library…');
                await withTimeout(new Promise((res, rej) => {
                    const s = document.createElement('script');
                    s.src = 'https://cdn.jsdelivr.net/npm/tesseract.js@5.1.1/dist/tesseract.min.js';
                    s.onload = res; s.onerror = () => rej(new Error('OCR library blocked'));
                    document.head.appendChild(s);
                }), 60000, 'OCR library');
            }
            log('📷 Starting OCR reader 1 (English + Arabic)… first time can take up to a minute');
            const mk = () => window.Tesseract.createWorker(['eng', 'ara'], 1, { errorHandler: e => { if (/memory|Aborted/i.test(String(e))) markOcrBroken('reader'); } })
                .then(async w => { try { await w.setParameters({ preserve_interword_spaces: '1', tessedit_pageseg_mode: '11', debug_file: '/dev/null' }); } catch (e) {} return w; });
            const sched = window.Tesseract.createScheduler();
            const first = await withTimeout(mk(), 120000, 'OCR reader');
            sched.addWorker(first); TG.n = ocrCount = 1;
            TG.sched = ocrSched = sched;
            log('📷 OCR reader 1 ready ✔');
            (async () => {   // extra readers one by one; stop at the first failure (memory)
                for (let i = 2; i <= ocrWorkers(); i++) {
                    try { const w = await withTimeout(mk(), 120000, 'OCR reader ' + i); sched.addWorker(w); TG.n = ocrCount = i; log('📷 OCR reader ' + i + ' ready ✔'); }
                    catch (e) { log('📷 Extra reader skipped: ' + e.message, true); break; }
                }
            })();
            return sched;
        })();
        TG.loading.catch(() => { TG.loading = null; });
        return TG.loading;
    }
    const AR_DIGITS = { '٠': '0', '١': '1', '٢': '2', '٣': '3', '٤': '4', '٥': '5', '٦': '6', '٧': '7', '٨': '8', '٩': '9', '۰': '0', '۱': '1', '۲': '2', '۳': '3', '۴': '4', '۵': '5', '۶': '6', '۷': '7', '۸': '8', '۹': '9' };
    const latinDigits = s => String(s || '').replace(/[٠-٩۰-۹]/g, d => AR_DIGITS[d]);
    const normAr = t => String(t || '').replace(/[أإآٱ]/g, 'ا').replace(/ة/g, 'ه').replace(/ى/g, 'ي').replace(/[\u064B-\u0652\u0640]/g, '');
    // Arabic whole-word matching (avoids "اجل" inside "عاجل", "امس" inside "خامس")
    const AB = '(?:^|[\\s.,!?؟،:؛\\-"\'()])و?', AE = '(?=$|[\\s.,!?؟،:؛\\-"\'()])';
    const arWords = list => AB + '(?:' + list.join('|') + ')' + AE;
    const mkRx = (en, ar) => new RegExp('(?:' + en + ')|' + arWords(ar), 'i');
    const RX = {
        callLog: /outgoing\s*call|incoming\s*call|call\s*details|call\s*log|call\s*history|recents|مكالمه\s*صادره|صادره|سجل\s*المكالمات|المكالمات/i,
        notAnswered: /not\s*answered|no\s*answer|unanswered|cancel+ed|missed|لم\s*يتم\s*الرد|لم\s*يرد|ملغاه|فائته/i,
        old: mkRx('\\byesterday\\b', ['امس', 'الامس']),
        cancel: mkRx("\\bcancel\\w*|\\bcancl\\w*|\\bkansel\\w*|don'?t\\s*want|do\\s*not\\s*want|not\\s*(?:need|required)|\\bno\\s*need",
            ['كنسل', 'كنسله', 'كنسلو', 'كنسلوه', 'كانسل', 'كا?[نتيبث]س[لكي]ه?', 'الغاء', 'الغي', 'الغيه', 'الغيها', 'الغوه', 'الغوا', 'لغيه', 'لغوه',
             'ما\\s*ابغي', 'ما\\s*ابغاه', 'ما\\s*ابغاها', 'ما\\s*ابغا', 'مابغي', 'مابغاه', 'ماابغي', 'ما\\s*ابي', 'ما\\s*ابيه', 'مابي', 'ما\\s*احتاج', 'مو\\s*محتاج', 'مب\\s*محتاج',
             'لا\\s*اريد', 'لااريد', 'ما\\s*اريد', 'رجعه', 'رجعوه', 'ارجعه', 'ارجعوه',
             // v12.9: more ways to say cancel / don't want it
             'الغيت\\S*', 'لغيت\\S*', 'كنسلت\\S*', 'ملغي\\S*', 'تم\\s*الالغاء', 'ما\\s*عاد\\s*(?:ابي|ابغي|ابغا|اريد|احتاج)\\S*', 'ماعاد\\s*(?:ابي|ابغي|ابغا)\\S*',
             'لا\\s*ابي\\S*', 'لا\\s*ابغي\\S*', 'لا\\s*ابغا\\S*', 'مابيه', 'مابغاه', 'مابغاها', 'ما\\s*ودي\\S*', 'لا\\s*تجيب\\S*', 'لا\\s*توصل\\S*', 'لا\\s*ترسل\\S*',
             'ارفض\\S*', 'رفضت\\S*', 'مرفوض', 'رجع\\S*\\s*(?:للمتجر|للشركه|للمرسل|للبائع)']),
        resched: mkRx("\\b(?:deliver|bring|come|send)\\w*\\s*(?:it\\s*|my\\s*(?:parcel|order|package)\\s*)?(?:on|after|by|next|tomorrow)\\b|\\bon\\s*(?:the\\s*)?\\d{1,2}(?:st|nd|rd|th)?\\b|\\b\\d{1,2}(?:st|nd|rd|th)?\\s*(?:of\\s*)?(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\\b|\\b(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\\s*\\d{1,2}\\b|\\bresched\\w*|\\bpostpone\\w*|\\bnot\\s*(?:at\\s*home|available|in\\s*(?:the\\s*)?(?:city|area))|\\bout\\s*of\\s*(?:town|city)|\\btravel\\w*|\\bnext\\s*(?:day|month)|\\bend\\s*of\\s*(?:the\\s*)?month|" + '\\btomorrow\\b|\\bnext\\s*week\\b|\\banother\\s*day\\b|\\blater\\b|\\b(?:sun|mon|tues|wednes|thurs|fri|satur)day\\b',
            ['تاجيل', 'تاجيله', 'اجل', 'اجله', 'اجلها', 'اجلوه', 'اجلو', 'بكره', 'بكرا', 'بكرة', 'غدا', 'غدوه', 'بعد\\s*بكره', 'الاسبوع\\s*الجاي', 'الاسبوع\\s*القادم', 'الاسبوع\\s*الياي',
             'السبت', 'الاحد', 'الاثنين', 'الثلاثاء', 'الاربعاء', 'الخميس', 'الجمعه', 'بعدين', 'مو\\s*اليوم', 'مب\\s*اليوم', 'مش\\s*اليوم',
             // "I'm not here / not available / travelling"
             'ما\\s*ني\\s*(?:في|فال|بال|موجود|هنا)\\S*', 'ماني\\s*(?:في|فال|بال|موجود|هنا)\\S*', 'مو\\s*موجود', 'غير\\s*موجود', 'انا\\s*غير\\s*موجود', 'مب\\s*موجود', 'مش\\s*موجود', 'لست\\s*موجود', 'مسافر', 'مسافره', 'برا\\s*المدينه', 'خارج\\s*المدينه', 'مشغول',
             // "I want it on a day / later / next week / end of month"
             'ابغاها\\s*(?:يوم|بيوم|بعد|في)\\S*', 'ابغاه\\s*(?:يوم|بيوم|بعد|في)\\S*', 'ابيها\\s*(?:يوم|بيوم|بعد)\\S*', 'ابيه\\s*(?:يوم|بيوم|بعد)\\S*', 'بيوم', 'يوم\\s*\\d+',
             '(?:اول|اخر|نهايه|بدايه)\\s*الشهر',
             // v12.9: not at home / at work / busy / later today
             'مو\\s*(?:في|بال)\\s*البيت', 'مب\\s*(?:في|بال)\\s*البيت', 'مش\\s*(?:في|بال)\\s*البيت', 'برا\\s*البيت', 'بره\\s*البيت', 'خارج\\s*البيت', '(?:في|بال)\\s*الدوام', '(?:في|بال)\\s*العمل', 'في\\s*الشغل', 'بالشغل',
             'مو\\s*فاضي', 'مب\\s*فاضي', 'مش\\s*فاضي', 'ماني\\s*فاضي', 'ما\\s*ني\\s*فاضي', 'بعد\\s*(?:ساعه|ساعتين|الظهر|الصلاه|العشاء)', 'المسا', 'المساء', 'بالليل', 'الليله', 'الصباح', 'الصبح',
             '(?:اخر|نهايه)\\s*الاسبوع', 'الويكند', 'وقت\\s*اخر', 'يوم\\s*اخر', 'بعد\\s*(?:يومين|اسبوع|العيد|الدوام|العصر|المغرب)', 'وقت\\s*ثاني', 'يوم\\s*ثاني', 'مره\\s*ثانيه', 'لاحقا',
             // a date: "17 نوفمبر", "بتاريخ 17", "يوم 17"
             '\\d{1,2}\\s*(?:يناير|فبراير|مارس|ابريل|مايو|يونيو|يوليو|اغسطس|سبتمبر|اكتوبر|نوفمبر|ديسمبر)', 'بتاريخ\\s*\\d+', 'تاريخ\\s*\\d+', 'وصلو\\S*\\s*(?:يوم|بكره|بعد)\\S*', 'جيب\\S*\\s*(?:يوم|بكره|بعد)\\S*']),
        location: /google|maps\.app|goo\.gl|live\s*location|الموقع\s*المباشر|[23456789CFGHJMPQRVWX]{4}\+[23456789CFGHJMPQRVWX]{2,}|\b[A-Z]{4}\d{4}\b/i,
        mapsApp: /google\s*maps|directions|search\s*here|الاتجاهات|البحث\s*هنا/i,
        companyChat: /order\s*number|reach\s*alert|ask\s*address|رقم\s*الطلب/i,
        selfArea: mkRx("\\bi\\s*am\\s*in\\b|\\bi'?m\\s*(?:in|at|near)\\b|\\bnear\\b|\\bnext\\s*to\\b|\\bmy\\s*location\\b|\\bmy\\s*address\\b|\\bstreet\\b|\\bneighbou?rhood\\b|\\bdistrict\\b|\\bbehind\\b|\\bopposite\\b|\\bbuilding\\b|\\bvilla\\b",
            ['انا\\s*في', 'انا\\s*الحين', 'انا\\s*عند', 'جنب', 'بجانب', 'قريب\\s*من', 'موقعي', 'عنواني', 'ساكن', 'بيتي',
             'حي', 'شارع', 'طريق', 'العنوان', 'الموقع', 'بجوار', 'مقابل', 'خلف', 'امام', 'عماره', 'فيلا', 'مخرج', 'دوار', 'بالقرب\\s*من', 'الوطني'])
    };
    // WhatsApp date chips like "Today", "Yesterday", "Monday", "12/11/2026" are NOT messages
    const DATE_ONLY = /^\s*(today|yesterday|اليوم|امس|الامس|(?:sun|mon|tues|wednes|thurs|fri|satur)day|السبت|الاحد|الاثنين|الثلاثاء|الاربعاء|الخميس|الجمعه|\d{1,2}\s*[\/.\-]\s*\d{1,2}\s*[\/.\-]\s*\d{2,4}|\d{1,2}\s+[a-z\u0600-\u06FF]+\s+\d{4}|[a-z]+\s+\d{1,2},?\s*\d{4})\s*$/i;
    // WhatsApp screen text that is NOT a message (typing box, unread chip, header status)
    const UI_TEXT = /^\s*(message|type a message|my reply|مراسله|اكتب\s*رساله|رساله|\d+\s*unread\s*messages?|\d+\s*(?:رساله|رسائل)\s*(?:واحده\s*)?غير\s*مقروءه\S*|لقطه\s*شاشه|screenshot|(?:رساله|رسائل)\s*غير\s*مقروءه|online|typing\.*|last\s*seen.*|متصل(?:\s*الان)?|يكتب.*|اخر\s*ظهور.*|messages and calls are end-to-end encrypted.*|الرسائل والمكالمات مشفره.*)\s*$/i;
    const stripTime = t => String(t).replace(/\d{1,2}:\d{2}\s*(am|pm|ص|م)?/gi, '').trim();
    function durationSecs(t) {
        t = latinDigits(t);
        let best = 0, m;
        const SEC = '(?:s|sec|secs|seconds?|ث|(?:من\\s*)?(?:ال)?(?:ثانيه|ثواني|ثوان|نواني|نوان|ثوانى))';
        const MIN = '(?:m|min|mins|minutes?|د|(?:من\\s*)?(?:ال)?(?:دقيقه|دقائق|دقايق|دقيقة))';
        const rxs = [
            new RegExp('(\\d+)\\s*' + MIN + '\\s*و?\\s*(\\d+)\\s*' + SEC, 'gi'),
            new RegExp('(\\d+)\\s*' + SEC + '(?![a-z])', 'gi'),
            new RegExp('(\\d+)\\s*' + MIN + '(?![a-z])', 'gi')
        ];
        while ((m = rxs[0].exec(t))) best = Math.max(best, +m[1] * 60 + +m[2]);
        while ((m = rxs[1].exec(t))) best = Math.max(best, +m[1]);
        while ((m = rxs[2].exec(t))) best = Math.max(best, +m[1] * 60);
        return best;
    }
    // v13.8: a duration copied from the call log ("0 mins 20 secs", "00:20", "(٢٠ث)") read by the script itself,
    // so a Gemini answer of 0 for "0 mins 20 secs" cannot hide a connected call
    function printedSecs(t) {
        t = latinDigits(String(t == null ? '' : t)).trim();
        if (!t) return 0;
        const mmss = t.match(/^\(?\s*(?:(\d{1,2}):)?(\d{1,2}):(\d{2})\s*\)?$/);
        if (mmss) return (+(mmss[1] || 0)) * 3600 + (+mmss[2]) * 60 + (+mmss[3]);
        return durationSecs(normAr(t));
    }
    // "4:03 pm" / "٤:٠٣ م" / "16:03" -> minutes after midnight
    function clockMin(t) {
        t = latinDigits(String(t || '')).toLowerCase();
        const m = t.match(/(\d{1,2})[:.](\d{2})/); if (!m) return null;
        let h = +m[1]; const pm = /pm|م|مساء/.test(t), am = /am|ص|صباح/.test(t);
        if (pm && h < 12) h += 12; if (am && h === 12) h = 0;
        return h * 60 + (+m[2]);
    }
    function isGreen(c) {
        const [r, g, b] = c;
        return (g - r > 15 && g >= b) || (g - r > 30 && g - b > -10);
    }
    // ---------- Colours are measured per picture (any WhatsApp theme: green, purple, blue, light, dark) ----------
    // background = most common colour at the far left/right edges; customer = plain white/grey bubble that differs
    // from the background; courier = coloured bubble.
    function bgColor(px, W, H) {
        const counts = new Map();
        for (const fx of [0.015, 0.985]) {
            const x = Math.min(W - 1, Math.round(W * fx));
            for (let y = Math.round(H * 0.15); y < H * 0.85; y += 2) {
                const i = (y * W + x) * 4, k = (px[i] >> 3) + ',' + (px[i + 1] >> 3) + ',' + (px[i + 2] >> 3);
                const c = counts.get(k) || { n: 0, r: 0, g: 0, b: 0 };
                c.n++; c.r += px[i]; c.g += px[i + 1]; c.b += px[i + 2]; counts.set(k, c);
            }
        }
        let best = null, total = 0; counts.forEach(c => { total += c.n; if (!best || c.n > best.n) best = c; });
        if (!best) return Object.assign([239, 234, 226], { flat: false });
        const bg = [best.r / best.n, best.g / best.n, best.b / best.n];
        // how plain is the background? (plain colour = WhatsApp Business / company chat; doodles or photo = not plain)
        let near = 0;
        counts.forEach(c => { const m = [c.r / c.n, c.g / c.n, c.b / c.n]; if (Math.max(Math.abs(m[0] - bg[0]), Math.abs(m[1] - bg[1]), Math.abs(m[2] - bg[2])) <= 4) near += c.n; });
        return Object.assign(bg, { flat: near / total >= 0.85 });
    }
    function makeClasses(bg) {
        const lum = (r, g, b) => 0.299 * r + 0.587 * g + 0.114 * b;
        const bgL = lum(bg[0], bg[1], bg[2]), dark = bgL < 110;
        // on a plain background a white bubble may differ only a little; on doodles/photos we need a clear difference
        const nb = bg.flat ? 3 : 8, ld = bg.flat ? 5 : 10;
        const nearBg = (r, g, b) => Math.max(Math.abs(r - bg[0]), Math.abs(g - bg[1]), Math.abs(b - bg[2])) <= nb;
        return {
            dark: dark, bg: bg,
            courier: (r, g, b) => { const mx = Math.max(r, g, b), mn = Math.min(r, g, b); return mx - mn >= 35 && mx > 60 && !nearBg(r, g, b); },
            cust: (r, g, b) => {
                if (nearBg(r, g, b)) return false;
                const sat = Math.max(r, g, b) - Math.min(r, g, b), l = lum(r, g, b);
                // customer bubble = plain colour that differs from the background: white / grey / BLACK (dark themes)
                return dark ? (sat <= 22 && Math.abs(l - bgL) >= ld && l <= 110) : (sat <= 14 && Math.abs(l - bgL) >= ld && (l >= 170 || l <= 60));
            }
        };
    }
    function classesOf(px, W, H) { return makeClasses(bgColor(px, W, H)); }
    function sampleAt(px, W, H, x, y) {
        x = Math.max(0, Math.min(W - 1, Math.round(x))); y = Math.max(0, Math.min(H - 1, Math.round(y)));
        const i = (y * W + x) * 4; return [px[i], px[i + 1], px[i + 2]];
    }
    // fast local average (two running sums: rows, then columns)
    function boxMean(src, W, H, r) {
        const tmp = new Float32Array(W * H), out = new Float32Array(W * H);
        for (let y = 0; y < H; y++) {
            const o = y * W; let sum = 0, lo = 0, hi = -1;
            for (let x = 0; x < W; x++) {
                const a = Math.max(0, x - r), b = Math.min(W - 1, x + r);
                while (hi < b) sum += src[o + (++hi)];
                while (lo < a) sum -= src[o + (lo++)];
                tmp[o + x] = sum / (hi - lo + 1);
            }
        }
        for (let x = 0; x < W; x++) {
            let sum = 0, lo = 0, hi = -1;
            for (let y = 0; y < H; y++) {
                const a = Math.max(0, y - r), b = Math.min(H - 1, y + r);
                while (hi < b) sum += tmp[(++hi) * W + x];
                while (lo < a) sum -= tmp[(lo++) * W + x];
                out[y * W + x] = sum / (hi - lo + 1);
            }
        }
        return out;
    }
    // Local black/white: dark text on light bubbles AND white text on coloured/dark bubbles both become black ink.
    // Bubble edges and the light watermark disappear.
    function binarizeGray(px, W, H, cls, shp) {
        const N = W * H, Lm = new Float32Array(N), Cm = new Float32Array(N);
        const bg = cls.bg, st = shp ? shp.st : 4, gw = shp ? shp.gw : 0, gh = shp ? shp.gh : 0, grid = shp ? shp.grid : null;
        for (let y = 0, p = 0; y < H; y++) {
            const gy = Math.min(gh - 1, (y / st) | 0);
            for (let x = 0; x < W; x++, p++) {
                const i = p * 4, r = px[i], g = px[i + 1], b = px[i + 2];
                Lm[p] = 0.299 * r + 0.587 * g + 0.114 * b;
                const mx = r > g ? (r > b ? r : b) : (g > b ? g : b), mn = r < g ? (r < b ? r : b) : (g < b ? g : b);
                const courierCol = mx - mn >= 35 && mx > 60 && Math.max(Math.abs(r - bg[0]), Math.abs(g - bg[1]), Math.abs(b - bg[2])) > 8;
                Cm[p] = courierCol || (grid && grid[gy * gw + Math.min(gw - 1, (x / st) | 0)]) ? 1 : 0;
            }
        }
        const M = boxMean(Lm, W, H, 24), CF = boxMean(Cm, W, H, 24);
        const out = new Uint8ClampedArray(N);
        for (let p = 0; p < N; p++) {
            const l = Lm[p], m = M[p];
            const lightOk = cls.dark ? m < 150 : CF[p] > 0.4;
            // coloured TEXT (green "Outgoing call", links) is ink; only big coloured areas (bubbles) are not
            const ink = (l < m - 40 && (!Cm[p] || CF[p] < 0.5)) || (l > m + 40 && m < 150 && lightOk);
            out[p] = ink ? 0 : 255;
        }
        return out;
    }
    function binarize(px, W, H, cls, shp) {
        const g = binarizeGray(px, W, H, cls, shp);
        const ocv = document.createElement('canvas'); ocv.width = W; ocv.height = H;
        const octx = ocv.getContext('2d', { willReadFrequently: true });
        const out = octx.createImageData(W, H), o = out.data;
        for (let p = 0, i = 0; p < g.length; p++, i += 4) { o[i] = o[i + 1] = o[i + 2] = g[p]; o[i + 3] = 255; }
        octx.putImageData(out, 0, 0);
        return ocv;
    }
    // ---------- Bubbles found by SHAPE (works on any wallpaper, photo, theme or colour) ----------
    // a bubble = a smooth one-colour box with straight sides. Coloured = courier, white/grey/black = customer.
    // A box inside another bubble (quoted message / link card) = 'nested' (not the customer's own words).
    function shapeBubbles(px, W, H) {
        const st = 4, gw = Math.floor(W / st), gh = Math.floor(H / st), N = gw * gh;
        const R = new Int16Array(N), G = new Int16Array(N), B = new Int16Array(N);
        for (let y = 0; y < gh; y++) for (let x = 0; x < gw; x++) { const i = ((y * st) * W + x * st) * 4, k = y * gw + x; R[k] = px[i]; G[k] = px[i + 1]; B[k] = px[i + 2]; }
        const lab = new Int32Array(N).fill(-1), comps = [];
        const q = new Int32Array(N);
        for (let k0 = 0; k0 < N; k0++) {
            if (lab[k0] >= 0) continue;
            const id = comps.length, sr = R[k0], sg = G[k0], sb = B[k0];
            let qn = 0, n = 0, x1 = gw, x2 = -1, y1 = gh, y2 = -1, ar = 0, ag = 0, ab = 0;
            q[qn++] = k0; lab[k0] = id;
            while (qn) {
                const k = q[--qn], x = k % gw, y = (k - x) / gw; n++;
                ar += R[k]; ag += G[k]; ab += B[k];
                if (x < x1) x1 = x; if (x > x2) x2 = x; if (y < y1) y1 = y; if (y > y2) y2 = y;
                const nb = [x > 0 ? k - 1 : -1, x < gw - 1 ? k + 1 : -1, k - gw, k + gw];
                for (const j of nb) if (j >= 0 && j < N && lab[j] < 0 && Math.abs(R[j] - sr) <= 14 && Math.abs(G[j] - sg) <= 14 && Math.abs(B[j] - sb) <= 14) { lab[j] = id; q[qn++] = j; }
            }
            comps.push({ id: id, n: n, x1: x1, x2: x2, y1: y1, y2: y2, col: [ar / n, ag / n, ab / n], type: null });
        }
        const kept = [];
        for (const c of comps) {
            const bw = c.x2 - c.x1 + 1, bh = c.y2 - c.y1 + 1;
            if (bw * st < 60 || bh * st < 28 || c.n < 40) continue;
            if (bw > gw * 0.92 || c.y1 <= gh * 0.03) continue;           // full width = background / bar
            if (c.n / (bw * bh) < 0.2) continue;
            // straight sides: in the middle rows the box reaches both its left and right edge
            const tol = Math.max(3, Math.floor(bw * 0.08));
            let ok = 0, rows = 0;
            for (let y = c.y1 + Math.floor(bh * 0.25); y <= c.y1 + Math.max(Math.floor(bh * 0.25), Math.floor(bh * 0.75) - 1); y++) {
                let lo = -1, hi = -1;
                for (let x = c.x1; x <= c.x2; x++) if (lab[y * gw + x] === c.id) { if (lo < 0) lo = x; hi = x; }
                if (lo < 0) continue;
                rows++; if (lo - c.x1 <= tol && c.x2 - hi <= tol) ok++;
            }
            if (!rows || ok / rows < 0.75) continue;
            const sat = Math.max(c.col[0], c.col[1], c.col[2]) - Math.min(c.col[0], c.col[1], c.col[2]);
            c.type = sat >= 30 ? 'courier' : 'customer';
            kept.push(c);
        }
        for (const c of kept) for (const d of kept) {
            if (d !== c && d.type !== 'nested' && d.x1 <= c.x1 && d.x2 >= c.x2 && d.y1 <= c.y1 && d.y2 >= c.y2 &&
                (d.x2 - d.x1) * (d.y2 - d.y1) > (c.x2 - c.x1) * (c.y2 - c.y1)) { c.type = 'nested'; break; }
        }
        const typeOf = new Map(kept.map(c => [c.id, c.type]));
        const grid = new Uint8Array(N);   // 1 = inside any bubble (fast lookup for binarize)
        for (let k = 0; k < N; k++) if (typeOf.has(lab[k])) grid[k] = 1;
        return {
            list: kept, grid: grid, gw: gw, gh: gh, st: st,
            at: (x, y) => { const gx = Math.floor(x / st), gy = Math.floor(y / st); if (gx < 0 || gy < 0 || gx >= gw || gy >= gh) return null; return typeOf.get(lab[gy * gw + gx]) || null; },
            box: c => ({ x: c.x1 * st, y: c.y1 * st, w: (c.x2 - c.x1 + 1) * st, h: (c.y2 - c.y1 + 1) * st })
        };
    }
    // a row that is bubble-coloured across almost the whole width is the header / a bar, not a message
    function isBarRow(px, W, H, y, cls) {
        y = Math.max(0, Math.min(H - 1, Math.round(y)));
        let n = 0, t = 0;
        for (let x = 0; x < W; x += 4) { t++; const i = (y * W + x) * 4; if (cls.cust(px[i], px[i + 1], px[i + 2])) n++; }
        return n / t > 0.9;
    }
    // A Google Maps location = the red teardrop pin (non-red dot on top, narrow tip at the bottom) on a map:
    // light map (several map colours: road, park, grey, sand, water) or dark map (navy-grey). Tested on 53 real screenshots:
    // finds the 3 real maps (light and dark) and ignores the 📍 emoji, the J&T logo and other red icons.
    function findMap(px, W, H) {
        const isRed = i => px[i] > 190 && px[i + 1] < 110 && px[i + 2] < 135 && px[i] - px[i + 1] > 110 && px[i] - px[i + 2] > 90;
        const st = 2, gw = Math.floor(W / st), gh = Math.floor(H / st), seen = new Uint8Array(gw * gh), blobs = [];
        for (let y = Math.floor(gh * 0.1); y < gh; y++) for (let x = 0; x < gw; x++) {
            const k = y * gw + x; if (seen[k] || !isRed(((y * st) * W + x * st) * 4)) continue;
            const q = [k]; seen[k] = 1; let n = 0, x1 = x, x2 = x, y1 = y, y2 = y;
            while (q.length) {
                const kk = q.pop(), xx = kk % gw, yy = (kk - xx) / gw; n++;
                if (xx < x1) x1 = xx; if (xx > x2) x2 = xx; if (yy < y1) y1 = yy; if (yy > y2) y2 = yy;
                for (const [dx, dy] of [[1, 0], [-1, 0], [0, 1], [0, -1]]) {
                    const nx = xx + dx, ny = yy + dy; if (nx < 0 || ny < 0 || nx >= gw || ny >= gh) continue;
                    const nk = ny * gw + nx; if (!seen[nk] && isRed(((ny * st) * W + nx * st) * 4)) { seen[nk] = 1; q.push(nk); }
                }
            }
            blobs.push({ n: n, x1: x1 * st, x2: x2 * st + st, y1: y1 * st, y2: y2 * st + st });
        }
        for (const b of blobs.sort((a, c) => c.n - a.n).slice(0, 12)) {
            const bw = b.x2 - b.x1, bh = b.y2 - b.y1, fill = b.n * st * st / (bw * bh);
            // a map pin is 4–7% of the screen width; the 📍 emoji inside a text message is only about 2%
            if (b.n < 12 || bw < W * 0.032 || bw > W * 0.09 || bh < bw * 0.9 || bh > bw * 2.4 || fill < 0.22) continue;
            const rowRed = yy => { let c = 0, l = -1, r = -1; for (let x = b.x1; x <= b.x2; x++) if (isRed((Math.round(yy) * W + x) * 4)) { c++; if (l < 0) l = x; r = x; } return { c: c, l: l, r: r }; };
            let hole = false;
            for (const fy of [0.25, 0.3, 0.35, 0.4, 0.45]) {
                const yy = b.y1 + bh * fy, row = rowRed(yy); if (row.l < 0) continue;
                const mid = Math.round((b.x1 + b.x2) / 2); let gap = 0;
                for (let x = mid - Math.round(bw * 0.15); x <= mid + Math.round(bw * 0.15); x++) if (!isRed((Math.round(yy) * W + x) * 4)) gap++;
                if (gap >= 2 && row.l < mid - bw * 0.15 && row.r > mid + bw * 0.15) { hole = true; break; }
            }
            let widest = 0; for (let yy = b.y1; yy < b.y2; yy += 2) widest = Math.max(widest, rowRed(yy).c);
            const tipRow = rowRed(b.y1 + bh * 0.88);
            if (!hole || !(tipRow.c > 0 && tipRow.c < widest * 0.5)) continue;
            const cx = (b.x1 + b.x2) / 2, cy = (b.y1 + b.y2) / 2, R = Math.round(Math.min(W, H) * 0.16);
            let tot = 0, navy = 0, black = 0, ink = 0; const cls = { road: 0, park: 0, grey: 0, sand: 0, water: 0 };
            for (let y = Math.max(0, cy - R); y < Math.min(H, cy + R); y += 3) for (let x = Math.max(0, cx - R); x < Math.min(W, cx + R); x += 3) {
                if (x >= b.x1 - 6 && x <= b.x2 + 6 && y >= b.y1 - 6 && y <= b.y2 + 6) continue;
                const i = (Math.round(y) * W + Math.round(x)) * 4, r = px[i], g = px[i + 1], bb = px[i + 2];
                const l = 0.299 * r + 0.587 * g + 0.114 * bb, sat = Math.max(r, g, bb) - Math.min(r, g, bb); tot++;
                if (l >= 25 && l <= 80 && sat < 50 && bb >= r - 5) navy++; if (l < 22) black++; if (l < 90) ink++;
                if (r > 235 && g > 205 && bb < 185) cls.road++; else if (g > 200 && g - r > 10 && g - bb > 10 && r > 150) cls.park++;
                else if (Math.abs(r - g) < 10 && Math.abs(g - bb) < 12 && r > 215 && r < 250) cls.grey++; else if (r > 170 && g > 130 && bb < 130 && r - bb > 50) cls.sand++;
                else if (bb > 180 && bb > r + 15) cls.water++;
            }
            if (!tot) continue;
            const f = k => cls[k] / tot, ks = Object.keys(cls);
            // a light map has several map colours and little dark text; a chat full of writing is not a map
            const lightMap = ks.filter(k => f(k) >= 0.03).length >= 2 && Math.max(...ks.map(f)) < 0.88 && ks.reduce((a, k) => a + f(k), 0) > 0.4 && ink / tot < 0.06;
            const darkMap = navy / tot >= 0.45 && black / tot < 0.3;
            if (lightMap || darkMap) return { x: cx, y: cy };
        }
        return null;
    }
    // ---------- Date stamp of a message ("28-11 14:16" = 28 November, 14:16) ----------
    // The J&T company WhatsApp shows the DATE and time above every message. A message dated BEFORE the audit date
    // (e.g. yesterday, before midnight) was not written today. Returns {today, label} or null when no date is readable.
    function stampState(text, auditDate) {
        if (!auditDate) return null;
        let t = normAr(latinDigits(text || '')).replace(/[‎‏]/g, ' ');
        if (!/\d{1,2}\s*:\s*\d{2}/.test(t)) return null;                                   // a stamp always has a clock time
        t = t.replace(/\d{1,2}\s*:\s*\d{2}(?:\s*:\s*\d{2})?\s*(?:am|pm|ص|م)?/i, ' ');      // take the time away, the date is left
        const ay = +auditDate.slice(0, 4), am = +auditDate.slice(5, 7), ad = +auditDate.slice(8, 10);
        const auditT = Date.UTC(ay, am - 1, ad), pad = n => String(n).padStart(2, '0');
        const cands = [];   // [day, month, year]
        let m = t.match(/(20\d{2})\s*[-\/.]\s*(\d{1,2})\s*[-\/.]\s*(\d{1,2})/);
        if (m) cands.push([+m[3], +m[2], +m[1]]);
        else {
            m = t.match(/(\d{1,2})\s*[-\/.]\s*(\d{1,2})(?!\d)/);
            if (!m) return null;
            const A = +m[1], B = +m[2];
            for (const y of [ay - 1, ay]) {   // OCR may swap the order (day-month / month-day): try both
                if (A >= 1 && A <= 31 && B >= 1 && B <= 12) cands.push([A, B, y]);
                if (A !== B && B >= 1 && B <= 31 && A >= 1 && A <= 12) cands.push([B, A, y]);
            }
        }
        let best = null, label = '';
        for (const [d, mo, y] of cands) {
            const diff = Math.round((auditT - Date.UTC(y, mo - 1, d)) / 86400000);
            if (diff < 0 || diff > 45) continue;                      // a date in the future / far away is an OCR slip
            if (best === null || diff < best) { best = diff; label = pad(d) + '-' + pad(mo); }
        }
        if (best === null) return null;
        return { today: best === 0, label: label };
    }
    // the stamp that belongs to a message line: the nearest one ABOVE it (J&T chat), else a very near one below it
    function stampFor(stamps, y, lh) {
        if (!stamps || !stamps.length) return null;
        lh = lh || 30;
        let up = null, down = null;
        for (const s of stamps) {
            const dy = y - s.y;
            if (dy >= -lh * 0.6 && dy <= lh * 9) { if (!up || dy < up.dy) up = { dy: dy, s: s }; }
            else if (dy < 0 && dy >= -lh * 3) { if (!down || -dy < down.dy) down = { dy: -dy, s: s }; }
        }
        return up ? up.s : down ? down.s : null;
    }
    // v12.8: a date read from the CHAT itself — a label ("Today", "Yesterday"/"أمس", a weekday, "5 December", "28-11")
    // or a stamp ("28-11 14:16"). Returns {today, label} or null. A date AFTER the audit day is the JMS watermark
    // (the day the picture was opened), never a chat date: stampState drops it.
    const MONTHS = { jan: 1, feb: 2, mar: 3, apr: 4, may: 5, jun: 6, jul: 7, aug: 8, sep: 9, oct: 10, nov: 11, dec: 12,
        'يناير': 1, 'فبراير': 2, 'مارس': 3, 'ابريل': 4, 'مايو': 5, 'يونيو': 6, 'يوليو': 7, 'اغسطس': 8, 'سبتمبر': 9, 'اكتوبر': 10, 'نوفمبر': 11, 'ديسمبر': 12 };
    function chatDateState(text, auditDate) {
        let t = normAr(latinDigits(String(text || ''))).replace(/[\u200e\u200f]/g, ' ').trim().toLowerCase();
        if (!t || !auditDate) return null;
        if (/above\s*(the\s*)?["']?today/.test(t)) return { today: false, label: 'before the "Today" label' };
        if (/^(today\b|اليوم)/.test(t)) return { today: true, label: 'today' };
        if (/yesterday|(^|\s)(ال)?امس/.test(t)) return { today: false, label: 'yesterday' };
        if (/(sun|mon|tues|wednes|thurs|fri|satur)day|السبت|الاحد|الاثنين|الثلاثاء|الاربعاء|الخميس|الجمعه/.test(t)) return { today: false, label: t.replace(/\d{1,2}\s*:\s*\d{2}.*/, '').trim().slice(0, 20) };
        t = t.replace(/(\d{1,2})\s*([a-z]{3})[a-z]*\.?(?:\s*,?\s*(20\d{2}))?/, (m, d, mo, y) => MONTHS[mo] ? d + '-' + MONTHS[mo] + (y ? '-' + y : '') : m)
             .replace(/(\d{1,2})\s*([\u0600-\u06FF]+)(?:\s*(20\d{2}))?/, (m, d, mo, y) => MONTHS[mo] ? d + '-' + MONTHS[mo] + (y ? '-' + y : '') : m);
        return stampState(/\d{1,2}\s*:\s*\d{2}/.test(t) ? t : t + ' 00:00', auditDate);
    }
    // v13.5: the date Gemini gives for the customer's message counts only when it is real: one of the date chips it listed
    // (or a stamp with a date AND a time), and not a word of a message ("الخميس تعال" is the customer asking for Thursday).
    function chatDateChecked(a, auditDate, msgs) {
        const n = x => normAr(latinDigits(String(x == null ? '' : x))).toLowerCase().replace(/[^\p{L}\p{N}\s\/.:\-]/gu, '').trim();
        const labels = (Array.isArray(a.chat_date_labels) ? a.chat_date_labels : []).map(n).filter(Boolean);
        const words = (msgs || []).map(n).filter(Boolean);
        const raw = String(a.customer_message_date || '').trim(), t = n(raw);
        if (t && !/above\s*today/.test(t)) {
            const stamp = /\d{1,2}\s*[-\/.]\s*\d{1,2}/.test(t) && /\d{1,2}\s*:\s*\d{2}/.test(t);
            const chip = labels.some(l => l === t || (l.length >= 3 && (l.includes(t) || t.includes(l))));
            const inMsg = words.some(w => w.includes(t) || (t.length >= 3 && t.includes(w) && w.length >= 3));
            if ((stamp || chip) && !inMsg) { const st = chatDateState(raw, auditDate); if (st) return st; }
        }
        if (a.customer_message_above_today === true && labels.some(l => /^(today|اليوم)/.test(l))) return { today: false, label: 'before the "Today" label' };
        return null;
    }
    // v13.6: the banner counts only in the company chat, with its words copied, and never against a "Today" chip above the message
    const bannerReal = (a, isCompany) => !!a.session_expired_banner && isCompany && /expired|initiali[sz]e|انتهت/i.test(String(a.session_expired_text || ''));
    // v13.7: written today or on an earlier day — decided PER customer message, over ALL the pictures of the shipment.
    // ONE message written today is enough (the customer can also have written before). Per message:
    //   a date chip above it in its picture (real chip, not words of a message) -> that date
    //   else a stamp with a date ("28-11 14:16") -> that date
    //   else in the company J&T chat: a time-only stamp ("10:19") = today; no stamp + the "session has expired" banner = earlier day
    //   else -> today
    // Returns { stale, label } or null when Gemini listed no customer request.
    function reqVerdict(a, auditDate) {
        const reqs = (Array.isArray(a.customer_requests) ? a.customer_requests : []).filter(r => r && String(r.text || '').trim());
        if (!reqs.length) return null;
        const n = x => normAr(latinDigits(String(x == null ? '' : x))).toLowerCase().replace(/[^\p{L}\p{N}\s\/.:\-]/gu, '').trim();
        const chips = (Array.isArray(a.chat_date_labels) ? a.chat_date_labels : []).map(n).filter(Boolean);
        const words = reqs.map(r => n(r.text));
        const pics = Array.isArray(a.pictures) ? a.pictures : [];
        const one = r => {
            const company = /company/i.test(((pics[(parseInt(r.picture, 10) || 1) - 1] || {}).type) || '');
            const chip = n(r.date_chip_above), stamp = n(r.stamp);
            if (chip && !words.some(w => w.includes(chip)) && chips.some(l => l === chip || l.includes(chip) || chip.includes(l))) {
                const st = chatDateState(r.date_chip_above, auditDate); if (st) return st;
            }
            if (stamp && /\d{1,2}\s*[-\/.]\s*\d{1,2}/.test(stamp.replace(/\d{1,2}\s*:\s*\d{2}/, ''))) { const st = stampState(r.stamp, auditDate); if (st) return st; }
            if (company && !stamp && r.picture_has_expired_banner && bannerReal(a, true)) return { today: false, label: EXPIRED_LABEL };
            return { today: true, label: 'today' };
        };
        const all = reqs.map(one), today = all.find(x => x.today);
        return today ? { stale: false, label: 'today' } : { stale: true, label: all[0].label };
    }
    // v12.8: the J&T chat banner "This session has expired, please initialize by click message button above" means the
    // customer has written NOTHING in the last 24 hours: every customer message in that chat is from an earlier day.
    const SESSION_RX = /session\s*ha[s5]\s*expired|initiali[sz]e\s*by\s*click|انتهت\s*(?:صلاحيه\s*)?(?:الجلسه|المحادثه)/i;
    const EXPIRED_LABEL = 'an earlier day (chat says "session has expired" = no customer message in the last 24 h)';
    // v12.9: what the customer wrote, in the original language (Arabic) and its English meaning (from Gemini)
    // v13.0: every written message of one side ('customer' / 'courier'): original text + English meaning.
    // Gemini's own reading first; otherwise the OCR lines and their translation (translateLeft).
    const HAS_AR = /[\u0600-\u06FF]/;
    function ocrMsgLines(c, by) {
        const ev = c.ev || {}, o = c.ocrEv || {};
        const junk = t => { const L = (t.match(/[\u0600-\u06FFa-z]/gi) || []).length; return L < 4 || L / t.replace(/\s/g, '').length < 0.6 || /(?:\b\S\b\s+){4,}/.test(t) || /qwert|asdf|zxcv|english\s*\(us\)/i.test(t); };
        return [].concat(ev.ai ? [] : (ev.lines || []), o.lines || []).filter(l => l && l.t && (!by || l.by === by) && !junk(String(l.t))).map(l => String(l.t).trim())
            .filter((t, i, a) => t && a.indexOf(t) === i).slice(0, 8);
    }
    function sideWords(c, by) {
        const ev = c.ev || {}, cust = by === 'customer';
        const gO = (cust ? ev.custOrig : ev.courOrig) || [], gE = (cust ? ev.custEn : ev.courEn) || [];
        if (ev.ai && (gO.length || gE.length)) return { orig: gO.filter(Boolean).join(' / ').slice(0, 500), en: gE.filter(Boolean).join(' / ').slice(0, 500) };
        let lines = ocrMsgLines(c, by);
        if (!lines.length && cust && (ev.custProof || (c.ocrEv || {}).custProof)) lines = [ev.custProof || c.ocrEv.custProof];
        const en = lines.map(t => HAS_AR.test(t) ? TR.get(t) : t);
        return { orig: lines.join(' / ').slice(0, 500), en: en.some(x => x == null) ? '' : en.join(' / ').slice(0, 500) };
    }
    const custWords = c => sideWords(c, 'customer');
    const noTr = () => aiOn() ? '(not translated yet)' : '(no translation: needs a Gemini key)';
    // the customer's cancel / reschedule exists but was written on an EARLIER day than the audit date
    const isStaleCust = ev => !!ev && (ev.ai ? !!ev.custStale : (ev.custWroteToday === false && (ev.cancelBy === 'customer' || ev.reschBy === 'customer')));
    const LS_IMG = 'FAD_IMG_CACHE_V29';
    try { ['FAD_IMG_CACHE_V6', 'FAD_IMG_CACHE_V7', 'FAD_IMG_CACHE_V8', 'FAD_IMG_CACHE_V9', 'FAD_IMG_CACHE_V10', 'FAD_IMG_CACHE_V11', 'FAD_IMG_CACHE_V12', 'FAD_IMG_CACHE_V13', 'FAD_IMG_CACHE_V14', 'FAD_IMG_CACHE_V15', 'FAD_IMG_CACHE_V16', 'FAD_IMG_CACHE_V17', 'FAD_IMG_CACHE_V18', 'FAD_IMG_CACHE_V19', 'FAD_IMG_CACHE_V20', 'FAD_IMG_CACHE_V21', 'FAD_IMG_CACHE_V22', 'FAD_IMG_CACHE_V23', 'FAD_IMG_CACHE_V24', 'FAD_IMG_CACHE_V25', 'FAD_IMG_CACHE_V26', 'FAD_IMG_CACHE_V27', 'FAD_IMG_CACHE_V28'].forEach(k => localStorage.removeItem(k)); } catch (e) {}
    const IMG_CACHE = new Map();
    try { Object.entries(JSON.parse(localStorage.getItem(LS_IMG) || '{}')).forEach(([k, v]) => IMG_CACHE.set(k, v)); } catch (e) {}
    let cacheTimer = null;
    function saveImgCache() {
        clearTimeout(cacheTimer);
        cacheTimer = setTimeout(() => {
            try {
                const entries = [...IMG_CACHE.entries()].slice(-800).map(([k, v]) => [k, Object.assign({}, v, { text: (v.text || '').slice(0, 300) })]);
                localStorage.setItem(LS_IMG, JSON.stringify(Object.fromEntries(entries)));
            } catch (e) {}
        }, 1500);
    }
    // Only a few pictures are decoded at once (saves memory); downloads run ahead in parallel
    let anLimit = null;
    const ANALYZE = new Map();
    function analyzeImage(url, auditDate) {
        const key = imgKey(url) + '|' + (auditDate || '');
        if (IMG_CACHE.has(key)) return Promise.resolve(IMG_CACHE.get(key));
        if (ANALYZE.has(key)) return ANALYZE.get(key);
        if (!anLimit) anLimit = limiter(ocrWorkers() + 1);
        const p = anLimit(() => analyzeImageRaw(url, key, auditDate));
        ANALYZE.set(key, p);
        p.then(() => ANALYZE.delete(key), () => ANALYZE.delete(key));
        return p;
    }
    async function analyzeImageRaw(url, key, auditDate) {
        const blob = await fetchBlob(url);
        const hash = await blobHash(blob);
        const bmp = await decodeImage(url);
        const scale = Math.max(0.8, Math.min(2, 1200 / bmp.width));
        const W = Math.round(bmp.width * scale), H = Math.round(bmp.height * scale);
        const cv = document.createElement('canvas'); cv.width = W; cv.height = H;
        const ctx = cv.getContext('2d', { willReadFrequently: true });
        ctx.imageSmoothingQuality = 'high';
        ctx.drawImage(bmp, 0, 0, W, H);
        if (bmp.close) bmp.close();
        const px = ctx.getImageData(0, 0, W, H).data;
        const cls = classesOf(px, W, H), dark = cls.dark;
        const shp = shapeBubbles(px, W, H);
        const ocv = binarize(px, W, H, cls, shp);
        const sched = await loadOCR();
        const { data } = await ocrJob(sched.addJob('recognize', ocv), 90000, 'reading');
        const top = H * 0.11;   // phone status bar + chat header (time, contact number) are skipped; the bottom is kept
        const lines = (data.lines || []).map(l => {
            const b = l.bbox || {};
            const ym = (b.y0 + b.y1) / 2;
            const s = [sampleAt(px, W, H, b.x0 - 8, ym), sampleAt(px, W, H, b.x1 + 8, ym), sampleAt(px, W, H, b.x0 - 4, b.y0 - 5), sampleAt(px, W, H, b.x1 + 4, b.y1 + 5), sampleAt(px, W, H, b.x0 - 14, ym), sampleAt(px, W, H, b.x1 + 14, ym)];
            const pts = [[b.x0 - 8, ym], [b.x1 + 8, ym], [b.x0 - 4, b.y0 - 5], [b.x1 + 4, b.y1 + 5], [b.x0 - 14, ym], [b.x1 + 14, ym]];
            const sv = pts.map(p => shp.at(p[0], p[1]));
            const sc = t => sv.filter(v => v === t).length;
            const green = s.filter(c => cls.courier(c[0], c[1], c[2])).length, cust = s.filter(c => cls.cust(c[0], c[1], c[2])).length;
            let by = sc('nested') >= 3 ? 'other' : sc('courier') >= 3 ? 'courier' : sc('customer') >= 3 ? 'customer'
                : green >= 3 ? 'courier' : cust >= 3 ? 'customer' : 'other';
            if (by === 'customer' && isBarRow(px, W, H, ym, cls)) by = 'other';   // header bar, not a message
            return { text: normAr(latinDigits(l.text || '')).trim(), by: by, cx: (b.x0 + b.x1) / 2, y: ym, conf: l.confidence || 0
            , x0: b.x0, x1: b.x1, y0: b.y0, y1: b.y1 };
        }).filter(l => { const clean = stripTime(l.text).replace(/[^\p{L}\s']/gu, ' ').replace(/\s+/g, ' ').trim(); return l.text && clean && !DATE_ONLY.test(clean) && !UI_TEXT.test(clean); });
        // the courier (phone owner) writes on ONE side (English WhatsApp: right, Arabic WhatsApp: left); the customer only on the other side.
        // Short centred lines are date chips ("Today", "Yesterday", "1 unread message"), not messages.
        {
            const cl = lines.filter(l => l.by === 'courier');
            const avg = cl.length >= 2 ? cl.reduce((a, l) => a + l.cx, 0) / cl.length : W / 2;
            const isCompanyChat = RX.companyChat.test(normAr(latinDigits(data.text || '')));   // J&T WhatsApp has its own layout
            const side = isCompanyChat ? null : avg > W * 0.6 ? 'right' : avg < W * 0.4 ? 'left' : null;
            for (const l of lines) {
                if (l.by !== 'customer') continue;
                if (Math.abs(l.cx - W / 2) < W * 0.025 && (l.x1 - l.x0) < W * 0.4) { l.by = 'other'; continue; }   // exactly centred = date chip
                if (side === 'right' && l.x0 > W * 0.45) l.by = 'other';   // starts in the courier's half
                if (side === 'left' && l.x1 < W * 0.55) l.by = 'other';
            }
        }
        const kbTop = keyboardTop(shp.list.map(c => shp.box(c)), W, H);
        const body = lines.filter(l => l.y > top && l.y < kbTop && !/^\+?\d[\d\s\-]{8,}\.*$/.test(l.text));   // a bare phone number line / the keyboard is not a message
        // chat date labels ("Today", "Yesterday", a weekday, a date) sit centred between the messages: everything below the last
        // "Today" label is today's; everything under another label, or above the first label, is from an earlier day
        const CHAT_LABEL = /^(today|اليوم|yesterday|امس|الامس|(?:sun|mon|tues|wednes|thurs|fri|satur)day|السبت|الاحد|الاثنين|الثلاثاء|الاربعاء|الخميس|الجمعه|\d{1,2}\s*[\/.\-]\s*\d{1,2}(?:\s*[\/.\-]\s*\d{2,4})?|\d{1,2}\s+[a-z\u0600-\u06FF]+(?:\s+\d{4})?)$/i;
        const isTodayLabel = t => /^(today|اليوم)$/i.test(t);
        const dateLabels = (data.lines || []).map(l => { const b = l.bbox || {}; return { t: stripTime(normAr(latinDigits(l.text || ''))).replace(/[^\p{L}\p{N}\s\/.\-]/gu, '').trim(), y: (b.y0 + b.y1) / 2, cx: (b.x0 + b.x1) / 2, w: b.x1 - b.x0 }; })
            .filter(l => l.t && CHAT_LABEL.test(l.t) && Math.abs(l.cx - W / 2) < W * 0.12 && l.w < W * 0.5).sort((a, b) => a.y - b.y)
            // v12.8: a label counts only if it is a real chat date: a date after the audit day (the watermark) or an unreadable one is dropped,
            // and a label with the audit day's own date counts as "Today"
            .map(l => { if (!auditDate) return { y: l.y, today: isTodayLabel(l.t) }; const st = chatDateState(l.t, auditDate); return st ? { y: l.y, today: st.today } : null; }).filter(Boolean);
        const todayAt = y => { if (!dateLabels.length) return null; const above = dateLabels.filter(l => l.y < y); return above.length ? above[above.length - 1].today : false; };
        for (const l of body) l.today = todayAt(l.y);
        const all = normAr(latinDigits(data.text || ''));
        const isCallLog = (RX.callLog.test(all) || /outgoing|incoming|مكالمه\s*(?:صادره|وارده)/i.test(all)) && /\+?\d[\d\s]{7,}/.test(all);
        // call log: lines between "Today/اليوم" and the first older date label ("Yesterday/أمس", a weekday, a date)
        let todayTalk = 0, callsToday = 0, onlyOld = false, durUnknown = false, afterTalk = 0, lastTalkAt = '', seqKnown = false, durUncertain = false;
        const rows = [];
        // text used for talk durations: ring time of MISSED calls ("تم الرن لمدة ٥٦ ثانية", "rang for 56s") is not talking;
        // a number in brackets next to a call time "(33)" is a duration even when the "ث" was not read
        const talkText = ls => ls.map(l => l.t)
            .filter(t => !/لم\s*يرد|missed|فائته|الرن\s*لمده|rang\s*for|ringing/i.test(t))
            .map(t => {
                // inside brackets: "(33ث)" / "(0ت)" = seconds, "(2د)" = minutes; a bare "(20)" proves nothing (it was zoom-checked before this)
                t = t.replace(/\((\d{1,3})\s*([^)\d\s]{0,2})\s*\)/g, (m, n, u) => /^[ثت]/.test(u) ? '(' + n + ' ث)' : /^د/.test(u) ? '(' + n + ' د)' : '(#' + n + ')');
                // outside brackets a short "د"/"ث" is not trusted: a clock time "٥:١٥" can be misread as "59د"
                return t.replace(/\([^)]*\)|[^()]+/g, seg => seg[0] === '(' ? seg : seg.replace(/(\d+)\s*[دثت](?![\u0600-\u06FF])/g, '$1'));
            })
            .join(' \n ');
        if (isCallLog) {
            const raw = (data.lines || []).map(l => { const b = l.bbox || {}; return { t: normAr(latinDigits(l.text || '')).replace(/[\u200e\u200f]/g, '').trim(), y: (b.y0 + b.y1) / 2, x0: b.x0, x1: b.x1, y0: b.y0, y1: b.y1 }; }).filter(l => l.t).sort((a, b) => a.y - b.y);
            // right-to-left text: OCR often gives ")43(" or ")33ث(" — turn it the right way round
            raw.forEach(l => { l.t = l.t.replace(/\)\s*([^()]{0,8}?)\s*\(/g, (m, x) => /\d/.test(x) ? '(' + x.trim() + ')' : m); });
            // "(20)" without its "ث": zoom into that spot and read only digits + units. Count it only when "(N ث)" is really there.
            for (const l of raw.filter(l => /\(\s*\d{1,3}\s*\)/.test(l.t)).slice(0, 8)) {
                const n = await zoomBracket(cv, W, H, l);
                if (n == null) { const m = l.t.match(/\(\s*(\d{1,3})\s*\)/); if (m && +m[1] > 0) durUncertain = true; }
                else l.t = l.t.replace(/\(\s*\d{1,3}\s*\)/, '(' + n + 'ث)');
            }
            const OLD_LABEL = /^(?:yesterday|older|earlier|اقدم|الاقدم|امس|الامس|(?:sun|mon|tues|wednes|thurs|fri|satur)day\b.*|السبت|الاحد|الاثنين|الثلاثاء|الاربعاء|الخميس|الجمعه|\d{1,2}\s+(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*.*|\d{1,2}\s*[\/.\-]\s*\d{1,2}(?:\s*[\/.\-]\s*\d{2,4})?)$/i;
            const TODAY_LABEL = /^(?:today|اليوم)$/i;
            const yToday = (raw.find(l => TODAY_LABEL.test(l.t)) || {}).y;
            const yOld = (raw.find(l => OLD_LABEL.test(l.t) && (yToday == null || l.y > yToday)) || {}).y;
            let todayLines = raw.filter(l => (yToday == null || l.y > yToday) && (yOld == null || l.y < yOld));
            // some phones write a DATE next to every call ("١١/١٤") instead of Today / Yesterday labels
            const DATE_ROW = /^(\d{1,2})\s*[\/.\-]\s*(\d{1,2})(?:\s*[\/.\-]\s*(\d{2,4}))?$/;
            const MONTHS = { يناير: 1, فبراير: 2, مارس: 3, ابريل: 4, مايو: 5, يونيو: 6, يوليو: 7, اغسطس: 8, سبتمبر: 9, اكتوبر: 10, نوفمبر: 11, ديسمبر: 12, jan: 1, feb: 2, mar: 3, apr: 4, may: 5, jun: 6, jul: 7, aug: 8, sep: 9, oct: 10, nov: 11, dec: 12 };
            const DATE_ROW_M = /^(\d{1,2})\s+([a-z\u0600-\u06FF]+)\.?(?:\s+\d{4})?$/i;
            const monthOf = name => MONTHS[name] || MONTHS[String(name).slice(0, 3).toLowerCase()] || 0;
            const rowDate = t => { let m = t.match(DATE_ROW); if (m) return { a: +m[1], b: +m[2], mm: 0 }; m = t.match(DATE_ROW_M); if (m && monthOf(m[2])) return { a: +m[1], b: monthOf(m[2]), mm: 1 }; return null; };
            const dateRows = raw.filter(l => rowDate(l.t));
            let rowDates = false, anyToday = false;
            if (dateRows.length && auditDate) {
                const am = +auditDate.slice(5, 7), ad = +auditDate.slice(8, 10);
                const sameDay = t => { const d = rowDate(t); if (!d) return false; return d.mm ? (d.a === ad && d.b === am) : ((d.a === am && d.b === ad) || (d.a === ad && d.b === am)); };
                anyToday = dateRows.some(d => sameDay(d.t));
                if (anyToday || dateRows.length >= 2) {
                    rowDates = true;
                    const lh = Math.max(14, raw.reduce((a, l) => a + ((l.y1 || 0) - (l.y0 || 0)), 0) / raw.length);
                    const isToday = l => { let best = null; for (const d of dateRows) { const dy = Math.abs(d.y - l.y); if (dy < lh * 2.5 && (!best || dy < best.dy)) best = { dy: dy, d: d }; } return !!best && sameDay(best.d.t); };
                    todayLines = raw.filter(l => !rowDate(l.t) && isToday(l));
                }
            }
            const MON_RX = '(jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec|يناير|فبراير|مارس|ابريل|مايو|يونيو|يوليو|اغسطس|سبتمبر|اكتوبر|نوفمبر|ديسمبر)';
            const INL1 = new RegExp(MON_RX + '[a-z]*\\.?\\s*(\\d{1,2})(?!\\d)', 'i'), INL2 = new RegExp('(?:^|\\D)(\\d{1,2})\\s*' + MON_RX, 'i');
            const otherDay = t => {
                if (!auditDate) return false;
                let mo, d, m = t.match(INL1);
                if (m) { mo = monthOf(m[1]); d = +m[2]; } else if ((m = t.match(INL2))) { mo = monthOf(m[2]); d = +m[1]; } else return false;
                return !!mo && !(mo === +auditDate.slice(5, 7) && d === +auditDate.slice(8, 10));
            };
            todayLines = todayLines.filter(l => !otherDay(l.t));
            const rawNow = raw.filter(l => !otherDay(l.t));
            const OUT = /[o0q]ut\s*[g9]?o[il1]n[g9]|[o0q]utg|going\s*ca[il1]l|مكالمه\s*صادره|صادره/i;   // "Outgoing" with small OCR slips
            const TIME_ONLY = /^\d{1,2}[:.]\d{2}\s*(?:am|pm|ص|م)?$/i;                                         // a call row always has its time
            const INC0 = /incoming|in\s*coming|مكالمه\s*وارده|وارده|لم\s*يرد|missed/i;
            const countCalls = ls => Math.max(ls.filter(l => OUT.test(l.t)).length, ls.filter(l => TIME_ONLY.test(l.t)).length - ls.filter(l => INC0.test(l.t)).length);   // outgoing only
            callsToday = countCalls(todayLines);
            // order of the calls: a talk EARLIER in the day followed by unanswered calls = "customer asked for a time, then did not answer"
            {
                const TIME_RX = /(\d{1,2})[:.](\d{2})\s*(am|pm|ص|م)?/i;
                const toMin = t => { const m = String(t).match(TIME_RX); if (!m) return null; let h = +m[1], mi = +m[2]; const ap = (m[3] || '').toLowerCase(); if (ap === 'pm' || ap === 'م') { if (h < 12) h += 12; } else if (ap === 'am' || ap === 'ص') { if (h === 12) h = 0; } return h * 60 + mi; };
                const lh2 = Math.max(14, raw.reduce((a, l) => a + ((l.y1 || 0) - (l.y0 || 0)), 0) / Math.max(1, raw.length));
                const src = (rowDates || yToday != null || yOld != null) ? todayLines : rawNow;
                const INC = /incoming|in\s*coming|مكالمه\s*وارده|وارده/i;
                const outs = src.filter(l => OUT.test(l.t) || INC.test(l.t) || /لم\s*يرد|missed/i.test(l.t));
                for (const o of outs) {
                    const tl = src.filter(l => l !== o && TIME_RX.test(l.t) && Math.abs(l.y - o.y) < lh2 * 2.5).sort((a, b) => Math.abs(a.y - o.y) - Math.abs(b.y - o.y))[0];
                    const timeMin = toMin(tl ? tl.t : o.t);
                    const missed = /لم\s*يرد|missed/i.test(o.t);
                    const talk = missed ? 0 : durationSecs(talkText([o].concat(tl ? [tl] : [])));
                    rows.push({ time: timeMin, talk: talk, missed: missed, out: OUT.test(o.t), inc: INC.test(o.t) });
                }
                const sf = sequenceFacts(rows);
                afterTalk = sf.afterTalk; lastTalkAt = sf.lastTalkAt; seqKnown = sf.known;
            }
            todayTalk = durationSecs(talkText(todayLines));
            onlyOld = rowDates ? !anyToday : (yOld != null && callsToday === 0 && (yToday == null || yOld < yToday));
            if (!rowDates && yToday == null && yOld == null) { callsToday = countCalls(rawNow); todayTalk = durationSecs(talkText(rawNow)); }
            // (helper above: talkText) Arabic call details often show the duration as a tiny "٣١ث" (ث = seconds, د = minutes) on the OTHER side of the row.
            // Read that small spot zoomed in. Any duration there = the call was connected.
            if (todayTalk === 0 && /مكالمه/.test(all)) {
                const rows = (yToday == null && yOld == null ? raw : todayLines).filter(l => OUT.test(l.t)).slice(0, 6);
                for (const l of rows) {
                    const d = await readDurationSpot(cv, px, W, H, l);
                    if (d && d.s > 0) { todayTalk = Math.max(todayTalk, d.s); if (d.unknown) durUnknown = true; }
                }
            }
        }
        const company = RX.companyChat.test(all);
        // J&T courier app screen with the customer's phone numbers: are they real Saudi numbers?
        const appScreen = /رقم\s*الهاتف|الهاتف\s*البديل|phone\s*number|alternate\s*(?:phone|number)|مصدر\s*الطلب|التسجيل\s*الغير/i.test(all);
        let badNumber = '';
        if (appScreen) {
            const ls = (data.lines || []).map(l => normAr(latinDigits(l.text || ''))).map(t => t.replace(/[\u200e\u200f]/g, ''));
            for (let i = 0; i < ls.length; i++) {
                if (!/هاتف|phone|mobile|جوال/i.test(ls[i])) continue;   // "رقم الهاتف" even when OCR bends a letter
                for (const t of [ls[i], ls[i + 1] || '', ls[i + 2] || '']) {
                    const m = t.match(/\+?\d[\d\s\-]{6,}\d/g);
                    if (!m) continue;
                    for (const num of m) { const v = saudiNumber(num); if (v === 'bad') { badNumber = num.trim(); break; } }
                    if (badNumber) break;
                }
                if (badNumber) break;
            }
        }
        const isChat = company || (body.some(l => l.by === 'courier') && body.some(l => l.by === 'customer'));
        const weak = [];
        const r = {
            hash: hash,
            text: all.replace(/\s+/g, ' ').slice(0, 400),
            dark: dark,
            kind: isCallLog ? 'call log' : company ? 'company chat' : isChat ? 'chat' : appScreen ? 'app screen' : RX.mapsApp.test(all) ? 'maps' : 'picture',
            badNumber: badNumber,
            talkSec: isCallLog ? todayTalk : 0,
            durUnknown: isCallLog && durUnknown,
            afterTalk: isCallLog ? afterTalk : 0,
            lastTalkAt: isCallLog ? lastTalkAt : '',
            seqKnown: isCallLog && seqKnown,
            durUncertain: isCallLog && durUncertain,
            callsToday: isCallLog ? callsToday : 0,
            notAnswered: isCallLog && RX.notAnswered.test(all),
            old: isCallLog && onlyOld,
            cancelBy: null, reschBy: null, locationBy: null, wrongBy: null, areaByCustomer: false, weak: weak, custWroteToday: null, dateLabels: [], stamps: [], staleDate: '', courierIntents: [], agreed: '',
            customerMsgs: isChat ? body.filter(l => l.by === 'customer' && l.conf >= MIN_CONF && /[\u0600-\u06FFa-z]{2,}/i.test(stripTime(l.text))).length : 0
        };
        if (!isCallLog) {
            const who = (rx, name, minConf) => {
                const test = rx === RX.cancel ? saysCancel : rx === RX.resched ? saysResched : (t => rx.test(t));
                const hits = body.filter(l => test(l.text));
                if (!hits.length) return null;
                const strong = hits.filter(h => h.conf >= (minConf || MIN_CONF));
                if (!strong.length) { weak.push(name); return null; }
                if (!isChat) return 'unknown';
                if (strong.some(h => h.by === 'customer')) return 'customer';
                if (strong.some(h => h.by === 'courier')) return 'courier';
                return 'unknown';
            };
            r.cancelBy = who(RX.cancel, 'cancel');
            r.reschBy = who(RX.resched, 'reschedule');
            r.locationBy = who(RX.location, 'location', 40);   // a maps link is a very specific pattern: lower confidence is enough
            r.wrongBy = who(WRONGNUM_RX, 'wrong number');
            const pin = findMap(px, W, H);
            if (pin && (!r.locationBy || r.locationBy === 'unknown')) {
                const avg = w => { const xs = body.filter(l => l.by === w).map(l => l.cx); return xs.length ? xs.reduce((a, b) => a + b, 0) / xs.length : null; };
                const cu = avg('customer'), co = avg('courier');
                if (company) r.locationBy = 'customer';
                // the courier's bubbles are all on one side: a map on the other side was sent by the customer
                else if (co != null && Math.abs(co - W / 2) > W * 0.06) r.locationBy = (co > W / 2) === (pin.x > W / 2) ? 'courier' : 'customer';
                else if (cu != null && co != null) r.locationBy = Math.abs(pin.x - cu) <= Math.abs(pin.x - co) ? 'customer' : 'courier';
                else r.locationBy = isChat ? 'unknown' : 'maps';
            }
            if (!r.locationBy && RX.mapsApp.test(all)) r.locationBy = 'maps';
            const arx = areaListRx();
            r.areaByCustomer = isChat && body.some(l => l.by === 'customer' && l.conf >= MIN_CONF && (RX.selfArea.test(l.text) || arx.test(l.text)));
            // the courier states cancel/reschedule and the customer answers with a short "yes" right below it = the customer agreed
            const AFFIRM = /^(?:ايه|ايوه|ايوا|اي|اه|نعم|اوك|اوكي|اوكيه|تمام|صح|تم|ماشي|حسنا|اكيد|طيب|اجل|يس|yes|yeah|yep|ya|ok|okay|okey|sure|fine|done|right|correct)[\s!.،؟?]*$/i;
            const lhA = Math.max(14, body.reduce((a, l) => a + Math.abs(((l.y1 || 0) - (l.y0 || 0)) || 0), 0) / Math.max(1, body.length)) || 30;
            r.courierIntents = isChat ? body.filter(l => l.by === 'courier' && l.conf >= MIN_CONF && (saysCancel(l.text) || saysResched(l.text)))
                .map(l => ({ y: l.y, cancel: saysCancel(l.text), resched: saysResched(l.text) })) : [];
            r.agreeLh = lhA;
            if (isChat && r.courierIntents.length) {
                const ys = body.filter(l => l.by === 'customer' && l.conf >= 40 && AFFIRM.test(stripTime(l.text).trim()));
                for (const y of ys) {
                    const ci = r.courierIntents.filter(c => c.y < y.y && y.y - c.y < lhA * 7).pop();
                    if (!ci) continue;
                    if (ci.cancel && r.cancelBy !== 'customer') { r.cancelBy = 'customer'; r.agreed = 'cancel'; }
                    if (ci.resched && r.reschBy !== 'customer') { r.reschBy = 'customer'; r.agreed = r.agreed ? r.agreed + '+reschedule' : 'reschedule'; }
                }
            }
            // message date stamps ("28-11 14:16"): a line whose stamp is dated before the audit date is from an earlier day
            const stampList = (data.lines || []).map(l => { const b = l.bbox || {}; const st = (l.confidence || 0) >= 45 ? stampState(l.text, auditDate) : null; return st ? { y: (b.y0 + b.y1) / 2, today: st.today, label: st.label } : null; }).filter(Boolean);
            r.stamps = stampList;
            for (const l of body) { const sp = stampFor(stampList, l.y, lhA); if (sp) { l.today = sp.today; l.stamp = sp.label; } }
            // customer cancel / reschedule lines: written today? (true / false / null = no date labels in the picture)
            const said = body.filter(l => l.by === 'customer' && l.conf >= MIN_CONF && (saysCancel(l.text) || saysResched(l.text)))
                .concat(r.agreed ? body.filter(l => l.by === 'customer' && l.conf >= 40 && AFFIRM.test(stripTime(l.text).trim())) : []);
            const custAll = body.filter(l => l.by === 'customer' && l.conf >= MIN_CONF && l.y < H * 0.9 && (l.text.match(/[\u0600-\u06FFa-z]/gi) || []).length >= 3);
            // true = customer wrote cancel/reschedule today; false = the customer's lines are all from an earlier day; null = cannot tell
            r.custProof = said.length ? said[0].text : '';
            r.custWroteToday = said.length ? (said.some(l => l.today === true || l.today === null) ? true : false)
                : (dateLabels.length && custAll.length && custAll.every(l => l.today === false)) ? false : null;
            r.dateLabels = dateLabels;
            // v12.8: "session has expired" in the J&T chat = the customer's messages there are more than 24 h old
            r.sessionExpired = SESSION_RX.test(normAr(latinDigits(data.text || ''))) && RX.companyChat.test(normAr(latinDigits(data.text || '')));
            // v13.7: in the company chat a TIME-ONLY stamp ("10:19") right above the customer's message = written today: the banner does not count then
            const timeOnly = (data.lines || []).filter(l => (l.confidence || 0) >= 45 && /^\s*\d{1,2}\s*:\s*\d{2}\s*(?:am|pm|ص|م)?\s*$/i.test(latinDigits(l.text || ''))).map(l => ((l.bbox || {}).y0 + (l.bbox || {}).y1) / 2);
            const stampedToday = said.some(l => l.today === true || timeOnly.some(y => l.y - y > 0 && l.y - y < lhA * 3));
            if (r.sessionExpired && said.length && !stampedToday) r.custWroteToday = false;
            { const sl = said.find(l => l.stamp && l.today === false); r.staleDate = r.custWroteToday === false ? (sl ? sl.stamp : r.sessionExpired && said.length ? EXPIRED_LABEL : '') : ''; }
        }
        r.lines = body.filter(l => l.conf >= 50 && (l.text.match(/[\u0600-\u06FFa-z]/gi) || []).length >= 5 && (l.by === 'courier' || l.by === 'customer'))
            .slice(0, 25).map(l => ({ t: l.text.slice(0, 60), by: l.by }));
        IMG_CACHE.set(key, r);
        saveImgCache();
        return r;
    }
    // ---------- Fuzzy word match (OCR often misses ONE letter: كتسل / كسل instead of كنسل) ----------
    function lev(a, b) {
        const d = Array.from({ length: b.length + 1 }, (_, i) => i);
        for (let i = 1; i <= a.length; i++) {
            let p = d[0]; d[0] = i;
            for (let j = 1; j <= b.length; j++) { const t = d[j]; d[j] = Math.min(d[j] + 1, d[j - 1] + 1, p + (a[i - 1] !== b[j - 1] ? 1 : 0)); p = t; }
        }
        return d[b.length];
    }
    const FUZZY = {
        cancel: ['كنسل', 'كنسله', 'كانسل', 'كنسلو', 'الغاء', 'الغيه', 'الغيها', 'cancel'],
        resched: ['تاجيل', 'بكره', 'بعدين', 'الاحد', 'الاثنين', 'الثلاثاء', 'الاربعاء', 'الخميس', 'الجمعه', 'السبت', 'tomorrow']
    };
    const WANT = /^(?:اب|ابغ|ابي|ابا|بغي|بغا|ودي|نبي|نبغ)/;
    function fuzzyHit(text, kind) {
        const all = normAr(String(text)).toLowerCase().split(/[\s.,!?؟،:؛\-"'()]+/).map(w => w.replace(/^و(?=..)/, '')).filter(Boolean);
        if (kind === 'cancel') {
            // "الغاء طلبيه" typed badly ("اغاظ طلبيه", "الغا الطلب"): a word close to cancel + order/shipment word
            for (let i = 0; i + 1 < all.length; i++) {
                if (!/^(ال)?(طلب|شحن)/.test(all[i + 1]) || WANT.test(all[i])) continue;
                if (all[i].length >= 4 && (lev(all[i], 'الغاء') <= 2 || lev(all[i], 'كنسل') <= 1)) return true;
            }
        }
        // "I want" words (ابغى / ابي / ابغاه) look like "cancel" (الغي) but mean the opposite: never fuzzy-match them
        const words = all.filter(w => w.length >= 3 && !(kind === 'cancel' && WANT.test(w)));
        for (const w of words) for (const k of FUZZY[kind]) {
            if (w === k) return true;
            if (k.length >= 4 && Math.abs(w.length - k.length) <= 1 && lev(w, k) <= 1) return true;
        }
        return false;
    }
    // other ways a customer refuses the parcel (44 group): not what I ordered, no money, duplicate, out of city, wants to open it first
    const REFUSE_RX = new RegExp("(?:not\\s*what\\s*i\\s*order|wrong\\s*(?:item|order|product)|different\\s*(?:item|product)|not\\s*my\\s*order|no\\s*money|don'?t\\s*have\\s*(?:the\\s*)?money|duplicate|ordered\\s*twice|out\\s*of\\s*(?:town|city)|travel\\w*|open\\s*(?:the\\s*)?(?:package|parcel|box)|want\\s*to\\s*(?:open|see|check))|" +
        arWords(['مو\\s*(?:اللي|الي)\\s*طلبت\\S*', 'مب\\s*(?:اللي|الي)\\s*طلبت\\S*', 'مش\\s*(?:اللي|الي)\\s*طلبت\\S*', 'غير\\s*(?:اللي|الي)\\s*طلبت\\S*', 'ليس\\s*ما\\s*طلبت\\S*', 'ما\\s*طلبت\\s*(?:هذا|ذا|كذا|هالشي)', 'الطلب\\s*غلط', 'طلب\\s*غلط', 'مو\\s*طلبي', 'مب\\s*طلبي', 'مش\\s*طلبي', 'غلط\\s*الطلب',
                 'ما\\s*(?:عندي|معي)\\s*(?:فلوس|كاش|مبلغ|فلوسه?)', 'ماعندي\\s*فلوس', 'مافي\\s*فلوس', 'ما\\s*في\\s*فلوس',
                 'مكرر', 'طلبت\\s*مرتين', 'طلبين', 'مرتين',
                 'خارج\\s*المدينه', 'برا\\s*المدينه', 'بره\\s*المدينه', 'مسافر', 'مسافره', 'خارج\\s*المنطقه', 'مو\\s*في\\s*المدينه', 'ماني\\s*في\\s*المدينه',
                 'افتح\\S*', 'نفتح\\S*', 'اشوف\\s*الطلب', 'اشيك\\s*(?:على|ع)\\s*الطلب', 'ابي\\s*اشوف\\S*',
                 // the courier writing what the customer said: "no longer wants it", "refuses to receive"
                 'لم\\s*يعد\\s*(?:\\S+\\s*)?(?:يرغب|يرقب|يبي|يبغي|يريد)\\S*', 'ما\\s*(?:يبي|يبغي|يريد)\\S*', 'لا\\s*(?:يرغب|يريد|يبي)\\S*', 'يرفض\\S*', 'رافض\\S*', 'رفض\\s*الاستلام', 'مو\\s*راضي\\s*يستلم\\S*', 'ما\\s*يستلم\\S*']), 'i');
    // a word that LOOKS like a proof word (one or two letters off) -> worth reading the bubble again more carefully
    const NEAR_KEYS = ['كنسل', 'كانسل', 'الغاء', 'الغي', 'الغيه', 'تاجيل', 'اجل', 'بكره', 'بكرا', 'بعدين', 'موجود', 'مسافر', 'يرغب', 'خارج', 'غلط', 'فلوس', 'مكرر', 'الخميس', 'الجمعه', 'السبت', 'الاحد', 'الاثنين', 'الثلاثاء', 'الاربعاء', 'cancel', 'tomorrow', 'wrong'];
    function nearKeyword(t) {
        const ws = normAr(String(t)).toLowerCase().split(/[\s.,!?؟،:؛\-"'()]+/).map(w => w.replace(/^و(?=..)/, '')).filter(w => w.length >= 3);
        for (const w of ws) for (const k of NEAR_KEYS) { const d = lev(w, k); if (d === 0 || (k.length >= 4 && d <= 2 && Math.abs(w.length - k.length) <= 2) || (k.length === 3 && d <= 1)) return true; }
        return false;
    }
    // OCR often glues two Arabic words: "الغاءالطلبيه", "كنسلالطلب", "تاجيلالشحنه" -> split before the next "ال"
    const deglue = t => String(t).replace(/(كنسل|كانسل|الغاء|الغي|الغيه|تاجيل|اجل|بكره|بكرا|ارجع|رجع)(?=ال)/g, '$1 ');
    const saysCancel = t => { const g = deglue(t); return RX.cancel.test(g) || REFUSE_RX.test(g) || fuzzyHit(g, 'cancel'); };
    const WRONGNUM_RX = mkRx("wrong\\s*number|wrong\\s*no\\b|not\\s*my\\s*number|i\\s*didn'?t\\s*order|no\\s*order\\s*here",
        ['رقم\\s*(?:غلط|خطا|خاطئ)', 'الرقم\\s*(?:غلط|خطا|خاطئ)', 'غلط\\s*(?:رقم|الرقم|بالرقم)', 'خطا\\s*(?:رقم|الرقم|بالرقم)', 'مو\\s*انا', 'ما\\s*طلبت\\s*شي\\S*', 'ما\\s*عندي\\s*طلب\\S*', 'ماطلبت\\s*شي\\S*', 'انا\\s*ما\\s*طلبت', 'ماني\\s*طالب\\S*', 'ليس\\s*صاحب\\s*الرقم', 'مو\\s*صاحب\\s*الرقم',
         // v12.9
         'مو\\s*رقمي', 'مب\\s*رقمي', 'ليس\\s*رقمي', 'رقمي\\s*غلط', 'الطلب\\s*(?:مو|مب|ليس)\\s*لي', 'ما\\s*اعرف\\s*(?:شي|عن\\s*الطلب)\\S*']);
    const saysWrongNumber = t => WRONGNUM_RX.test(t);
    const saysResched = t => { const g = deglue(t); return RX.resched.test(g) || fuzzyHit(g, 'resched'); };

    // ---------- Close reader for customer bubbles: ONE Arabic reader, its mode (line / block / word) is switched per job ----------
    // Arabic bubble readers: 2 on computers with 8 GB+ memory (two shipments are read at the same time), else 1
    function araCount() { return (navigator.deviceMemory || 4) >= 8 && ocrWorkers() >= 2 ? 2 : 1; }
    function loadAra() {
        if (TG.broken) return Promise.reject(new Error('OCR stopped (memory full)'));
        if (TG.araPool && TG.araPool.length) return Promise.resolve(TG.araPool);
        if (TG.araLoading) return TG.araLoading;
        TG.araLoading = (async () => {
            await loadOCR();
            const mk = async () => {
                const w = await withTimeout(window.Tesseract.createWorker('ara', 1, { errorHandler: e => { if (/memory|Aborted/i.test(String(e))) markOcrBroken('bubble reader'); } }), 120000, 'Arabic reader');
                try { await w.setParameters({ tessedit_pageseg_mode: '7', debug_file: '/dev/null' }); } catch (e) { await w.setParameters({ tessedit_pageseg_mode: '7' }); }
                return { w: w, psm: '7', wl: '', lock: limiter(1), busy: 0 };
            };
            const pool = [await mk()];
            TG.araPool = pool;
            log('📷 Arabic bubble reader ready ✔');
            if (araCount() > 1) mk().then(r => { pool.push(r); log('📷 Second Arabic bubble reader ready ✔'); }, e => log('📷 Second bubble reader skipped: ' + e.message, true));
            return pool;
        })();
        TG.araLoading.catch(() => { TG.araLoading = null; });
        return TG.araLoading;
    }
    function araRead(pool, canvas, psm, whitelist) {
        whitelist = whitelist || '';
        const A = pool.slice().sort((a, b) => a.busy - b.busy)[0];   // the least busy reader
        A.busy++;
        return A.lock(async () => {
            if (A.psm !== psm) { await A.w.setParameters({ tessedit_pageseg_mode: psm }); A.psm = psm; }
            if ((A.wl || '') !== whitelist) { await A.w.setParameters({ tessedit_char_whitelist: whitelist }); A.wl = whitelist; }
            return ocrJob(A.w.recognize(canvas), 20000, 'bubble');
        }).finally(() => { A.busy--; });
    }
    // keep only the dark message ink: the grey time ("1:22 PM") and the watermark disappear
    function inkCanvas(srcCanvas, b, up, thr, dark) {
        const cw = Math.max(1, Math.round((b.w - 4) * up)), ch = Math.max(1, Math.round(b.h * up));
        const c1 = document.createElement('canvas'); c1.width = cw; c1.height = ch;
        const x1 = c1.getContext('2d', { willReadFrequently: true });
        x1.imageSmoothingQuality = 'high';
        x1.drawImage(srcCanvas, b.x + 2, b.y, b.w - 4, b.h, 0, 0, cw, ch);
        const d = x1.getImageData(0, 0, cw, ch), p = d.data;
        if (thr === 'otsu') {
            // the best split between letters and bubble, measured in THIS bubble (thin / grey fonts, low-quality screenshots)
            const hist = new Float64Array(256); let n = 0;
            for (let i = 0; i < p.length; i += 4) { let g = 0.299 * p[i] + 0.587 * p[i + 1] + 0.114 * p[i + 2]; if (dark) g = 255 - g; hist[g | 0]++; n++; }
            let sum = 0; for (let t = 0; t < 256; t++) sum += t * hist[t];
            let wB = 0, sB = 0, best = 0, bestT = 128;
            for (let t = 0; t < 256; t++) {
                wB += hist[t]; if (!wB) continue; const wF = n - wB; if (!wF) break;
                sB += t * hist[t]; const mB = sB / wB, mF = (sum - sB) / wF, v = wB * wF * (mB - mF) * (mB - mF);
                if (v > best) { best = v; bestT = t; }
            }
            thr = Math.min(bestT * 0.9, 170);
        }
        let minX = cw, minY = ch, maxX = -1, maxY = -1;
        for (let y = 0; y < ch; y++) for (let x = 0; x < cw; x++) {
            const i = (y * cw + x) * 4;
            let g = 0.299 * p[i] + 0.587 * p[i + 1] + 0.114 * p[i + 2];
            if (dark) g = 255 - g;
            const ink = g < thr;
            p[i] = p[i + 1] = p[i + 2] = ink ? 0 : 255; p[i + 3] = 255;
            if (ink) { if (x < minX) minX = x; if (x > maxX) maxX = x; if (y < minY) minY = y; if (y > maxY) maxY = y; }
        }
        if (maxX < 0) return null;
        x1.putImageData(d, 0, 0);
        const bw = maxX - minX + 1, bh = maxY - minY + 1;
        const c2 = document.createElement('canvas'); c2.width = bw + 50; c2.height = bh + 50;
        const x2 = c2.getContext('2d');
        x2.fillStyle = '#fff'; x2.fillRect(0, 0, c2.width, c2.height);
        x2.drawImage(c1, minX, minY, bw, bh, 25, 25, bw, bh);
        return c2;
    }
    // is THIS bubble dark (white text) or light (dark text)? decided per bubble, not per picture
    function boxIsDark(px, W, H, b) {
        let s = 0, n = 0;
        for (let y = b.y; y < Math.min(H, b.y + b.h); y += 3) for (let x = b.x; x < Math.min(W, b.x + b.w); x += 3) { const i = (y * W + x) * 4; s += 0.299 * px[i] + 0.587 * px[i + 1] + 0.114 * px[i + 2]; n++; }
        return n > 0 && s / n < 110;
    }
    // tested on 10 real courier screenshots: every customer cancel/reschedule found
    const VARIANTS = [['otsu', 3, '7'], ['otsu', 3, '13'], ['otsu', 2, '7'], ['otsu', 3, '6'], ['otsu', 3, '8'], [90, 3, '7'], [90, 2, '7'], [120, 2, '6'], [120, 3, '8'], [70, 3, '7'], [90, 3, '6'], [120, 3, '6']];
    // Find the customer's OWN text inside white/grey bubbles.
    // A reply-bubble holds a quoted part (beige/darker box) — those rows are skipped, so the courier's quoted text is never counted as the customer's.
    function findBubbles(px, W, H, cls) {
        const isB = (i) => cls.cust(px[i], px[i + 1], px[i + 2]);
        const st = 4, gw = Math.floor(W / st), gh = Math.floor(H / st);
        const mask = new Uint8Array(gw * gh);
        for (let y = 0; y < gh; y++) for (let x = 0; x < gw; x++) if (isB(((y * st) * W + x * st) * 4)) mask[y * gw + x] = 1;
        const seen = new Uint8Array(gw * gh), boxes = [];
        const top = Math.floor(gh * 0.05);
        for (let y0 = top; y0 < gh; y0++) for (let x0 = 0; x0 < gw; x0++) {
            const k0 = y0 * gw + x0;
            if (!mask[k0] || seen[k0]) continue;
            let x1 = x0, x2 = x0, y1 = y0, y2 = y0, n = 0;
            const q = [k0]; seen[k0] = 1;
            while (q.length) {
                const k = q.pop(), x = k % gw, y = (k - x) / gw; n++;
                if (x < x1) x1 = x; if (x > x2) x2 = x; if (y < y1) y1 = y; if (y > y2) y2 = y;
                for (const j of [k - 1, k + 1, k - gw, k + gw]) if (j >= 0 && j < mask.length && mask[j] && !seen[j] && Math.abs((j % gw) - x) <= 1) { seen[j] = 1; q.push(j); }
            }
            const bw = (x2 - x1 + 1), bh = (y2 - y1 + 1);
            if (y1 <= top) continue;
            if (bw * st < 50 || bh * st < 22 || bw > gw * 0.95) continue;
            if (n / (bw * bh) < 0.2) continue;            // reply-bubbles are only a white frame around the quote
            boxes.push({ x: x1 * st, y: y1 * st, w: bw * st, h: bh * st, fill: n / (bw * bh) });
        }
        // split every bubble into bands of rows that are mostly bubble colour (= customer's own text rows)
        const bands = [];
        for (const b of boxes) {
            // a normal bubble is read whole (cutting it can slice big Arabic letters); only reply-bubbles are split
            if (b.fill >= 0.5) { bands.push({ x: b.x, y: b.y, w: b.w, h: b.h }); continue; }
            const mine = [];
            let start = -1;
            for (let yy = b.y; yy <= b.y + b.h; yy++) {
                let on = false;
                if (yy < b.y + b.h && yy < H) {
                    let cnt = 0, tot = 0;
                    for (let xx = b.x; xx < Math.min(W, b.x + b.w); xx += 2) { tot++; if (isB((yy * W + xx) * 4)) cnt++; }
                    on = tot > 0 && cnt / tot >= 0.5;
                }
                if (on && start < 0) start = yy;
                if (!on && start >= 0) { if (yy - start >= 14) mine.push({ x: b.x, y: start, w: b.w, h: yy - start }); start = -1; }
            }
            // join bands with small gaps and give every band some room above/below so letters are not cut
            const merged = [];
            for (const m of mine.sort((a, c) => a.y - c.y)) {
                const last = merged[merged.length - 1];
                if (last && m.y - (last.y + last.h) <= 12) last.h = m.y + m.h - last.y; else merged.push(Object.assign({}, m));
            }
            for (const m of merged) {
                const y0 = Math.max(b.y, m.y - 6), y1 = Math.min(b.y + b.h, m.y + m.h + 6);
                bands.push({ x: m.x, y: y0, w: m.w, h: y1 - y0 });
            }
        }
        return bands;
    }
    // An open phone keyboard = rows of 5+ small boxes of the same size side by side in the lower half.
    // Returns the y where the keyboard starts (everything below it is ignored), or H when there is none.
    function keyboardTop(boxes, W, H) {
        const small = boxes.filter(b => b.w < W * 0.22 && b.h < H * 0.09 && b.y > H * 0.35);
        const rows = [];
        for (const b of small) {
            const r = rows.find(r => Math.abs(r.y - b.y) <= 14 && Math.abs(r.h - b.h) <= 16);
            if (r) r.n++; else rows.push({ y: b.y, h: b.h, n: 1 });
        }
        const keyRows = rows.filter(r => r.n >= 5);
        if (keyRows.length < 2) return H;
        return Math.max(0, Math.min(...keyRows.map(r => r.y)) - 8);
    }
    function hasChatColours(px, cls) {
        let g = 0, n = 0;
        for (let i = 0; i < px.length; i += 4 * 37) { n++; if (cls.courier(px[i], px[i + 1], px[i + 2])) g++; }
        return n > 0 && g / n > 0.02;
    }
    // ---------- Date stamp read zoomed in (J&T company chat: "28-11 14:16" in tiny grey text above each message) ----------
    // The full-page reader misses it, so the strip above a customer bubble is read separately, several times with different
    // contrast; the DAY number must win the vote (tested: "28" read 10 of 11 times on a real screenshot).
    function loadStampW() {
        if (TG.broken) return Promise.reject(new Error('OCR stopped (memory full)'));
        if (TG.stampW) return Promise.resolve(TG.stampW);
        if (TG.stampLoading) return TG.stampLoading;
        TG.stampLoading = (async () => {
            await loadOCR();
            const w = await withTimeout(window.Tesseract.createWorker(['eng', 'ara'], 1, { errorHandler: e => { if (/memory|Aborted/i.test(String(e))) markOcrBroken('date reader'); } }), 120000, 'Date reader');
            try { await w.setParameters({ tessedit_pageseg_mode: '7', debug_file: '/dev/null' }); } catch (e) { await w.setParameters({ tessedit_pageseg_mode: '7' }); }
            TG.stampW = { w: w, lock: limiter(1) };
            return TG.stampW;
        })();
        TG.stampLoading.catch(() => { TG.stampLoading = null; });
        return TG.stampLoading;
    }
    // Arabic digits are often read as letters (٢ = Y, ٨ = A ...): turn them back, then take the number after the clock time
    const STAMP_L = { Y: '2', y: '2', A: '8', V: '7', v: '7', r: '3', o: '5', O: '0', '£': '4', l: '1', I: '1', i: '1', '|': '1' };
    function stampDayOf(raw) {
        const toks = latinDigits(raw).replace(/[YyAVvrO£lIi|o]/g, c => STAMP_L[c]).replace(/\s+/g, ' ').trim().split(' ').filter(t => /\d/.test(t));
        if (!toks.length) return null;
        const last = toks[toks.length - 1].replace(/\D/g, '');
        return last.length >= 2 ? +last.slice(0, 2) : null;
    }
    // day number -> today / earlier day. Only the last 10 days count (anything further is a misread, not a verdict)
    function stampFromDay(day, auditDate) {
        const ay = +auditDate.slice(0, 4), am = +auditDate.slice(5, 7), ad = +auditDate.slice(8, 10), pad = n => String(n).padStart(2, '0');
        if (day < 1 || day > 31) return null;
        if (day === ad) return { today: true, label: pad(day) + '-' + pad(am) };
        const pm = am === 1 ? 12 : am - 1, py = am === 1 ? ay - 1 : ay, dim = new Date(py, pm, 0).getDate();
        const diff = day < ad ? ad - day : ad + dim - day;
        if (diff < 1 || diff > 10) return null;
        return { today: false, label: pad(day) + '-' + pad(day < ad ? am : pm) };
    }
    async function readStampDay(cv, W, H, bx) {
        const x0 = Math.max(0, Math.round(bx.x - 0.02 * W)), x1 = Math.min(W, Math.round(bx.x + 0.2 * W)), y1 = Math.round(bx.y), y0 = Math.max(0, Math.round(bx.y - 0.055 * W));
        const sw = x1 - x0, sh = y1 - y0;
        if (sw < 20 || sh < 8) return null;
        let S; try { S = await loadStampW(); } catch (e) { return null; }
        const px = cv.getContext('2d', { willReadFrequently: true }).getImageData(x0, y0, sw, sh).data;
        const ls = []; for (let i = 0; i < px.length; i += 4) ls.push(0.299 * px[i] + 0.587 * px[i + 1] + 0.114 * px[i + 2]);
        ls.sort((a, b) => a - b);
        const dark = ls[Math.floor(ls.length * 0.5)] < 110, bg = ls[Math.floor(ls.length * (dark ? 0.2 : 0.8))];
        const votes = {}; let valid = 0;
        for (const target of [70, 90, 110]) for (const d of [14, 20, 26, 32]) {
            if (cancelled) break;
            const up = target / sh, cw = Math.round(sw * up) + 60, ch = Math.round(sh * up) + 60;
            const c = document.createElement('canvas'); c.width = cw; c.height = ch;
            const x = c.getContext('2d', { willReadFrequently: true });
            x.fillStyle = '#fff'; x.fillRect(0, 0, cw, ch); x.imageSmoothingQuality = 'high';
            x.drawImage(cv, x0, y0, sw, sh, 30, 30, sw * up, sh * up);
            const dd = x.getImageData(0, 0, cw, ch), p = dd.data;
            for (let i = 0; i < p.length; i += 4) { const l = 0.299 * p[i] + 0.587 * p[i + 1] + 0.114 * p[i + 2]; const ink = dark ? l > bg + d : l < bg - d; p[i] = p[i + 1] = p[i + 2] = ink ? 0 : 255; }
            x.putImageData(dd, 0, 0);
            let txt = '';
            try { txt = (await S.lock(() => ocrJob(S.w.recognize(c), 20000, 'date'))).data.text || ''; } catch (e) { if (TG.broken) return null; continue; }
            const day = stampDayOf(txt);
            if (day != null && day >= 1 && day <= 31) { votes[day] = (votes[day] || 0) + 1; valid++; }
        }
        const top = Object.entries(votes).sort((a, b) => b[1] - a[1])[0];
        if (!top || top[1] < 4 || top[1] / valid < 0.6) return null;   // no clear winner = unreadable, no verdict
        return { day: +top[0], votes: top[1], of: valid };
    }
    async function readCustomerBubbles(url, withStamp, auditDate) {
        const blob = await fetchBlob(url);
        const bmp = await decodeImage(url);
        const scale = Math.max(0.8, Math.min(2, 1200 / bmp.width));
        const W = Math.round(bmp.width * scale), H = Math.round(bmp.height * scale);
        const cv = document.createElement('canvas'); cv.width = W; cv.height = H;
        const ctx = cv.getContext('2d', { willReadFrequently: true });
        ctx.imageSmoothingQuality = 'high';
        ctx.drawImage(bmp, 0, 0, W, H);
        if (bmp.close) bmp.close();
        const px = ctx.getImageData(0, 0, W, H).data;
        const cls = classesOf(px, W, H), dark = cls.dark;
        // newest messages are at the bottom: read bottom-up, max 10 text bands
        const shp = shapeBubbles(px, W, H);
        if (!hasChatColours(px, cls) && !shp.list.some(c => c.type === 'courier')) return [];   // not a chat screenshot
        const boxes = findBubbles(px, W, H, cls);
        for (const c of shp.list) {
            if (c.type !== 'customer') continue;
            const b = shp.box(c), cx = b.x + b.w / 2, cy = b.y + b.h / 2;
            if (!boxes.some(o => cx >= o.x && cx <= o.x + o.w && cy >= o.y && cy <= o.y + o.h)) boxes.push(b);
        }
        const kbTopR = keyboardTop(boxes.concat(shp.list.map(c => shp.box(c))), W, H);
        for (let i = boxes.length - 1; i >= 0; i--) if (boxes[i].y + boxes[i].h / 2 >= kbTopR) boxes.splice(i, 1);   // keyboard keys are not messages
        boxes.sort((a, b) => b.y - a.y).splice(12);
        if (!boxes.length) return [];
        const R = await loadAra();
        const arx = areaListRx();
        const texts = [];
        // for a cancel / reschedule bubble of the J&T company chat: read the date stamp above it
        const addSt = async x => { if (!withStamp || !auditDate || !(saysCancel(x.t) || saysResched(x.t))) return; const r = await readStampDay(cv, W, H, x.b); const s = r && stampFromDay(r.day, auditDate); if (s) x.st = Object.assign({ votes: r.votes, of: r.of }, s); };
        for (const b of boxes) {
            if (cancelled) break;
            const base = Math.max(2, Math.min(4, 140 / Math.max(b.h, 20)));   // same sizes as tested on your screenshots
            const seenT = new Set();
            let hit = false, tries = 0, maxLet = 0, worth = false;
            for (const [thr, up, psm] of VARIANTS) {
                tries++;
                // tested on 51 real screenshots: these two stops halve the reading time and miss no proof
                if (tries === 4 && maxLet < 2) break;   // 3 tries and no letters: picture / map / voice note / sticker, not a text bubble
                if (tries === 5 && !worth) break;       // 4 tries and only noise: nothing worth reading here
                const c = inkCanvas(cv, b, base * up / 2, thr, boxIsDark(px, W, H, b));
                if (!c) break;
                let words = [], conf = 0;
                try {
                    const { data } = await araRead(R, c, psm);
                    const ws = (data.words || []).filter(w => (w.confidence || 0) >= 30);
                    words = ws.map(w => normAr(latinDigits(w.text || '')).trim()).filter(Boolean);
                    conf = ws.length ? ws.reduce((a, w) => a + (w.confidence || 0), 0) / ws.length : (data.confidence || 0);
                    if (!words.length && data.text) words = [normAr(latinDigits(data.text)).trim()];
                } catch (e) { if (TG.broken) throw e; continue; }
                const t = words.join(' ').replace(/\s+/g, ' ').trim();
                const lt = (stripTime(t).replace(/[0-9]/g, '').match(/[\u0600-\u06FFa-z]/gi) || []).length;
                maxLet = Math.max(maxLet, lt);
                if ((lt >= 3 && conf >= 50) || nearKeyword(t)) worth = true;
                if (!t || DATE_ONLY.test(stripTime(t)) || UI_TEXT.test(stripTime(t))) continue;
                if (!/[\u0600-\u06FFa-z]{2,}/i.test(t)) continue;
                seenT.add(t);
                if (saysCancel(t) || saysResched(t) || saysWrongNumber(t) || RX.selfArea.test(t) || arx.test(t) || /^(?:ايه|ايوه|ايوا|اي|اه|نعم|اوك|اوكي|تمام|صح|تم|ماشي|حسنا|اكيد|طيب|yes|yeah|yep|ok|okay|sure|fine|done)[\s!.،؟?]*$/i.test(t.trim())) { texts.push({ t: t, y: b.y + b.h / 2, b: b }); hit = true; break; }
                // read clearly and nothing in it even looks like cancel / reschedule / wrong number -> this bubble is done (saves 5–10 extra reads)
                // (the time "8:19" and digits do not count: at least 4 real letters must have been read)
                if (conf >= 70 && (stripTime(t).replace(/[0-9]/g, '').match(/[\u0600-\u06FFa-z]/gi) || []).length >= 4 && !nearKeyword(t)) break;
            }
            if (hit && !/^(?:ايه|ايوه|ايوا|اي|اه|نعم|اوك|اوكي|تمام|صح|تم|ماشي|حسنا|اكيد|طيب|yes|yeah|yep|ok|okay|sure|fine|done)[\s!.،؟?]*$/i.test(texts[texts.length - 1].t.trim())) { await addSt(texts[texts.length - 1]); return texts; }   // real proof found; a bare "yes" keeps looking
            if (seenT.size) texts.push({ t: [...seenT][0], y: b.y + b.h / 2 });
        }
        return texts;
    }
    // 'ok' = Saudi mobile (+966 5xxxxxxxx / 05xxxxxxxx) or landline (+966 1x xxxxxxx / 01xxxxxxxx), 'bad' = anything else
    // the number a call-log screen shows can be CUT ("+860258670…"): judge it by its beginning only.
    // bad = starts with a foreign country code (+86, +92, 0092 ...) or with a local prefix that no Saudi number has
    function foreignPrefix(num) {
        const t = String(num || '').trim(); let d = t.replace(/\D/g, '');
        if (d.length < 3) return false;
        if (/^\s*(?:\+|00)/.test(t) || d.startsWith('00')) { if (d.startsWith('00')) d = d.slice(2); return !d.startsWith('966'); }
        if (d.startsWith('966')) return false;
        if (d.startsWith('0')) return !/^05|^01[1-7]|^0$/.test(d.length < 2 ? '0' : d.slice(0, 3)) && !/^05/.test(d.slice(0, 2));
        return d.length >= 7 && !/^5\d/.test(d) && !/^1[1-7]/.test(d);
    }
    // a number seen in a call log may be CUT ("+860258670…"): find which registered number of this shipment it is (by its beginning), key = that number's last 4 digits
    const coreDigits = v => { let d = String(v || '').replace(/\D/g, ''); if (d.startsWith('00')) d = d.slice(2); if (d.startsWith('966')) d = d.slice(3); return d.replace(/^0+/, ''); };
    function resolveCallNum(bill, str) {
        const raw = String(str || '').trim(); if (!raw) return '';
        const cut = /…|\.\.\./.test(raw), d = coreDigits(raw), n = NUMS.get(bill);
        if (n) {
            const full = [n.f1, n.f2].filter(Boolean);
            for (const f of full) { const fc = coreDigits(f); if (d.length >= 3 && (cut ? fc.startsWith(d) : (fc === d || fc.endsWith(d.slice(-4))))) return last4(f); }
            if (!cut) { const l = last4(raw); if (l && (l === n.l1 || l === n.l2)) return l; }
        }
        return !cut && last4(raw) ? last4(raw) : raw.replace(/\s+/g, '');
    }
    function saudiNumber(num) {
        let d = String(num).replace(/\D/g, '');
        if (d.length < 7) return 'skip';
        if (d.startsWith('00')) d = d.slice(2);
        if (d.startsWith('966')) d = d.slice(3); else if (d.startsWith('0')) d = d.slice(1);
        if (/^5\d{8}$/.test(d) || /^1[1-7]\d{7}$/.test(d)) return 'ok';
        return 'bad';
    }
    // read one call-log line zoomed in, digits and units only; returns the seconds in "(N ث)", or null when it cannot be confirmed
    async function zoomBracket(cv, W, H, l) {
        if (l.x0 == null || l.y0 == null) return null;
        let A; try { A = await loadAra(); } catch (e) { return null; }
        const pad = 6, x0 = Math.max(0, l.x0 - pad), y0 = Math.max(0, l.y0 - pad), w = Math.min(W, l.x1 + pad) - x0, h = Math.min(H, l.y1 + pad) - y0;
        if (w < 8 || h < 6) return null;
        for (const [target, thr, psm] of [[70, 170, '7'], [100, 195, '6'], [100, 170, '7'], [70, 140, '7']]) {
            const up = Math.max(2, Math.min(6, target / Math.max(h, 8)));
            const c = document.createElement('canvas'); c.width = Math.round(w * up) + 50; c.height = Math.round(h * up) + 50;
            const x = c.getContext('2d', { willReadFrequently: true });
            x.fillStyle = '#fff'; x.fillRect(0, 0, c.width, c.height); x.imageSmoothingQuality = 'high';
            x.drawImage(cv, x0, y0, w, h, 25, 25, w * up, h * up);
            const d = x.getImageData(0, 0, c.width, c.height), p = d.data;
            for (let i = 0; i < p.length; i += 4) { const g = 0.299 * p[i] + 0.587 * p[i + 1] + 0.114 * p[i + 2] < thr ? 0 : 255; p[i] = p[i + 1] = p[i + 2] = g; }
            x.putImageData(d, 0, 0);
            let t = '';
            try { t = latinDigits((await araRead(A, c, psm, '٠١٢٣٤٥٦٧٨٩0123456789ثدتص()م:')).data.text || '').replace(/\s+/g, ''); } catch (e) { return null; }
            const m = t.match(/\((\d{1,3})[ثت]\)/) || t.match(/(\d{1,3})[ثت]\)/);
            if (m) return +m[1];
            const md = t.match(/\((\d{1,2})د\)/);
            if (md) return +md[1] * 60;
        }
        return null;
    }
    async function readDurationSpot(cv, px, W, H, l) {
        if (l.x0 == null || l.y0 == null) return null;
        const h = Math.max(12, l.y1 - l.y0);
        const y0 = Math.max(0, Math.round(l.y0 - h * 0.6)), y1 = Math.min(H, Math.round(l.y1 + h * 1.6));
        // the side away from the call text (RTL rows: text right, duration left)
        const rtl = (l.x0 + l.x1) / 2 > W / 2;
        const x0 = rtl ? 0 : Math.round(l.x1 + 10), x1 = rtl ? Math.round(Math.min(l.x0 - 10, W * 0.4)) : W;
        if (x1 - x0 < 10 || y1 - y0 < 8) return null;
        // ink box inside that spot (skip the screen edge)
        let mx0 = W, my0 = H, mx1 = -1, my1 = -1, n = 0;
        for (let y = y0; y < y1; y++) for (let x = Math.max(x0, Math.round(W * 0.03)); x < Math.min(x1, Math.round(W * 0.97)); x++) {
            const i = (y * W + x) * 4, g = 0.299 * px[i] + 0.587 * px[i + 1] + 0.114 * px[i + 2];
            if (g < 170) { n++; if (x < mx0) mx0 = x; if (x > mx1) mx1 = x; if (y < my0) my0 = y; if (y > my1) my1 = y; }
        }
        if (n < 15 || mx1 - mx0 < 6 || my1 - my0 < 5 || mx1 - mx0 > W * 0.25) return null;
        let A; try { A = await loadAra(); } catch (e) { return null; }
        const pad = 10, bw = mx1 - mx0 + 1 + pad * 2, bh = my1 - my0 + 1 + pad * 2;
        // tested on a real tiny "٣١ث": these three tries each read the seconds mark
        for (const [target, psm] of [[60, '8'], [140, '7'], [90, '8']]) {
            const up = Math.max(3, Math.min(10, target / bh));
            const c = document.createElement('canvas'); c.width = Math.round(bw * up) + 50; c.height = Math.round(bh * up) + 50;
            const x = c.getContext('2d', { willReadFrequently: true });
            x.fillStyle = '#fff'; x.fillRect(0, 0, c.width, c.height); x.imageSmoothingQuality = 'high';
            x.drawImage(cv, mx0 - pad, my0 - pad, bw, bh, 25, 25, bw * up, bh * up);
            const d = x.getImageData(0, 0, c.width, c.height), p = d.data;
            for (let i = 0; i < p.length; i += 4) { const g = 0.299 * p[i] + 0.587 * p[i + 1] + 0.114 * p[i + 2] < 195 ? 0 : 255; p[i] = p[i + 1] = p[i + 2] = g; }
            x.putImageData(d, 0, 0);
            let t = '';
            try { t = (await araRead(A, c, psm, '٠١٢٣٤٥٦٧٨٩0123456789ثدس:')).data.text || ''; } catch (e) { return null; }
            t = latinDigits(t).replace(/\s+/g, '');
            const sec = durationSecs(t.replace(/(\d+)ث/g, '$1 ث').replace(/(\d+)د/g, '$1 د'));
            if (sec > 0) return { s: sec };
            if (/\d+:\d{2}/.test(t)) { const m = t.match(/(\d+):(\d{2})/); return { s: +m[1] * 60 + +m[2] }; }
            if (/(^|[^\d])0+[ثس]/.test(t)) return { s: 0 };                 // "0ث" = 0 seconds = not connected
            if (/ث|س/.test(t) && !/\d/.test(t)) return { s: 1, unknown: true };   // seconds mark is there, digits too small to read
        }
        return null;
    }
    function needsSecond(c) {
        const ev = c.ev, cat = category(c.reason);
        if (!ev || !ev.read || ev.second || ev.ai) return false;
        if (SET.sameDay && (cat === 'CANCEL' || cat === 'RESCH') && (ev.cancelBy === 'customer' || ev.reschBy === 'customer') && ev.custWroteToday == null && (ev.items || []).some(it => it.kind === 'company chat')) return true;   // customer's message found but its date unknown: read the date stamp
        if (cat === 'WRONG') return !ev.wrongBy && !ev.badNumber;
        if (cat === 'NA' || cat === 'REJECT' || cat === 'SILENT' || cat === 'BLOCKED') return ev.cancelBy !== 'customer' && ev.reschBy !== 'customer' && (ev.items || []).some(it => /chat/.test(it.kind || ''));
        return (cat === 'CANCEL' && ev.cancelBy !== 'customer') || (cat === 'RESCH' && ev.reschBy !== 'customer') || (cat === 'ADDR' && ev.locationBy !== 'customer' && !ev.areaByCustomer);
    }
    async function secondPass(c) {
        const ev = c.ev, images = c.imageLinks.slice(0, MAX_PICS);
        const rank = v => ({ customer: 4, maps: 3, courier: 2, unknown: 1 }[v] || 0);
        const pick = (a, b) => (rank(b) > rank(a) ? b : a);
        ev.second = true;
        const arx = areaListRx();
        for (let i = 0; i < images.length; i++) {
            const it = ev.items[i];
            if (!it || !/chat|picture/.test(it.kind)) continue;
            try {
                const found = await readCustomerBubbles(images[i], it.kind === 'company chat', c.date);
                if (!found.length) continue;
                const bubbleTexts = found.map(x => x.t);
                const labels = (it.dateLabels || []);
                const dayOf = y => { const sp = stampFor(it.stamps, y, it.agreeLh || 30); if (sp) return sp.today; if (!labels.length) return null; const above = labels.filter(l => l.y < y); return above.length ? above[above.length - 1].today : false; };
                const saidNow = found.filter(x => saysCancel(x.t) || saysResched(x.t));
                if (saidNow.length && !ev.custProof) ev.custProof = saidNow[0].t;
                if (saidNow.length) { const v = saidNow.some(x => (x.st ? x.st.today : dayOf(x.y)) !== false) ? true : false; if (v) ev.custWroteToday = true; else if (ev.custWroteToday !== true) { ev.custWroteToday = false; const sp = saidNow.map(x => x.st || stampFor(it.stamps, x.y, it.agreeLh || 30)).find(s => s && !s.today); if (sp && !ev.staleDate) { ev.staleDate = sp.label; ev.dateSure = true; ev.dateByZoom = !!saidNow.find(x => x.st); if (ev.dateByZoom) ev.texts.push('[date stamp above the customer message, read zoomed in] ' + sp.label + (sp.of ? ' (' + sp.votes + '/' + sp.of + ' readings agree)' : '')); } } }
                ev.texts.push('[customer bubbles] ' + bubbleTexts.join(' | '));
                const upd = {};
                if (bubbleTexts.some(saysCancel)) { ev.cancelBy = pick(ev.cancelBy, 'customer'); upd.cancelBy = 'customer'; }
                if (bubbleTexts.some(saysResched)) { ev.reschBy = pick(ev.reschBy, 'customer'); upd.reschBy = 'customer'; }
                if (bubbleTexts.some(saysWrongNumber)) { ev.wrongBy = pick(ev.wrongBy, 'customer'); upd.wrongBy = 'customer'; }
                for (const x of found) {
                    if (!/^(?:ايه|ايوه|ايوا|اي|اه|نعم|اوك|اوكي|تمام|صح|تم|ماشي|حسنا|اكيد|طيب|yes|yeah|yep|ok|okay|sure|fine|done)[\s!.،؟?]*$/i.test(x.t.trim())) continue;
                    const ci = (it.courierIntents || []).filter(c => c.y < x.y && x.y - c.y < (it.agreeLh || 30) * 7).pop();
                    if (!ci) continue;
                    if (ci.cancel) { ev.cancelBy = pick(ev.cancelBy, 'customer'); upd.cancelBy = 'customer'; }
                    if (ci.resched) { ev.reschBy = pick(ev.reschBy, 'customer'); upd.reschBy = 'customer'; }
                    ev.texts.push('customer agreed ("' + x.t.trim() + '") under the courier\'s ' + (ci.cancel ? 'cancel' : 'reschedule') + ' message');
                    if (dayOf(x.y) !== false) ev.custWroteToday = true;
                }
                if (bubbleTexts.some(t => RX.selfArea.test(t) || arx.test(t))) { ev.areaByCustomer = true; upd.area = true; }
                ev.customerMsgs = Math.max(ev.customerMsgs || 0, bubbleTexts.length);
                ev.items[i] = Object.assign({}, it, upd);
            } catch (e) { log('📷 Closer read failed for ' + c.bill + ': ' + e.message, true); }
        }
    }
    function areaListRx() {
        const list = normAr(SET.areas || '').split(/[,\n]/).map(s => s.trim()).filter(Boolean)
            .map(s => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
        return list.length ? new RegExp(list.join('|'), 'i') : /$^/;
    }
    async function evidenceFor(images, auditDate) {
        const ev = { images: images.length, read: 0, failed: 0, talkSec: 0, notAnswered: false, old: false,
            cancelBy: null, reschBy: null, locationBy: null, wrongBy: null, areaByCustomer: false, customerMsgs: 0, hashes: [], texts: [], kinds: [], items: [], weak: [], lines: [], custWroteToday: null };
        const rank = v => ({ customer: 4, maps: 3, courier: 2, unknown: 1 }[v] || 0);
        const pick = (a, b) => (rank(b) > rank(a) ? b : a);
        const results = await Promise.all(images.slice(0, MAX_PICS).map(u => analyzeImage(u, auditDate).then(r => ({ r: r }), e => ({ e: e }))));
        for (const one of results) {
            if (one.e) { ev.failed++; ev.err = one.e.message; ev.items.push({ kind: 'not opened', err: one.e.message }); continue; }
            const r = one.r;
            ev.read++;
            if (!r.old) { if (r.talkSec > ev.talkSec) ev.durUnknown = !!r.durUnknown; ev.talkSec = Math.max(ev.talkSec, r.talkSec); }
            ev.callsToday = Math.max(ev.callsToday || 0, r.callsToday || 0);
            if ((r.afterTalk || 0) > (ev.afterTalk || 0)) { ev.afterTalk = r.afterTalk; ev.lastTalkAt = r.lastTalkAt; }
            if (r.seqKnown) ev.seqKnown = true;
            if (r.durUncertain) ev.durUncertain = true;
            ev.notAnswered = ev.notAnswered || r.notAnswered;
            ev.old = ev.old || r.old;
            ev.cancelBy = pick(ev.cancelBy, r.cancelBy);
            ev.reschBy = pick(ev.reschBy, r.reschBy);
            ev.locationBy = pick(ev.locationBy, r.locationBy);
            ev.wrongBy = pick(ev.wrongBy, (r.kind === 'chat' || r.kind === 'company chat') ? r.wrongBy : null);   // only a CHAT can "say" wrong number
            if (r.badNumber && !ev.badNumber) ev.badNumber = r.badNumber;
            ev.areaByCustomer = ev.areaByCustomer || r.areaByCustomer;
            if (r.custProof && !ev.custProof) ev.custProof = r.custProof;
            if (r.custWroteToday === true) ev.custWroteToday = true; else if (r.custWroteToday === false && ev.custWroteToday !== true) ev.custWroteToday = false;
            if (r.staleDate && !ev.staleDate) { ev.staleDate = r.staleDate; ev.dateSure = true; }   // an explicit date stamp older than the audit date
            ev.customerMsgs += r.customerMsgs || 0;
            ev.hashes.push(r.hash);
            (r.weak || []).forEach(w => { if (!ev.weak.includes(w)) ev.weak.push(w); });
            ev.texts.push(r.text); ev.kinds.push(r.kind);
            ev.lines = (ev.lines || []).concat(r.lines || []);
            if (r.agreed) ev.texts.push('customer agreed with a short "yes" under the courier\'s ' + r.agreed + ' message');
            ev.items.push({ kind: r.kind, stamps: r.stamps || [], staleDate: r.staleDate || '', dateLabels: r.dateLabels || [], courierIntents: r.courierIntents || [], agreeLh: r.agreeLh || 30, talkSec: r.talkSec, durUnknown: r.durUnknown, callsToday: r.callsToday, afterTalk: r.afterTalk, lastTalkAt: r.lastTalkAt, badNumber: r.badNumber, notAnswered: r.notAnswered, old: r.old, cancelBy: r.cancelBy, reschBy: r.reschBy, locationBy: r.locationBy, area: r.areaByCustomer, weak: r.weak, empty: !(r.text || '').trim() });
        }
        return ev;
    }

    // ============================================================
    // K. Gemini AI (optional — OFF by default, turn on in Rules)
    // ============================================================
    const LS_AI = 'FAD_AI_CACHE_V29';
    try { ['FAD_AI_CACHE_V1', 'FAD_AI_CACHE_V21', 'FAD_AI_CACHE_V22', 'FAD_AI_CACHE_V23', 'FAD_AI_CACHE_V24', 'FAD_AI_CACHE_V25', 'FAD_AI_CACHE_V26', 'FAD_AI_CACHE_V27', 'FAD_AI_CACHE_V28', 'FAD_AI_CACHE_V2', 'FAD_AI_CACHE_V3', 'FAD_AI_CACHE_V4', 'FAD_AI_CACHE_V5', 'FAD_AI_CACHE_V6', 'FAD_AI_CACHE_V7', 'FAD_AI_CACHE_V8', 'FAD_AI_CACHE_V9', 'FAD_AI_CACHE_V10', 'FAD_AI_CACHE_V11', 'FAD_AI_CACHE_V12', 'FAD_AI_CACHE_V13', 'FAD_AI_CACHE_V14', 'FAD_AI_CACHE_V15', 'FAD_AI_CACHE_V16'].forEach(k => localStorage.removeItem(k)); } catch (e) {}
    const AI_CACHE = new Map();
    try { Object.entries(JSON.parse(localStorage.getItem(LS_AI) || '{}')).forEach(([k, v]) => AI_CACHE.set(k, v)); } catch (e) {}
    let aiTimer = null;
    function saveAiCache() {
        clearTimeout(aiTimer);
        aiTimer = setTimeout(() => { try { localStorage.setItem(LS_AI, JSON.stringify(Object.fromEntries([...AI_CACHE.entries()].slice(-2000)))); } catch (e) {} }, 1500);
    }
    const aiOn = () => !!(SET.useAI && SET.geminiKey);
    let aiFails = 0;
    async function imageToBase64(url) {
        const blob = await fetchBlob(url);
        const hash = await blobHash(blob);
        const bmp = await decodeImage(url);
        const scale = Math.min(1, 1280 / Math.max(bmp.width, bmp.height));
        const W = Math.round(bmp.width * scale), H = Math.round(bmp.height * scale);
        const cv = document.createElement('canvas'); cv.width = W; cv.height = H;
        cv.getContext('2d').drawImage(bmp, 0, 0, W, H);
        if (bmp.close) bmp.close();
        const dataUrl = cv.toDataURL('image/jpeg', 0.85);
        return { b64: dataUrl.split(',')[1], hash: hash };
    }
    const AI_PROMPT = (c) => `You check proof pictures for a delivery company in Saudi Arabia.
A courier registered an abnormal for shipment ${c.bill}. Registered reason: "${c.reason}".
The pictures are screenshots from the courier's phone: call logs, personal WhatsApp chats, the company (J&T) WhatsApp, Google Maps, or photos.

How to read them:
- Judge the MEANING, never exact words. The customer can say it in any way, Arabic or English, with spelling mistakes: "الرجاء الغاء الطلبيه" (please cancel the order), "ما ابيه خلاص", "رجعوه", "please cancel", "I don't need it" = cancel; "بكرة", "بعد العيد", "deliver on 17 November", "I'm not at home" = reschedule.
- Read EVERY bubble, especially the LAST one at the bottom of each screenshot — it is usually the customer's reply.
- IGNORE diagonal watermark text (courier name, JTS code, date, numbers) printed over the screenshot. A date in the watermark is the day the picture was OPENED, never the date of a message.
- IGNORE date labels between messages ("Today", "Yesterday", a weekday, a date) — they are not messages.
- Personal WhatsApp: the phone owner is the COURIER. Courier messages are in COLOURED bubbles (usually green, but some phones use purple, blue or another theme colour; they have ticks). Customer messages are in plain WHITE or LIGHT GREY bubbles (light mode) or DARK GREY bubbles (dark mode).
- A location link (maps.app.goo.gl / goo.gl/maps / google.com/maps) or a map card in a customer bubble = customer_location true.
- Company J&T WhatsApp (header shows "Order Number", buttons "Reach Alert" / "Ask address"): WHO wrote a bubble is shown by the round picture next to it, NOT by its side or colour. A bubble next to the GREEN WhatsApp icon is the CUSTOMER (e.g. a white bubble "كنسل" next to the green icon = the customer wrote cancel). A bubble next to the RED J&T logo, and the TEAL template bubbles, are the company / courier. In this chat ALL the customer's bubbles are often on the same side with the same colour: that is normal, they are still the customer's messages. A map/location there is from the customer.
- Call logs: a duration (e.g. "19s", "16 sec", "1m 5s", "00:19") means the call CONNECTED and they talked. "Canceled", "Not answered", "Missed", "No answer" mean not connected. Note if the calls shown are only from earlier days (e.g. "Yesterday", an older date) and none today.
- SIDES (personal WhatsApp / SMS only, NOT the company J&T WhatsApp): the courier's own messages are all on ONE side — on the RIGHT in an English WhatsApp, on the LEFT in an Arabic WhatsApp. Customer messages are on the OTHER side. If every bubble in a PERSONAL chat screenshot has the same colour and is on the same side, the customer wrote NOTHING there (customer_messages_en must be []). In the company J&T WhatsApp the round icon decides (see above).
- The typing box at the bottom ("Message", "مراسلة", "الرسالة"), date labels and "unread message" labels ("١ رسالة واحدة غير مقروءة") are NOT messages. An open phone keyboard is NOT text. But a bubble just ABOVE the typing box IS a sent message (often the customer's last reply, e.g. "كنسل") — always read it.
- Call logs: a connected INCOMING call (مكالمة واردة with a duration, e.g. "(٣٣ث)") also means courier and customer TALKED: include it in talk_seconds. "مكالمات لم يرد عليها (تم الرن لمدة ٥٦ ثانية)" is a MISSED call: its ring time is NOT talking. "غير متصل" = not connected. Some phones show a date like "١١/١٤" next to each call instead of Today/Yesterday: compare it with the audit date ${c.date}.
- calls_today = EVERY call listed under TODAY in a call log (newest calls are at the TOP of a call log), each with its clock time as "HH:MM" 24-hour (٨:٥١ م = 20:51, 8:51 am = 08:51), direction "out" (outgoing, مكالمة صادرة) or "in" (incoming, مكالمة واردة / missed), and connected_seconds = its duration in seconds = minutes x 60 + seconds (0 = not connected / no duration / "(0ث)" / "غير متصل"). Read the WHOLE duration: "0 mins 20 secs" = 20 (NOT 0 — the minutes are 0 but the seconds are 20), "1 min 5 secs" = 65, "00:20" = 20, "1m 05s" = 65, "20 sec" = 20, "(٣٣ث)" = 33, "٠ د ٢٠ ث" = 20. Also copy the duration text exactly as printed into printed_duration ("" if the row shows none). Do not compute anything from it; just list the calls. number = the phone number that call was made with: a call-details screen of ONE number shows it once at the top (use it for every call listed there), a recents list shows it on every row. ALWAYS fill number on EVERY call row (copy it from the top of the screen when the screen shows one number), with its + and country code, even when it is cut with … ; "" only if no number is visible anywhere. A customer can have TWO numbers: never mix the calls of different numbers.
- call_log_numbers = the phone number written at the TOP of every call-log / call-details screen (the number that was called), exactly as shown, INCLUDING its country code and the leading + (for example '+86 025 8670…' or '+966 55 123 4567'). It may be cut with …: write what is visible. If the screen shows only a contact NAME, write the name's number only if it is visible, otherwise skip it. Never invent digits.
- SMS / text-message threads (type sms: Google Messages or the phone's Messages app, light background, a phone number or contact at the top) are CHATS too, with the same rules: the messages the courier SENT are the bubbles on the RIGHT side (usually blue / purple / coloured), the customer's messages are on the left. A courier message such as 'customer request cancel the order on the call', 'as a customer request cancel...' (spelling mistakes are normal, any language) means courier_cancel = true; the same for a reschedule. Read the last bubble above the typing box.
- A customer can have TWO phone numbers. A call log or SMS thread of EITHER number is valid proof: use all the screenshots together, they may show different numbers of the same customer.
- A J&T courier-app screen (type jt_app_screen) shows the customer's phone numbers under "رقم الهاتف" / "الهاتف البديل": list them in customer_phone_numbers. wrong_number_said_by is ONLY for text written inside a WhatsApp chat.
- Call logs: count only the calls listed under TODAY / اليوم. If there are calls under Today, calls_only_old_days is false even when older days are listed below. Several call-log screenshots can be different numbers of the same customer.
- A customer bubble can QUOTE an earlier message (a small box at the top with a coloured side bar and a name like "You"). The quoted text belongs to the person named in the quote, NOT to the customer. Only the text below the quote is the customer's reply.
- Date labels ("Today"/"اليوم", "Yesterday"/"أمس", a weekday) separate days. Messages above the last such label are from earlier days.
- The background may be a photo or any wallpaper; judge bubbles by their colour and side, not by the background.
- customer_cancel = the customer refuses the parcel for ANY reason: cancel, does not want it, no money (ما عندي فلوس), duplicate order (طلب مكرر), not what I ordered / wrong item (مو اللي طلبته), out of city / travelling (مسافر، خارج المدينة), wants to open the package first (أفتح الطلب), already cancelled with the seller.
- customer_location = a map / pin / maps link OR a WRITTEN address (district حي, street شارع, landmark, national address).
- wrong_number_said_by = who wrote that the number is wrong / "I did not order anything" (رقم غلط، ما طلبت شي، مو أنا).
- Customer bubbles can be white, grey OR BLACK / very dark (dark themes).
- Arabic: كنسل / الغاء / إلغاء / الغي / ما ابغى / لا أريد / رجعها = cancel. تأجيل / أجل / بكرة / بكره / غداً / بعدين / a weekday or a date / ما ني موجود / مو بالبيت / مسافر / "I'm not at home" = reschedule. "أنا في ..." / "جنب ..." / "وصلوها لي هنا" / a place name / a maps link = customer location/area.
- If you are NOT sure about something, set it to false. Never guess.
- AGREEMENT: if the courier writes that the customer cancels / does not want the parcel / wants another day (e.g. "على حسب المكالمة لم يعد العميل يرغب في استلام الطلب") and the customer answers with a short yes ("ايه", "ايوه", "نعم", "اوك", "تمام", "ok", "yes") right after it, that IS the customer cancelling / rescheduling: set customer_cancel or customer_reschedule true.
- A date or day written by the customer ("deliver my parcel on November 17", "17 نوفمبر", "يوم السبت") = customer_reschedule true.
- Translate every message to English.

Return ONLY this JSON:
{
 "pictures": [{"type": "call_log|personal_whatsapp|company_whatsapp|sms|jt_app_screen|maps|photo|other", "summary": "one short English line of what it shows"}],
 "call_log_numbers": ["number at the top of each call-log screen, exactly as shown with + and country code"],
 "customer_phone_numbers": ["every phone number shown as the customer's number on a J&T app screen, exactly as written"],
 "calls_today": [{"time": "13:03", "direction": "out|in", "connected_seconds": 34, "printed_duration": "exactly as printed next to the call, e.g. 0 mins 34 secs", "number": "digits of the phone number of this call, as written"}],
 "talk_seconds": 0,
 "call_not_answered": false,
 "calls_only_old_days": false,
 "outgoing_calls_today": 0,
 "customer_messages_en": ["English translation of each customer message"],
 "customer_messages_original": ["each customer message exactly as written, original language"],
 "courier_messages_en": ["English translation of each courier message"],
 "courier_messages_original": ["each courier message exactly as written, original language"],
 "customer_cancel": false,
 "wrong_number_said_by": "none|customer|courier",
 "courier_cancel": false,
 "customer_reschedule": false,
 "courier_reschedule": false,
 "customer_cancel_today": false,
 "customer_reschedule_today": false,
 "customer_location": false,
 "courier_location": false,
 "maps_screenshot": false,
 "customer_area": "",
 "customer_requests": [{"picture": 1, "text": "", "kind": "cancel|reschedule", "date_chip_above": "", "stamp": "", "picture_has_expired_banner": false}],
 "chat_date_labels": [],
 "customer_message_date": "",
 "customer_message_above_today": false,
 "session_expired_banner": false,
 "session_expired_text": ""
}
chat_date_labels = every DATE CHIP the chat shows: the small centred labels BETWEEN the bubbles ("Today", "اليوم", "Yesterday", "أمس", "Monday", "5 December", "28/11/2026"), exactly as written, top to bottom. [] if there is none — most screenshots have none. A word written INSIDE a bubble (e.g. a customer writing "الخميس" = Thursday) is a message, NEVER a date chip. The time under a bubble ("9:04 PM") is not a date chip.
customer_message_date = the date chip from chat_date_labels that is the nearest one ABOVE the customer's cancel / reschedule message, copied exactly, or the date stamp printed next to that message when it has a date AND a time ("28-11 14:16"). A time alone ("9:04 PM") is NOT a date. NEVER take it from the watermark or from the text of a message. "" if there is no date chip above it and no dated stamp — then it counts as today.
customer_message_above_today = true ONLY if a "Today"/"اليوم" chip is visible BELOW the customer's cancel / reschedule message in the same screenshot. Otherwise false.
customer_requests = EVERY cancel / reschedule message the CUSTOMER wrote, in ALL the pictures (look at every picture, not only the first): picture = its number (1 = the first picture sent), text = the customer's exact words, kind = cancel or reschedule, date_chip_above = the nearest date chip ABOVE that bubble in the SAME picture ("Today", "اليوم", "Yesterday", "أمس", a weekday, a date), exactly as written, "" if none in that picture, stamp = the time or date printed next to / above that bubble exactly as shown ("10:19", "7:52 AM", "28-11 14:16"), "" if none, picture_has_expired_banner = that picture shows "This session has expired…". [] if the customer wrote no cancel / reschedule.
session_expired_banner = true ONLY if the company J&T WhatsApp (header "Order Number") shows the grey banner at the bottom "This session has expired, please initialize by click message button above" (or the same in Arabic). A personal WhatsApp never has it. If true, copy its words into session_expired_text.
customer_cancel_today / customer_reschedule_today = the customer asked to cancel / reschedule in a message written TODAY: it must be BELOW the last "Today"/"اليوم" label. A customer message ABOVE a "Today" label, or under "Yesterday"/a date, was written on an earlier day -> false. A DATE STAMP next to a message (the J&T company WhatsApp shows one above every message, like "28-11 14:16" = 28 November 14:16, or "14:16 ١١-٢٨") is a date: the audit date is ${c.date} (YYYY-MM-DD). A customer message whose stamp date is EARLIER than the audit date (e.g. yesterday, before midnight) was NOT written today -> customer_cancel_today / customer_reschedule_today = false for it. Only a stamp with the audit date itself, or a time-only stamp, counts as today. If no date label or stamp is visible at all, assume today. talk_seconds = the longest CONNECTED call duration TODAY in seconds (0 if none). outgoing_calls_today = how many outgoing calls are listed under TODAY in a call log (0 if none). An Arabic call log line like "مكالمة صادرة، ٠ من الدقائق و١٨ من الثواني" means connected for 18 seconds. A short Arabic duration like "٣١ث" (ث = seconds, د = minutes, e.g. "٢د ٥ث"), often small on the other side of the call row, also means CONNECTED. customer_location = the customer shared a location pin, live location or map. customer_area = a place/area name the customer wrote (English transliteration), else "".`;
    // Free keys allow only a few requests per minute: send ONE at a time with a gap, wait on 429, never give up on a per-minute limit.
    // If the model has no free quota left today (or is not free for this key), switch to the lighter model automatically.
    // Google (2026): Gemini 2.5 is only served to users who used it before; new keys use the 3.x models.
    // The script tries the chosen model first, then the current ones, and remembers the first that works.
    // v13.9 FREE KEY, MADE STRONGER: every Gemini model has its OWN free per-minute and per-day quota on the same key.
    // So the script does not use one model until it is empty: it spreads the requests over all STRONG models in turn
    // (more requests per day, and a per-minute wait on one model does not stop the others). The LITE models are used only
    // when every strong model is used up for today — and for the plain-text translations, so the strong quota stays for pictures.
    // A model that is used up is remembered until Google's daily reset (midnight Pacific time); a model that does not exist for the key, for good.
    const STRONG_MODELS = ['gemini-3.8-flash', 'gemini-3.6-flash', 'gemini-3.5-flash'];
    const LITE_MODELS = ['gemini-3.5-flash-lite', 'gemini-3.1-flash-lite', 'gemini-2.5-flash', 'gemini-2.5-flash-lite'];
    const AI_MODELS = () => [...new Set([(SET.aiModel || '').trim()].concat(STRONG_MODELS, LITE_MODELS).filter(Boolean))];
    const LS_MODELS = 'FAD_AI_MODELS_V1';
    const pacificDay = () => { try { return new Date().toLocaleDateString('en-CA', { timeZone: 'America/Los_Angeles' }); } catch (e) { return new Date().toISOString().slice(0, 10); } };
    let MSTATE = { dead: [], used: {} };
    try { MSTATE = Object.assign(MSTATE, JSON.parse(localStorage.getItem(LS_MODELS) || '{}')); } catch (e) {}
    const saveMState = () => { try { localStorage.setItem(LS_MODELS, JSON.stringify(MSTATE)); } catch (e) {} };
    const MNEXT = {}, MGAP = {}, MCOUNT = {}, MSLOW = {};
    let aiModelNow = null, ai503 = 0;
    const modelUsable = m => !MSTATE.dead.includes(m) && MSTATE.used[m] !== pacificDay();
    function pickModel(preferLite) {
        const all = AI_MODELS().filter(modelUsable);
        const isLite = m => /lite|2\.5/.test(m);
        const strong = all.filter(m => !isLite(m)), lite = all.filter(isLite);
        const tiers = preferLite ? [lite, strong] : [strong, lite];
        for (const tier of tiers) if (tier.length) return tier.slice().sort((x, y) => (MNEXT[x] || 0) - (MNEXT[y] || 0))[0];   // the one that is free soonest
        return null;
    }
    function nextModel(why, permanent) {   // kept for the callers that move off the current model
        if (!aiModelNow) return false;
        if (permanent) { if (!MSTATE.dead.includes(aiModelNow)) MSTATE.dead.push(aiModelNow); saveMState(); }
        else MNEXT[aiModelNow] = Date.now() + 60000;
        log('🤖 ' + aiModelNow + ': ' + why + ' — using another model', true);
        return !!pickModel(false);
    }
    function modelReport() { const k = Object.keys(MCOUNT); return k.length ? k.map(m => m.replace('gemini-', '') + ' ' + MCOUNT[m]).join(', ') : ''; }
    // reading screenshots needs little "thinking": a low setting answers several times faster
    const AI_TIMEOUT = 75000, NO_THINK = new Set();
    function genCfg(model) {
        const g = { temperature: 0, responseMimeType: 'application/json' }, m = String(model || '');
        if (!NO_THINK.has(m)) {
            if (/^gemini-2\.5-flash/.test(m)) g.thinkingConfig = { thinkingBudget: 0 };
            else if (/^gemini-([3-9]|\d{2})/.test(m)) g.thinkingConfig = { thinkingLevel: 'low' };
        }
        return g;
    }
    const aiLock = limiter(8);   // the number of Gemini workers (SET.aiPar) decides how many run at once
    function geminiCall(parts, opts) { return aiLock(() => geminiCallInner(parts, opts || {})); }
    async function geminiCallInner(parts, opts) {
        let netErr = 0;
        for (let attempt = 0; attempt < 16; attempt++) {
            if (cancelled) throw new Error('Cancelled');
            const m = pickModel(!!opts.lite);
            if (!m) throw new Error('Gemini daily free limit reached on every model');
            aiModelNow = m;
            const waitMs = (MNEXT[m] || 0) - Date.now();
            if (waitMs > 0) { if (waitMs > 3000) setCallUI('warn', '🤖 Gemini per-minute limit on every model — waiting ' + Math.ceil(waitMs / 1000) + 's…'); await sleep(waitMs); }
            MGAP[m] = MGAP[m] || 4000;
            MNEXT[m] = Date.now() + MGAP[m];
            const url = 'https://generativelanguage.googleapis.com/v1beta/models/' + encodeURIComponent(m) + ':generateContent?key=' + encodeURIComponent(SET.geminiKey.trim());
            let res, text;
            try {
                res = await withTimeout(NATIVE_FETCH(url, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ contents: [{ role: 'user', parts: parts }], generationConfig: genCfg(m) })
                }), AI_TIMEOUT, 'Gemini');
                text = await res.text();
            } catch (e) {
                if (/timeout/i.test(e.message)) {   // a slow model rests a minute, the next request goes to another one
                    MSLOW[m] = (MSLOW[m] || 0) + 1;
                    MNEXT[m] = Date.now() + (MSLOW[m] >= 2 ? 120000 : 20000);
                    setCallUI('warn', '🤖 ' + m + ' slow — trying another model…'); continue;
                }
                if (++netErr >= 3) throw new Error('Gemini network error: ' + e.message);
                await sleep(3000); continue;
            }
            if (res.status === 503 || res.status === 500) {   // Google busy on this model: rest it, use another one
                ai503++; MNEXT[m] = Date.now() + 8000;
                setCallUI('warn', '🤖 ' + m + ' busy — using another model…');
                if (ai503 > 6) { ai503 = 0; await sleep(3000); }
                continue;
            }
            if (res.status === 429) {
                const daily = /per\s*day|PerDay|limit:\s*0\b/i.test(text);
                if (daily) {
                    MSTATE.used[m] = pacificDay(); saveMState();
                    log('🤖 ' + m + ': free quota used up for today' + (pickModel(false) ? ' — continuing with ' + pickModel(false) : ''), true);
                    continue;
                }
                const mm = text.match(/retry in ([\d.]+)s|"retryDelay":\s*"(\d+)s"/i);
                const wait = Math.min(65, mm ? Math.ceil(parseFloat(mm[1] || mm[2])) + 2 : 20);
                MGAP[m] = Math.min(15000, Math.round(MGAP[m] * 1.5));
                MNEXT[m] = Date.now() + wait * 1000;     // this model waits; the next request goes to another model at once
                continue;
            }
            if (!res.ok) {
                let msg = text.slice(0, 160);
                try { msg = JSON.parse(text).error.message; } catch (e) {}
                if (res.status === 400 && /think/i.test(msg) && !NO_THINK.has(m)) { NO_THINK.add(m); continue; }
                if (res.status === 404 || (/model|not found|not supported|no longer available|not available|access/i.test(msg) && !/api key|API_KEY_INVALID|key not valid/i.test(msg))) {
                    if (!MSTATE.dead.includes(m)) { MSTATE.dead.push(m); saveMState(); log('🤖 ' + m + ': not available for this key — not used again', true); }
                    continue;
                }
                throw new Error('Gemini ' + res.status + ': ' + msg);
            }
            ai503 = 0; MSLOW[m] = 0;
            MGAP[m] = Math.max(4000, Math.round(MGAP[m] * 0.9));
            MCOUNT[m] = (MCOUNT[m] || 0) + 1;
            const j = JSON.parse(text);
            const out = ((j.candidates || [])[0] || {}).content;
            return out && out.parts ? out.parts.map(p => p.text || '').join('') : '';
        }
        throw new Error('Gemini busy, try again later');
    }
    // A short, focused second question. Used before a FAKE that rests on what the pictures say (or do not say).
    function notes_ocr(c) { c.ev.ocrNoTalk = true; }
    async function aiDoubleCheck(c, hint, talkQ) {
        const links = c.imageLinks.slice(0, MAX_PICS);
        const key = c.bill + '|' + c.reason + '|dbl|' + (talkQ ? 'talk|' : '') + (hint || '') + '|' + links.map(imgKey).join(',');
        if (AI_CACHE.has(key)) return AI_CACHE.get(key);
        const imgs = await Promise.all(links.map(u => imageToBase64(u).then(r => r, e => ({ err: e.message }))));
        const ok = imgs.filter(x => x.b64);
        if (!ok.length) throw new Error('pictures not opened');
        const qTalk = `Focused check, answer carefully. These are call-log screenshots from a delivery courier's phone. Audit day: ${c.date}.
For EVERY call listed under TODAY / اليوم (or dated with the audit day) read the WHOLE duration printed next to it, digit by digit: "(٣٣ث)" = 33 seconds, "21s" = 21, "1m 05s" = 65, "0 mins 20 secs" = 20 (not 0), "1 min 5 secs" = 65, "00:20" = 20. "(0ث)", "(٠ث)", "(0s)", "0 sec" or NO duration printed at all = 0 seconds = NOT connected. The clock time of the call (e.g. ٤:١١ م) and the date are NOT durations. Do not guess: a duration you cannot read is null.
Return ONLY this JSON:
{"calls": [{"time": "16:11", "printed_duration": "exactly as printed, or empty", "seconds": 0}], "max_connected_seconds": 0}
max_connected_seconds = the largest "seconds" of today's calls (0 when every call shows 0 or nothing; null if a duration is unreadable).`;
        const q = talkQ ? qTalk : `Second check, answer carefully. These are screenshots from a delivery courier's phone (WhatsApp chats and SMS text-message threads with a customer, call logs, app screens).
The courier's own messages are in COLOURED bubbles (green / teal / purple / blue…) on one side (the RIGHT side in an SMS thread); the CUSTOMER's messages are WHITE / GREY / BLACK bubbles on the other side. EXCEPTION — the company J&T WhatsApp (header "Order Number", buttons "Reach Alert" / "Ask address"): a bubble next to the GREEN WhatsApp icon is the CUSTOMER, even when every bubble is on the same side; a bubble next to the RED J&T logo or a teal template is the company/courier. Watermark text, date labels, the typing box and the keyboard are not messages.
Read every bubble, especially the last one at the bottom. Judge the MEANING in any wording, Arabic or English, with spelling mistakes.` +
            (hint ? `
A text reader found this text in the screenshots: "${hint}". Find it and say who wrote it (customer or courier) and what it means.` : '') + `
Return ONLY this JSON:
{"customer_cancel": false, "customer_reschedule": false, "customer_location_or_address": false, "courier_wrote_cancel": false, "courier_wrote_reschedule": false, "wrong_number_said": false, "written_today": true, "customer_requests": [{"picture": 1, "text": "", "kind": "cancel|reschedule", "date_chip_above": "", "stamp": "", "picture_has_expired_banner": false}], "chat_date_labels": [], "customer_message_date": "", "customer_message_above_today": false, "session_expired_banner": false, "session_expired_text": "", "quotes": ["exact text of every customer message, original language"]}
customer_cancel = the customer refuses / does not want / asks to cancel the parcel (any reason: no money, not what I ordered, travelling, already cancelled…). customer_reschedule = the customer asks for another day / time, says a date or day, or says he is not at home / not available. written_today = those customer messages were written on the audit day ${c.date}: below the last "Today"/"اليوم" label, or next to a date stamp (like "28-11 14:16" = 28 November) that is the audit day, or no date at all is visible. A message with a date stamp or label of an EARLIER day = false. The diagonal watermark date is the day the picture was opened: never use it.
chat_date_labels = every date chip shown centred BETWEEN the bubbles ("Today", "اليوم", "Yesterday", "أمس", a weekday, a date), exactly as written; [] if none (a word inside a bubble, like a customer writing "الخميس", is NOT a chip; a time under a bubble is not a chip). customer_message_date = the chip from that list nearest ABOVE the customer's cancel / reschedule message, or its dated stamp "28-11 14:16"; a time alone is not a date; "" if none. customer_message_above_today = true only if a "Today"/"اليوم" chip is visible BELOW that message. session_expired_banner = true ONLY if the company J&T WhatsApp shows the banner "This session has expired, please initialize by click message button above" (a personal WhatsApp never has it); then copy its words into session_expired_text.
customer_requests = EVERY cancel / reschedule message the CUSTOMER wrote, in ALL the pictures (look at every picture, not only the first): picture = its number (1 = the first picture sent), text = the customer's exact words, kind = cancel or reschedule, date_chip_above = the nearest date chip ABOVE that bubble in the SAME picture ("Today", "اليوم", "Yesterday", "أمس", a weekday, a date), exactly as written, "" if none in that picture, stamp = the time or date printed next to / above that bubble exactly as shown ("10:19", "7:52 AM", "28-11 14:16"), "" if none, picture_has_expired_banner = that picture shows "This session has expired…". [] if the customer wrote no cancel / reschedule.`;
        const raw = await geminiCall([{ text: q }].concat(ok.map(x => ({ inline_data: { mime_type: 'image/jpeg', data: x.b64 } }))));
        let a; try { a = JSON.parse(raw.replace(/^```json|```$/g, '').trim()); } catch (e) { throw new Error('Gemini second answer not readable'); }
        AI_CACHE.set(key, a); saveAiCache();
        return a;
    }
    // apply the second look. A FAKE that rests on something FOUND needs both looks to find it;
    // a FAKE that rests on something MISSING is dropped as soon as one look finds it.
    function applyDoubleCheck(c, f) {
        const ev = c.ev, cat = category(c.reason), first = (c.flags || [])[0] || '';
        const quotes = (f.quotes || []).map(String).filter(Boolean).slice(0, 4);
        if (/wrong reason/.test(first)) {
            const agree = (ev.cancelBy === 'customer' && f.customer_cancel) || (ev.reschBy === 'customer' && f.customer_reschedule);
            const rv2 = reqVerdict(f, c.date);
            if (!agree || (rv2 && rv2.stale)) {
                if (ev.cancelBy === 'customer') ev.cancelBy = null;
                if (ev.reschBy === 'customer') ev.reschBy = null;
                ev.custSaidToday = false;
                return 'second look did not confirm the customer\'s cancel/reschedule' + (rv2 && rv2.stale ? ' (not written today)' : '');
            }
            return 'second look confirmed: ' + (quotes[0] || '');
        }
        if (/not written today/.test(first)) {
            // v12.8: the second look must also find the date IN THE CHAT (or the "session has expired" banner)
            const d2 = chatDateChecked(f, c.date, f.quotes), rv2 = reqVerdict(f, c.date);
            const old2 = rv2 ? rv2.stale : (!(d2 && d2.today) && ((d2 && !d2.today) || bannerReal(f, (c.ev.kinds || []).some(k => /company/i.test(k || '')))));
            if (!old2 && !ev.dateSure) { ev.custStale = false; ev.custSaidToday = true; ev.staleDate = ''; return 'second look: no earlier date in the chat for the customer\'s message — counted as today'; }
            return 'second look confirmed: the customer\'s message is not from today' + (rv2 ? ' (' + rv2.label + ')' : d2 && !d2.today ? ' (chat date "' + String(f.customer_message_date).slice(0, 30) + '")' : bannerReal(f, true) ? ' ("session has expired" banner)' : '');
        }
        const found = [];
        if (f.customer_cancel && ev.cancelBy !== 'customer') { ev.cancelBy = 'customer'; found.push('cancel'); }
        if (f.customer_reschedule && ev.reschBy !== 'customer') { ev.reschBy = 'customer'; found.push('reschedule'); }
        if (f.customer_location_or_address && ev.locationBy !== 'customer' && !ev.areaByCustomer) { ev.areaByCustomer = true; found.push('location/address'); }
        if (f.courier_wrote_cancel && !ev.cancelBy) { ev.cancelBy = 'courier'; found.push('courier wrote cancel'); }
        if (f.courier_wrote_reschedule && !ev.reschBy) { ev.reschBy = 'courier'; found.push('courier wrote reschedule'); }
        if (f.wrong_number_said && !ev.wrongBy) { ev.wrongBy = 'unknown'; found.push('wrong number'); }
        if (/^(NA|REJECT|SILENT|BLOCKED)$/.test(cat)) ev.custSaidToday = !!(ev.custSaidToday && f.written_today !== false);
        if (found.length && quotes.length) ev.texts = ['Customer wrote: "' + quotes.join('" / "') + '"'].concat(ev.texts || []);
        return found.length ? 'second look found: ' + found.join(', ') : 'second look: nothing found either';
    }
    // v13.0: translations of OCR lines (Arabic -> English), kept between runs
    const LS_TR = 'FAD_TR_CACHE_V1';
    const TR = new Map();
    try { Object.entries(JSON.parse(localStorage.getItem(LS_TR) || '{}')).forEach(([k, v]) => TR.set(k, v)); } catch (e) {}
    let trTimer = null;
    const saveTr = () => { clearTimeout(trTimer); trTimer = setTimeout(() => { try { localStorage.setItem(LS_TR, JSON.stringify(Object.fromEntries([...TR.entries()].slice(-4000)))); } catch (e) {} }, 1500); };
    // every Arabic line that Gemini did not already translate goes out as TEXT only (no pictures), 60 lines in one request
    async function translateLeft(list) {
        const want = [];
        for (const c of list) for (const by of ['customer', 'courier']) {
            const w = sideWords(c, by);
            if (w.orig && !w.en) ocrMsgLines(c, by).concat(by === 'customer' && c.ev && c.ev.custProof ? [c.ev.custProof] : []).forEach(t => { if (HAS_AR.test(t) && !TR.has(t) && !want.includes(t)) want.push(t); });
        }
        if (!want.length) return;
        log('🌐 Translating ' + want.length + ' Arabic line(s) that Gemini did not read…');
        for (let i = 0; i < want.length && !cancelled; i += 60) {
            const part = want.slice(i, i + 60);
            setCallUI('ok', '🌐 Translating Arabic ' + Math.min(want.length, i + 60) + '/' + want.length + '…');
            const q = `Translate each line to English. The lines were read by OCR from WhatsApp screenshots of a delivery courier in Saudi Arabia, so letters can be missing or wrong: give the most likely meaning (Saudi / Gulf dialect). Keep names and numbers. Return ONLY a JSON array of ${part.length} strings, in the same order, one translation per line.\n` + part.map((t, k) => (k + 1) + '. ' + t).join('\n');
            try {
                const raw = await geminiCall([{ text: q }], { lite: true });
                const arr = JSON.parse(String(raw).replace(/^```json|```$/g, '').trim());
                if (!Array.isArray(arr) || arr.length !== part.length) throw new Error('answer has ' + (Array.isArray(arr) ? arr.length : 0) + ' lines, expected ' + part.length);
                part.forEach((t, k) => TR.set(t, String(arr[k] == null ? '' : arr[k]).slice(0, 200)));
                saveTr();
            } catch (e) { log('🌐 Translation failed: ' + e.message, true); if (/daily free limit/i.test(e.message)) break; }
        }
    }
    async function aiEvidence(c) {
        const links = c.imageLinks.slice(0, MAX_PICS);
        const key = c.bill + '|' + c.reason + '|' + links.map(imgKey).join(',');
        if (AI_CACHE.has(key)) return AI_CACHE.get(key);
        const imgs = await Promise.all(links.map(u => imageToBase64(u).then(r => r, e => ({ err: e.message }))));
        const ok = imgs.filter(x => x.b64);
        if (!ok.length) throw new Error((imgs[0] && imgs[0].err) || 'pictures not opened');
        const parts = [{ text: AI_PROMPT(c) }].concat(ok.map(x => ({ inline_data: { mime_type: 'image/jpeg', data: x.b64 } })));
        const raw = await geminiCall(parts);
        let a;
        try { a = JSON.parse(raw.replace(/^```json|```$/g, '').trim()); } catch (e) { throw new Error('Gemini answer not readable'); }
        const by = (cu, co) => (cu ? 'customer' : co ? 'courier' : null);
        const ev = {
            ai: true, model: aiModelNow || SET.aiModel, looks: 1, images: links.length, read: ok.length, failed: imgs.length - ok.length, weak: [],
            err: imgs.find(x => x.err) ? imgs.find(x => x.err).err : '',
            talkSec: Math.max(0, parseInt(a.talk_seconds, 10) || 0),
            notAnswered: !!a.call_not_answered,
            old: !!a.calls_only_old_days,
            callsToday: Math.max(0, parseInt(a.outgoing_calls_today, 10) || 0),
            cancelBy: by(a.customer_cancel, a.courier_cancel),
            reschBy: by(a.customer_reschedule, a.courier_reschedule),
            custSaidToday: false, custStale: false, staleDate: '',
            wrongBy: (a.pictures || []).some(p => /whatsapp/i.test(p.type || '')) ? (a.wrong_number_said_by === 'customer' ? 'customer' : a.wrong_number_said_by === 'courier' ? 'courier' : null) : null,
            appNums: (a.customer_phone_numbers || []).map(String).slice(0, 4),
            badNumber: ((a.customer_phone_numbers || []).map(String).find(x => saudiNumber(x) === 'bad') || (a.call_log_numbers || []).map(String).find(x => foreignPrefix(x)) || ''),
            aiCalls: (a.calls_today || []).map(x => { const m = String(x.time || '').match(/(\d{1,2})[:.](\d{2})/); return { time: m ? clockMin(x.time) : null, talk: Math.max(0, parseInt(x.connected_seconds, 10) || 0, printedSecs(x.printed_duration)), out: !/in/i.test(String(x.direction || 'out')), num: (/…|\.\.\./.test(String(x.number || '')) ? resolveCallNum(c.bill, x.number) : last4(x.number)) || ((a.call_log_numbers || []).map(String).filter((v, i, ar) => v.trim() && ar.indexOf(v) === i).length === 1 ? resolveCallNum(c.bill, (a.call_log_numbers || [])[0]) : '') }; }),
            locationBy: a.customer_location ? 'customer' : a.maps_screenshot ? 'maps' : a.courier_location ? 'courier' : null,
            areaByCustomer: !!(a.customer_area && String(a.customer_area).trim()),
            customerMsgs: (a.customer_messages_en || []).length,
            custOrig: (a.customer_messages_original || []).map(String).slice(0, 12),
            custEn: (a.customer_messages_en || []).map(String).slice(0, 12),
            courOrig: (a.courier_messages_original || []).map(String).slice(0, 12),
            courEn: (a.courier_messages_en || []).map(String).slice(0, 12),
            hashes: ok.map(x => x.hash),
            kinds: (a.pictures || []).map(p => p.type),
            items: (a.pictures || []).map(p => ({ kind: (p.type || 'picture').replace(/_/g, ' '), ai: p.summary || '' })),
            texts: [
                (a.customer_messages_en || []).length ? 'Customer: ' + a.customer_messages_en.join(' / ') : '',
                (a.courier_messages_en || []).length ? 'Courier: ' + a.courier_messages_en.join(' / ') : '',
                a.customer_area ? 'Area: ' + a.customer_area : ''
            ].filter(Boolean)
        };
        // v12.8: "written on an earlier day" only when the CHAT shows it — a date read from the chat that is before the audit day,
        // or the J&T "session has expired" banner. No date in the chat = today. Gemini's own today/not-today guess is not used.
        {
            const custSaid = !!(a.customer_cancel || a.customer_reschedule);
            const dSt = chatDateChecked(a, c.date, a.customer_messages_original);
            const expired = bannerReal(a, (a.pictures || []).some(p => /company/i.test(p.type || '')));
            ev.chatDate = String(a.customer_message_date || '').slice(0, 30);
            // v13.6: "Today" above the customer's message = written today, whatever else is said
            const rv = reqVerdict(a, c.date);   // v13.7: per message over all pictures, when Gemini listed them
            ev.custStale = custSaid && (rv ? rv.stale : (!(dSt && dSt.today) && ((dSt && !dSt.today) || expired)));
            ev.custSaidToday = custSaid && !ev.custStale;
            ev.staleDate = ev.custStale ? (rv ? rv.label : dSt && !dSt.today ? dSt.label : EXPIRED_LABEL) : '';
            if (ev.custStale) ev.texts.unshift('(date in the chat for the customer\'s message: ' + (rv ? rv.label : dSt && !dSt.today ? '"' + ev.chatDate + '"' : '"session has expired" banner') + ')');
        }
        // ordering is computed here, not by Gemini
        if (ev.aiCalls.length) {
            { const per = {}; ev.aiCalls.forEach(x => { if (!x.num) return; const q = per[x.num] || (per[x.num] = { calls: 0, talk: 0 }); if (x.out) q.calls++; q.talk = Math.max(q.talk, x.talk); }); ev.perNumber = Object.keys(per).length ? per : null; }
            const sf = sequenceFacts(ev.aiCalls);
            ev.afterTalk = sf.afterTalk; ev.lastTalkAt = sf.lastTalkAt; ev.lastCallAt = sf.lastCallAt || ''; ev.seqKnown = sf.known;
            ev.callsToday = Math.max(ev.callsToday, ev.aiCalls.filter(x => x.out).length);
            ev.talkSec = Math.max(0, ...ev.aiCalls.map(x => x.talk));   // v12.7: the listed calls decide; the loose 'talk_seconds' field cannot invent a talk
        } else { ev.afterTalk = 0; ev.lastTalkAt = ''; ev.seqKnown = false; }
        AI_CACHE.set(key, ev); saveAiCache();
        return ev;
    }
    // how much of an OCR line is contained in a message (character pairs), 0..1
    function containedIn(line, msg) {
        const clean = x => normAr(latinDigits(String(x))).replace(/[^\p{L}\p{N}]/gu, '');
        const a = clean(line), b = clean(msg);
        if (a.length < 5 || b.length < 4) return 0;
        const set = new Set(); for (let i = 0; i < b.length - 1; i++) set.add(b.substr(i, 2));
        let hit = 0; for (let i = 0; i < a.length - 1; i++) if (set.has(a.substr(i, 2))) hit++;
        return hit / (a.length - 1);
    }
    function sideMistake(custOrig, lines) {
        let wrong = 0, checked = 0;
        for (const m of custOrig) {
            let cour = 0, cust = 0;
            for (const l of lines) if (containedIn(l.t, m) >= 0.75) { if (l.by === 'courier') cour++; else if (l.by === 'customer') cust++; }
            if (cour + cust === 0) continue;   // OCR did not see this message: no opinion
            checked++;
            if (cour > cust) wrong++;
        }
        return checked > 0 && wrong === checked;
    }
    async function testGemini() {
        const r = await geminiCall([{ text: 'Reply with this JSON only: {"ok": true}' }]);
        return /ok/i.test(r);
    }

    // ============================================================
    // F. UI
    // ============================================================
    const oldPanel = document.getElementById('fad-panel'); if (oldPanel) oldPanel.remove();
    const panel = document.createElement('div');
    panel.id = 'fad-panel';
    panel.style.cssText = 'position:fixed;top:16px;right:16px;z-index:999999;width:580px;max-height:94vh;overflow-y:auto;background:#1e1e2e;color:#cdd6f4;border-radius:12px;box-shadow:0 10px 30px rgba(0,0,0,.5);font-family:"Segoe UI",Tahoma,sans-serif;padding:16px;border:1px solid #45475a;font-size:13px;';
    const inp = 'background:#181825;color:#cdd6f4;border:1px solid #45475a;border-radius:6px;padding:6px 8px;';
    const btn = (bg) => `background:${bg};color:#11111b;font-weight:bold;border:none;padding:8px 10px;border-radius:6px;cursor:pointer;`;
    panel.innerHTML = `
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px">
        <h3 style="margin:0;color:#f38ba8;font-size:16px">🕵️ Fake Abnormal Detector v14.0</h3>
        <button id="fad-x" style="background:none;border:none;color:#f38ba8;font-size:18px;cursor:pointer">✖</button>
      </div>
      <div style="font-size:11.5px;color:#a6adc8;margin-bottom:6px">100 = OK · 0 = FAKE · MANUAL = proof not clear, check by hand</div>
      <div id="jt-token-line" style="padding:5px 8px;border-radius:6px;background:#181825;font-size:12px;margin-bottom:6px">🔑 Token: checking...</div>
      <div id="fad-call" style="padding:5px 8px;border-radius:6px;background:#181825;font-size:12px;margin-bottom:6px"></div>
      <details id="fad-teach" style="margin-bottom:10px"><summary style="cursor:pointer;color:#89b4fa;font-size:12px">📋 Set Call Rate request (one time)</summary>
        <ol style="font-size:11.5px;color:#cdd6f4;margin:6px 0 6px 18px;padding:0;line-height:1.5">
          <li>Open <b>Delivery Call Rate (New)</b> &gt; <b>Details</b>.</li>
          <li>Put one tracking number in <b>Tracking Number</b>, press <b>Inquire</b>.</li>
          <li>F12 &gt; <b>Network</b> &gt; find <b>DELIVER_COURIER_DETAIL_V2</b>.</li>
          <li>Right-click it &gt; <b>Copy</b> &gt; <b>Copy as fetch</b>.</li>
          <li>Paste below and press <b>Save request</b>.</li>
        </ol>
        <textarea id="fad-fetchtxt" placeholder='fetch("https://gw.jtjms-sa.com/...DELIVER_COURIER_DETAIL_V2", { ... });' style="width:100%;height:70px;box-sizing:border-box;${inp}font-family:monospace;font-size:11px"></textarea>
        <button id="fad-fetchsave" style="margin-top:6px;${btn('#89b4fa')}">Save request</button>
      </details>
      <details id="fad-numteach" style="margin-bottom:10px"><summary style="cursor:pointer;color:#89b4fa;font-size:12px">📱 Set Customer numbers request (one time)</summary>
        <ol style="font-size:11.5px;color:#cdd6f4;margin:6px 0 6px 18px;padding:0;line-height:1.5">
          <li>Open <b>Station Management &gt; IB Mgt</b>, put one tracking number, press <b>Inquire</b>.</li>
          <li>F12 &gt; <b>Network</b> &gt; Ctrl+F &gt; search that tracking number &gt; open the <b>list</b> request (networkmanage…).</li>
          <li>Right-click it &gt; <b>Copy</b> &gt; <b>Copy as fetch</b>, paste below, press <b>Save</b>. (Or just do an Inquire on IB Mgt while this panel is open: it is learned by itself.)</li>
          <li>For the <b>FULL numbers</b>: click the 👁 eye icon of a row, find that request in Network, <b>Copy as fetch</b>, paste it in the second box. (Also learned by itself if you click the eye while this panel is open.)</li>
        </ol>
        <textarea id="fad-numtxt" placeholder='fetch("https://gw.jtjms-sa.com/networkmanage/...list", { ... });' style="width:100%;height:60px;box-sizing:border-box;${inp}font-family:monospace;font-size:11px"></textarea>
        <textarea id="fad-untxt" placeholder='Unmask request (eye icon) — Copy as fetch' style="width:100%;height:50px;box-sizing:border-box;margin-top:6px;${inp}font-family:monospace;font-size:11px"></textarea>
        <button id="fad-numsave" style="margin-top:6px;${btn('#89b4fa')}">Save numbers request</button>
      </details>
      <div style="display:flex;gap:8px;align-items:center;margin-bottom:8px">
        <span>Audit date:</span><input id="fad-date" type="date" style="${inp}">
        <button id="fad-loadcalls" style="${btn('#89b4fa')}">📞 Load call data</button>
      </div>
      <textarea id="fad-bills" placeholder="Tracking numbers of returned shipments (one per line)" style="width:100%;height:90px;box-sizing:border-box;${inp}font-family:monospace;resize:vertical"></textarea>
      <div style="display:flex;gap:8px;margin-top:8px">
        <button id="fad-start" style="flex:2;${btn('#a6e3a1')}">▶ CHECK FAKES</button>
        <button id="fad-copy" style="flex:1;${btn('#89b4fa')}">📋 COPY</button>
        <button id="fad-csv" style="flex:1;${btn('#fab387')}">📊 REPORT</button>
        <button id="fad-reread" title="Read pictures again" style="${btn('#cba6f7')}">📷</button>
        <button id="fad-clear" title="Remove all tracking numbers and results" style="${btn('#f38ba8')}">🧹 CLEAR</button>
      </div>
      <div id="fad-calls" style="margin-top:10px"></div>
      <div id="fad-sum" style="margin-top:10px"></div>
      <div id="fad-filter" style="margin-top:8px;display:none;gap:6px">
        <button data-f="all" style="${btn('#cdd6f4')}">All</button>
        <button data-f="fake" style="${btn('#f38ba8')}">❌ Fake</button>
        <button data-f="manual" style="${btn('#f9e2af')}">⚠ Manual</button>
        <button data-f="ok" style="${btn('#a6e3a1')}">✅ OK</button>
      </div>
      <div id="fad-out" style="margin-top:8px"></div>
      <div id="fad-cour" style="margin-top:10px"></div>
      <details style="margin-top:10px"><summary style="cursor:pointer;color:#a6adc8">⚙️ Rules</summary>
        <div style="display:grid;grid-template-columns:1fr 80px;gap:6px;margin-top:8px;align-items:center">
          <span>Minimum calls (less = MANUAL)</span><input id="s-minCalls" type="number" style="${inp}">
          <span>"Number blocked": minimum calls</span><input id="s-blockedMinCalls" type="number" style="${inp}">
          <span>No answer after a talk: unanswered calls needed after it (1 = the last call was not answered)</span><input id="s-afterTalkCalls" type="number" style="${inp}">
          <span>Ring limit sec (less = MANUAL)</span><input id="s-ringLimit" type="number" style="${inp}">
          <span>Cut limit sec (less = FAKE, 0 = off)</span><input id="s-cutLimit" type="number" style="${inp}">
          <span>Night starts (hour)</span><input id="s-nightFrom" type="number" style="${inp}">
          <span>Morning (hour)</span><input id="s-nightTo" type="number" style="${inp}">
          <span>Abnormals at once = warning</span><input id="s-burstCount" type="number" style="${inp}">
          <span>…within minutes</span><input id="s-burstMin" type="number" style="${inp}">
        </div>
        <label style="display:flex;gap:6px;align-items:center;margin-top:8px"><input type="checkbox" id="s-aiFake"> 🤖 Gemini's picture result decides FAKE (recommended ON)</label>
        <label style="display:flex;gap:6px;align-items:center;margin-top:4px"><input type="checkbox" id="s-picFake"> Picture-based fake signs = FAKE directly (keep OFF with free OCR; turn ON only with Gemini)</label>
        <label style="display:flex;gap:6px;align-items:center;margin-top:4px"><input type="checkbox" id="s-sameDay"> 📅 Customer's cancel / reschedule must be written on the audit day (earlier day = FAKE)</label>
        <label style="display:flex;gap:6px;align-items:center;margin-top:4px"><input type="checkbox" id="s-aiAllChats"> 🗣 Gemini reads EVERY chat picture (understands any Arabic wording; uses more Gemini quota)</label>
        <label style="display:flex;gap:6px;align-items:center;margin-top:4px"><input type="checkbox" id="s-readImages"> 📷 Read abnormal pictures</label>
        <label style="display:flex;gap:6px;align-items:center;margin-top:4px"><input type="checkbox" id="s-readNA"> 📷 Also read pictures of "No answer"</label>
        <div style="display:grid;grid-template-columns:1fr 80px;gap:6px;margin-top:6px;align-items:center"><span>Picture readers at once (1-6, more = faster but more memory)</span><input id="s-workers" type="number" min="1" max="6" style="${inp}"></div>
        <div style="margin-top:8px">Area names (if the customer writes one, address case passes):</div>
        <textarea id="s-areas" style="width:100%;height:50px;box-sizing:border-box;${inp}"></textarea>
        <div style="margin-top:10px;padding:8px;border:1px solid #45475a;border-radius:6px">
          <b style="color:#cba6f7">🤖 Gemini AI (optional, later)</b>
          <label style="display:flex;gap:6px;align-items:center;margin-top:6px"><input type="checkbox" id="s-useAI"> Use Gemini to read pictures</label>
          <div style="display:grid;grid-template-columns:90px 1fr;gap:6px;margin-top:6px;align-items:center">
            <span>API key</span><input id="s-geminiKey" type="password" placeholder="Paste key from Google AI Studio" style="${inp}">
            <span>Model</span><input id="s-aiModel" style="${inp}">
            <span>At once</span><input id="s-aiPar" type="number" min="1" max="8" title="Gemini cases read at the same time (free key: 3, paid key: 6-8)" style="${inp}">
          </div>
          <label style="display:flex;gap:6px;align-items:center;margin-top:6px"><input type="checkbox" id="s-fastMode"> ⚡ Fast mode: Gemini reads every picture, slow OCR skipped (OCR only if Gemini fails)</label>
          <button id="s-testAI" style="margin-top:6px;${btn('#cba6f7')}">Test key</button> <span id="s-aiMsg" style="font-size:12px"></span>
        </div>
        <button id="s-save" style="margin-top:8px;${btn('#cdd6f4')}">Save rules</button>
      </details>
      <div id="jt-console-log" style="margin-top:10px;max-height:110px;overflow-y:auto;background:#11111b;padding:8px;border-radius:6px;font-family:monospace;font-size:11px;color:#a6adc8;user-select:text">Ready.</div>`;
    document.body.appendChild(panel);
    const $ = id => panel.querySelector('#' + id);
    ['keydown', 'keyup', 'keypress'].forEach(ev => panel.addEventListener(ev, e => e.stopPropagation()));
    $('fad-x').onclick = () => { cancelled = true; panel.remove(); };
    const logBox = $('jt-console-log');
    function log(msg, isError) {
        if (!logBox) { console.log('[FAD] ' + msg); return; }
        const d = document.createElement('div'); d.style.color = isError ? '#f38ba8' : '#a6adc8'; d.textContent = '> ' + msg;
        logBox.appendChild(d); logBox.scrollTop = logBox.scrollHeight;
    }
    const tokenLine = $('jt-token-line');
    function setTokenUI(state, msg) { tokenLine.style.color = { ok: '#a6e3a1', warn: '#f9e2af', bad: '#f38ba8' }[state] || '#a6adc8'; tokenLine.textContent = msg; }
    const clock = () => new Date().toLocaleTimeString();
    function setCallUI(state, msg) { const e = $('fad-call'); e.style.color = { ok: '#a6e3a1', warn: '#f9e2af', bad: '#f38ba8' }[state] || '#a6adc8'; e.textContent = msg; }
    window.__FAD_UI_CALL__ = () => { setCallUI('ok', '📞 Call Rate request learned ✔ — press "Load call data"'); log('Call Rate request learned: ' + callTemplate.url.split('?')[0]); };
    if (callTemplate) setCallUI('ok', '📞 Call Rate request remembered ✔ — pick a date and "Load call data"');
    else setCallUI('warn', '📞 Call Rate request not set — open “Set Call Rate request” below (one time)');
    $('fad-date').value = defaultAuditDate();
    try { const sb = localStorage.getItem(LS_BILLS); if (sb) $('fad-bills').value = sb; } catch (e) {}
    $('fad-bills').addEventListener('input', () => { try { localStorage.setItem(LS_BILLS, $('fad-bills').value); } catch (e) {} });
    Object.keys(DEF).forEach(k => { $('s-' + k).value = SET[k]; });
    $('s-useAI').checked = !!SET.useAI; $('s-geminiKey').value = SET.geminiKey; $('s-aiModel').value = SET.aiModel; $('s-aiPar').value = SET.aiPar; $('s-fastMode').checked = SET.fastMode !== false;
    $('s-sameDay').checked = SET.sameDay !== false; $('s-readImages').checked = !!SET.readImages; $('s-readNA').checked = !!SET.readNA; $('s-picFake').checked = !!SET.picFake; $('s-aiFake').checked = !!SET.aiFake; $('s-aiAllChats').checked = SET.aiAllChats !== false;
    $('s-workers').value = SET.workers; $('s-areas').value = SET.areas;
    $('s-save').onclick = () => {
        Object.keys(DEF).forEach(k => { const v = parseInt($('s-' + k).value, 10); if (!isNaN(v)) SET[k] = v; });
        SET.useAI = $('s-useAI').checked; SET.geminiKey = $('s-geminiKey').value.trim(); SET.aiModel = $('s-aiModel').value.trim() || 'gemini-3.8-flash'; aiModelNow = null;
        SET.aiPar = Math.max(1, Math.min(8, parseInt($('s-aiPar').value, 10) || 3)); SET.fastMode = $('s-fastMode').checked;
        SET.sameDay = $('s-sameDay').checked; SET.readImages = $('s-readImages').checked; SET.readNA = $('s-readNA').checked; SET.picFake = $('s-picFake').checked; SET.aiFake = $('s-aiFake').checked; SET.aiAllChats = $('s-aiAllChats').checked;
        SET.workers = Math.max(1, Math.min(6, parseInt($('s-workers').value, 10) || defaultWorkers()));   // FIX: same default as start
        SET.areas = $('s-areas').value; saveSet(); log('Rules saved'); if (CASES.length) rescore();
    };
    // remove the token listener of an older pasted copy
    if (window.__FAD_TOKLISTENER__) { const L = window.__JT_TOK__.listeners, i = L.indexOf(window.__FAD_TOKLISTENER__); if (i > -1) L.splice(i, 1); }
    window.__FAD_TOKLISTENER__ = () => { if (document.getElementById('fad-panel')) setTokenUI('ok', '🟢 Live token updated ' + clock()); };
    window.__JT_TOK__.listeners.push(window.__FAD_TOKLISTENER__);
    if (window.__JT_TOK__.value) setTokenUI('ok', '🟢 Live token ready ' + clock()); else setTokenUI('warn', '🟡 Looking for token...');
    log(aiOn() ? '🤖 Pictures: Gemini AI (' + SET.aiModel + ')' : '📷 Pictures: free OCR — for best reading add a Gemini key in ⚙️ Rules');

    function parseCopiedFetch(txt) {
        const um = txt.match(/fetch\(\s*["'`]([^"'`]+)["'`]\s*,\s*/);
        if (!um) throw new Error('This is not a "Copy as fetch" text');
        const rest = txt.slice(um.index + um[0].length);
        const end = rest.lastIndexOf('}');
        let opt;
        try { opt = JSON.parse(rest.slice(0, end + 1)); } catch (e) { throw new Error('Could not read the copied request — copy it again with "Copy as fetch"'); }
        const headers = {};
        Object.keys(opt.headers || {}).forEach(k => { if (k.toLowerCase() !== 'authtoken') headers[k] = opt.headers[k]; });
        return { url: um[1], method: String(opt.method || 'GET').toUpperCase(), body: typeof opt.body === 'string' ? opt.body : null, headers: headers };
    }
    $('fad-fetchsave').onclick = () => {
        try {
            const t = parseCopiedFetch($('fad-fetchtxt').value);
            callTemplate = t;
            localStorage.setItem(LS_CALLT, JSON.stringify(t));
            callsLoaded = false;
            setCallUI('ok', '📞 Call Rate request saved ✔ — press "Load call data"');
            log('Call Rate request saved: ' + t.method + ' ' + t.url.split('?')[0]);
            $('fad-teach').open = false;
        } catch (e) { setCallUI('bad', '📞 ' + e.message); }
    };
    $('fad-numsave').onclick = () => {
        try {
            const tx = $('fad-numtxt').value.trim(), ux = $('fad-untxt').value.trim();
            if (!tx && !ux) throw new Error('Paste at least one request');
            if (ux) { unmaskTemplate = parseCopiedFetch(ux); localStorage.setItem(LS_UNMT, JSON.stringify(unmaskTemplate)); numsLoaded = false; log('Unmask request saved: ' + unmaskTemplate.method + ' ' + unmaskTemplate.url.split('?')[0]); }
            if (!tx) { setCallUI('ok', '📱 Unmask request saved ✔'); $('fad-numteach').open = false; return; }
            const t = parseCopiedFetch(tx);
            numTemplate = t; localStorage.setItem(LS_NUMT, JSON.stringify(t)); numsLoaded = false;
            setCallUI('ok', '📱 Customer numbers request saved ✔'); log('Customer numbers request saved: ' + t.method + ' ' + t.url.split('?')[0]);
            $('fad-numteach').open = false;
        } catch (e) { setCallUI('bad', '📱 ' + e.message); }
    };
    function pastedBills() {
        return Array.from(new Set($('fad-bills').value.toUpperCase().split(/[\s,;]+/).map(s => s.trim()).filter(Boolean)));
    }
    const LV = { fake: '#f38ba8', manual: '#f9e2af', ok: '#a6e3a1', wait: '#a6adc8' };
    function callResult(c) {
        if (!callFieldsOk()) return ['Columns not recognised', LV.manual];
        if (!c) return ['No call record', LV.fake];
        if ((CALL_FIELDS.called && !c.called) || (CALL_FIELDS.count && c.count === 0)) return ['No call made', LV.fake];
        if (c.through) return ['Connected — talked' + (c.talk ? ' ' + fmtDur(c.talk) : ''), LV.ok];
        if (SET.cutLimit > 0 && c.wait < SET.cutLimit) return ['Cut fast (' + c.wait + 's ring)', LV.fake];
        if (c.wait < SET.ringLimit) return ['Short ring (' + c.wait + 's)', LV.manual];
        return ['Full ring, no answer', LV.ok];
    }
    let CALL_ROWS = [];
    function renderCalls(bills) {
        CALL_ROWS = bills.map(b => { const c = CALLS.get(b); const r = callResult(c); return { bill: b, c: c, res: r[0], col: r[1] }; });
        const n = (t) => CALL_ROWS.filter(x => x.col === t).length;
        $('fad-calls').innerHTML = `<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:4px">
            <b style="color:#89b4fa">📞 Call data (company app) — ${esc(callsDate)}</b>
            <span><button id="fad-callcopy" style="${btn('#89b4fa')}padding:4px 8px">📋 Copy</button> <button id="fad-callhide" style="${btn('#cdd6f4')}padding:4px 8px">✖</button></span></div>
          <div style="font-size:12px;color:#a6adc8;margin-bottom:4px">❌ ${n(LV.fake)} problem · ⚠ ${n(LV.manual)} short ring · ✅ ${n(LV.ok)} ok</div>
          <div style="max-height:240px;overflow:auto;background:#181825;border-radius:6px">
          <table style="width:100%;border-collapse:collapse;font-size:12px;color:#cdd6f4">
          <tr style="color:#a6adc8;position:sticky;top:0;background:#181825"><th style="text-align:left;padding:4px">Tracking</th><th style="text-align:left">Courier</th><th>Calls</th><th>Max ring</th><th>Connected</th><th style="text-align:left">Result</th></tr>
          ${CALL_ROWS.map(x => `<tr style="border-top:1px solid #313244"><td style="padding:3px 4px;font-family:monospace">${esc(x.bill)}</td><td>${esc(x.c ? x.c.courier : '')}</td><td style="text-align:center">${x.c ? x.c.count : '-'}</td><td style="text-align:center">${x.c ? x.c.wait + 's' : '-'}</td><td style="text-align:center">${x.c ? (x.c.through ? 'Yes' : 'No') : '-'}</td><td style="color:${x.col};font-weight:bold">${esc(x.res)}</td></tr>`).join('')}
          </table></div>`;
        $('fad-callhide').onclick = () => { $('fad-calls').innerHTML = ''; };
        $('fad-callcopy').onclick = () => {
            const t = ['Tracking\tCourier\tCalls\tMax ring (s)\tConnected\tResult', ...CALL_ROWS.map(x => [x.bill, x.c ? x.c.courier : '', x.c ? x.c.count : '', x.c ? x.c.wait : '', x.c ? (x.c.through ? 'Yes' : 'No') : '', x.res].join('\t'))].join('\n');
            navigator.clipboard.writeText(t).then(() => alert('✅ Call data copied. Paste in Excel.'), () => { console.log(t); alert('Copy blocked — printed in Console'); });
        };
    }
    $('fad-loadcalls').onclick = async () => {
        if (!callTemplate) {
            $('fad-teach').open = true;
            $('fad-teach').scrollIntoView({ block: 'center' });
            setCallUI('bad', '📞 First set the Call Rate request — follow the 5 steps below (one time only)');
            return;
        }
        const bills = pastedBills();
        if (bills.length) PROBE_BILL = PROBE_BILL || bills[0];
        try {
            await loadCalls($('fad-date').value, bills.length ? bills : null);
            setCallUI('ok', '📞 Call data ' + callsDate + ': ' + CALLS.size + ' shipments ✔');
            if (bills.length) renderCalls(bills);
            if (CASES.length) rescore();
        } catch (e) { setCallUI('bad', '📞 ' + e.message); log('Call data error: ' + e.message, true); }
    };

    // ============================================================
    // G. Run
    // ============================================================
    let CASES = [], VIEW = 'all', readingNow = false, TIMES = { list: 0, first: 0, closer: 0, ai: 0 };
    async function run(forceDate) {
        const date = forceDate || $('fad-date').value || defaultAuditDate();
        const bills = pastedBills();
        if (!bills.length) { alert('Please paste tracking numbers'); return; }
        PROBE_BILL = bills[0];
        $('fad-start').disabled = true;
        try {
            if (!window.__JT_TOK__.value) await autoFindToken(PROBE_BILL, null);
            if (callTemplate && (!callsLoaded || callsDate !== date || callsBills !== bills.join(','))) {
                try { await loadCalls(date, bills); setCallUI('ok', '📞 Call data ' + date + ': ' + CALLS.size + ' shipments ✔'); }
                catch (e) { setCallUI('bad', '📞 ' + e.message); log('Call data not loaded: ' + e.message, true); }
            }
            const numKey = bills.join(',') + '|' + date;
            const numsP = (!numsLoaded || numsBills !== numKey)
                ? loadNumbers(bills, date).then(() => { numsBills = numKey; }, e => { NUMS_ERR = e.message; log('Customer numbers not loaded: ' + e.message, true); })
                : Promise.resolve();
            const tRun = Date.now(); TIMES = { list: 0, first: 0, closer: 0, ai: 0 };
            log('Getting abnormal list: ' + bills.length + ' shipments…');
            const ABN = new Map(), TR = new Map();
            const q = bills.slice();
            let done = 0;
            async function w1() {
                while (q.length && !cancelled) {
                    const bill = q.shift();
                    const trP = fetchTraceAbn(bill).then(t => ({ t: t }), e => ({ e: e }));   // v13.3: both requests at once
                    try { ABN.set(bill, await fetchAbnormals(bill)); }
                    catch (e) { ABN.set(bill, null); log(bill + ': ' + e.message, true); }
                    try { const _r = await trP; if (_r.e) throw _r.e; const _t = _r.t; TR.set(bill, _t); log('🧭 ' + bill + ' tracker: ' + (_t.length ? _t.length + ' abnormal(s), last = ' + _t[_t.length - 1].reason + ' @ ' + _t[_t.length - 1].time.slice(5, 16) : 'none read (old list used)')); } catch (e) { TR.set(bill, null); if (!/Cancelled/.test(e.message)) log(bill + ' tracker: ' + e.message, true); }
                    done++; setCallUI('ok', (callsLoaded ? '📞 Call data ✔ · ' : '') + 'Abnormal list ' + done + '/' + bills.length);
                }
            }
            await Promise.all(Array.from({ length: 8 }, w1));
            await numsP;

            // wrong date? (e.g. just after midnight): if most shipments have no abnormal on this date but share another one, use that
            if (!forceDate) {
                const other = {};
                let none = 0;
                for (const b of bills) {
                    const list = mergeTracker(ABN.get(b), TR.get(b), date); if (!list) continue;
                    if (list.some(a => a.time.slice(0, 10) === date)) continue;
                    none++;
                    const last = list.map(a => a.time.slice(0, 10)).filter(Boolean).sort().pop();
                    if (last) other[last] = (other[last] || 0) + 1;
                }
                const best = Object.entries(other).sort((a, b) => b[1] - a[1])[0];
                if (best && none >= Math.max(2, Math.ceil(bills.length * 0.6)) && best[1] >= Math.max(2, Math.ceil(none * 0.6)) && best[0] !== date) {
                    log('📅 No abnormal on ' + date + ' for ' + none + '/' + bills.length + ' shipments, but ' + best[1] + ' have one on ' + best[0] + ' — switching the audit date to ' + best[0]);
                    setCallUI('warn', '📅 Audit date changed to ' + best[0] + ' (that is where the abnormals are)');
                    $('fad-date').value = best[0];
                    callsLoaded = false;
                    $('fad-start').disabled = false;
                    return run(best[0]);
                }
            }
            const cases = [], allAbn = [];
            for (const b of bills) {
                const list = mergeTracker(ABN.get(b), TR.get(b), date);
                if (!list) { cases.push({ bill: b, date: date, time: '', reason: 'ERROR', operator: '', burst: 0, naDays: 0, images: 0, imageLinks: [], error: true }); continue; }
                const naDays = new Set(list.filter(a => NA_RX.test(a.reason)).map(a => a.time.slice(0, 10))).size;
                const today = list.filter(a => a.time.slice(0, 10) === date);
                if (!today.length) {
                    const last = list.length ? list[list.length - 1] : null;
                    cases.push({ bill: b, date: date, time: '', reason: '(no abnormal on this date)', operator: last ? last.operator : '', burst: 0, naDays: naDays, noAbn: true, images: 0, imageLinks: [] });
                    continue;
                }
                // several abnormals on the same day = the courier corrected himself: the LAST one counts, earlier ones are shown as a note
                today.sort((x, y) => String(x.time).localeCompare(String(y.time)));
                const a = today[today.length - 1];
                const c = { bill: b, date: date, time: a.time, reason: a.reason, operator: a.operator, operatorCode: a.operatorCode, burst: 0, naDays: naDays, images: a.images.length, imageLinks: a.images,
                    earlier: a.earlierTxt || today.slice(0, -1).map(x => x.reason + ' at ' + String(x.time).slice(11, 16)), trackerOnly: !!a.trackerOnly };
                cases.push(c); allAbn.push(c);
            }
            // Burst: same operator, many abnormals within N minutes (FIX: skip empty/bad times)
            const byOp = {};
            allAbn.forEach(c => (byOp[c.operator || '?'] = byOp[c.operator || '?'] || []).push(c));
            Object.values(byOp).forEach(list => {
                const ts = list.map(c => new Date(String(c.time).replace(/-/g, '/')).getTime());
                list.forEach((c, i) => { c.burst = isNaN(ts[i]) ? 0 : ts.filter(t => !isNaN(t) && Math.abs(t - ts[i]) <= SET.burstMin * 60000).length; });
            });
            CASES = cases;
            rescore();
            TIMES.list = Date.now() - tRun;
            log('✅ ' + allAbn.length + ' abnormals found');
            log('🔎 Pictures: ' + (aiOn() ? 'OCR + Gemini (' + SET.aiModel + '), second look before every picture-based FAKE' : 'OCR only — NO Gemini key' + (SET.picFake ? ', and "picture-based FAKE" is ON: OCR alone can give FAKE' : ', unclear cases go to MANUAL')));
            if (SET.readImages) await readAllImages(allAbn);
            const sec = ms => Math.round(ms / 1000) + 's';
            log('⏱ Total ' + sec(Date.now() - tRun) + '  ·  abnormal list + call data ' + sec(TIMES.list) + '  ·  pictures ' + sec(TIMES.first) + '  ·  closer read ' + sec(TIMES.closer) + '  ·  Gemini ' + sec(TIMES.ai));
        } finally { $('fad-start').disabled = false; }
    }
    async function readAllImages(allAbn) {
        const todo = allAbn.filter(c => c.images > 0 && (SET.readNA || category(c.reason) !== 'NA') && assess(c).verdict !== 'FAKE');
        const skipped = allAbn.filter(c => c.images > 0 && assess(c).verdict === 'FAKE').length;
        if (skipped) log('⏩ ' + skipped + ' case(s) already FAKE by company call data — pictures not needed');
        if (!todo.length) return;
        readingNow = true;
        const t0 = Date.now();
        let last = 0;
        const refresh = (force) => { if (force || Date.now() - last > 1500) { last = Date.now(); markDups(todo); rescore(); } };
        try {
            // start all downloads in the background right away (6 at a time)
            todo.forEach(c => c.imageLinks.slice(0, MAX_PICS).forEach(u => { if (!IMG_CACHE.has(imgKey(u) + '|' + c.date)) fetchBlob(u).catch(() => {}); }));
            // v13.4 fast mode: with a Gemini key, Gemini reads every picture and the slow OCR is skipped (OCR only for what Gemini could not read)
            const fast = aiOn() && SET.fastMode !== false;
            if (fast) log('⚡ Fast mode: Gemini reads all pictures (' + (SET.aiPar || 3) + ' at once), OCR skipped');
            // step 1: free OCR reads every case (no limits)
            else if (!cancelled) await readWithOCR(todo, refresh);
            const tAi = Date.now();
            refresh(true);
            // step 2: Gemini looks only at cases OCR could not decide (saves the free quota, one request at a time)
            if (aiOn() && !cancelled) {
                // only where a picture can change the answer (a "No answer" case that is MANUAL because of a short ring is not one)
                // cases already settled by the calls and OCR (OK with proof) are not sent: only MANUAL, picture-based FAKE, or "double-check" cases
                // v12.9: with "Gemini reads EVERY chat" ON, every case with a chat picture (or an unknown picture) goes to Gemini too:
                // the keyword list of the free OCR knows only some Arabic phrases, Gemini understands the meaning of any wording
                const chatPic = c => c.images > 0 && c.ev && (c.ev.items || []).some(it => /chat|^picture$/.test(it.kind || ''));
                const hard = fast ? todo.slice() : todo.filter(c => { const a = assess(c); return (SET.aiAllChats !== false && chatPic(c)) || a.verify || (a.verdict === 'FAKE' && /picture|chat|written|location|call log/i.test(a.flags[0] || '') && c.images > 0) || ((a.verdict === 'MANUAL' || a.verdict === 'READING') && (!/^(NA|REJECT|SILENT|BLOCKED)$/.test(a.cat) || /chat|picture|call log|duration/i.test(a.flags[0] || ''))); });
                if (hard.length) {
                    log('🤖 Gemini reads ' + hard.length + ' case(s)' + (SET.aiAllChats !== false ? ' (every chat + cases OCR could not settle)' : ' that calls and OCR could not settle') + ' — ' + (todo.length - hard.length) + ' already decided…');
                    let k = 0, stopAI = false; const tq = hard.slice(), tG = Date.now();
                    await Promise.all(Array.from({ length: Math.max(1, Math.min(8, SET.aiPar || 3)) }, (_, i) => i).map(async () => { while (tq.length && !cancelled && !stopAI) { const c = tq.shift();
                        setCallUI('ok', '🤖 Gemini reading ' + (k + 1) + '/' + hard.length + (k ? ' · ~' + Math.round((Date.now() - tG) / k * (hard.length - k) / 1000) + 's left' : '') + ' (' + c.bill + ')…');
                        try {
                            const tC = Date.now();
                            const ev = Object.assign({}, await withTimeout(aiEvidence(c), 240000, 'Gemini case')), o = c.ev;
                            log('🤖 ' + c.bill + ' read in ' + Math.round((Date.now() - tC) / 1000) + 's');
                            // call-log facts read by OCR are reliable: keep them even if Gemini missed them
                            if (o && o.read) {
                                ev.callsToday = Math.max(ev.callsToday || 0, o.callsToday || 0);
                                if (o.seqKnown && o.talkSec > 0) { ev.afterTalk = o.afterTalk; ev.lastTalkAt = o.lastTalkAt; ev.lastCallAt = o.lastCallAt || ''; ev.seqKnown = true; }
                                else if (!ev.seqKnown && (o.afterTalk || 0) > (ev.afterTalk || 0)) { ev.afterTalk = o.afterTalk; ev.lastTalkAt = o.lastTalkAt; }
                                if (o.badNumber && !ev.badNumber) ev.badNumber = o.badNumber;
                                // OCR saw the chat's date labels and the customer's cancel/reschedule is ABOVE "Today": not today, whatever Gemini says
                                if (o.custWroteToday === false && ev.custSaidToday) { ev.custSaidToday = false; ev.texts = ['(customer\'s message is from an earlier day — above the "Today" label)'].concat(ev.texts || []); }
                                // OCR read an explicit date stamp older than the audit date next to the customer's message: keep that, whatever Gemini says
                                if (o.dateSure && o.custWroteToday === false && (ev.cancelBy === 'customer' || ev.reschBy === 'customer')) { ev.custStale = true; ev.dateSure = true; ev.staleDate = o.staleDate; ev.custSaidToday = false; ev.texts = ['(customer\'s message is dated ' + o.staleDate + ' — an earlier day)'].concat(ev.texts || []); }
                                if (o.talkSec > 0 && !o.old && o.talkSec > (ev.talkSec || 0)) { ev.talkSec = o.talkSec; ev.durUnknown = !!o.durUnknown; }
                                if (o.callsToday > 0) ev.old = false;
                            }
                            // Gemini sometimes puts the courier's own message on the customer's side.
                            // If EVERY message Gemini calls "customer" is found by OCR inside a COURIER bubble, the customer wrote nothing.
                            if (o && o.lines && o.lines.length && ev.custOrig && ev.custOrig.length && sideMistake(ev.custOrig, o.lines)) {
                                ev.cancelBy = ev.cancelBy === 'customer' ? 'courier' : ev.cancelBy;
                                ev.reschBy = ev.reschBy === 'customer' ? 'courier' : ev.reschBy;
                                if (ev.locationBy === 'customer') ev.locationBy = 'courier';
                                ev.areaByCustomer = false; ev.custSaidToday = false; ev.customerMsgs = 0;
                                ev.texts = ['(Gemini put the courier\'s messages on the customer side — corrected by OCR bubble check)'].concat(ev.texts || []);
                                log('🤖 ' + c.bill + ': Gemini mixed up sides — corrected (those messages are in the courier\'s bubbles)');
                            }
                            c.ocrEv = o; c.ev = ev;
                            // never a FAKE from one look at the pictures: ask Gemini a second, focused question first
                            const a2 = assess(c);
                            // v12.7: a FAKE that rests on a connected call read from the call log gets a focused second look at the DURATIONS
                            if (a2.verdict === 'FAKE' && c.ev.ai && /call log shows a connected call/.test(a2.flags[0] || '')) {
                                setCallUI('ok', '🤖 Checking the call durations again (' + c.bill + ')…');
                                try {
                                    const f = await aiDoubleCheck(c, '', true);
                                    let m = f.max_connected_seconds == null ? null : parseInt(f.max_connected_seconds, 10);
                                    { const p = Math.max(0, ...(f.calls || []).map(x => printedSecs(x.printed_duration))); if (p > 0) m = Math.max(m || 0, p); }   // v13.8
                                    c.ev.looks = 2;
                                    if (m === 0) {
                                        c.ev.talkSec = 0; c.ev.durUnknown = false; (c.ev.aiCalls || []).forEach(x => { x.talk = 0; });
                                        c.ev.afterTalk = 0; c.ev.lastTalkAt = ''; c.ev.secondMsg = 'second look: every call in the call log shows 0 seconds — nobody talked';
                                        log('🤖 ' + c.bill + ': first look said talked, second look read every call as 0 seconds — treated as not connected');
                                    } else if (m == null || isNaN(m)) { c.ev.secondFailed = true; log('🤖 ' + c.bill + ': call duration unreadable on the second look', true); }
                                    else { c.ev.secondMsg = 'second look confirmed a connected call (' + m + 's)'; if (o && o.read && !(o.talkSec > 0)) notes_ocr(c); }
                                } catch (e) { c.ev.secondFailed = true; log('🤖 ' + c.bill + ': duration second look failed — ' + e.message, true); }
                            }
                            if (a2.verdict === 'FAKE' && /Gemini read the pictures/.test(a2.flags[0] || '') && !/call log shows a connected call|CONNECTED/.test(a2.flags[0] || '')) {
                                setCallUI('ok', '🤖 Second look before FAKE (' + c.bill + ')…');
                                let looked = false;
                                try {
                                    const msg = applyDoubleCheck(Object.assign(c, { flags: a2.flags }), await aiDoubleCheck(c, o && o.custProof));
                                    c.ev.looks = 2; c.ev.secondMsg = msg; looked = true;
                                    log('🤖 ' + c.bill + ': ' + msg);
                                } catch (e) { log('🤖 ' + c.bill + ': second look failed — ' + e.message, true); }
                                if (assess(c).verdict === 'FAKE') {
                                    // OCR read the customer's own words: Gemini saying "nothing there" is not enough for a FAKE
                                    if (o && o.custProof && (o.cancelBy === 'customer' || o.reschBy === 'customer') && !c.ev.custStale) c.ev.conflict = o.custProof;
                                    // the second look could not be done: no FAKE on a single look
                                    else if (!looked) c.ev.secondFailed = true;
                                }
                            }
                        }
                        catch (e) {
                            if (c.ev) c.ev.aiError = e.message;
                            log('🤖 ' + c.bill + ': ' + e.message, true);
                            if (/daily|API key|key not valid|401|403|PERMISSION/i.test(e.message)) { setCallUI('bad', '🤖 Gemini stopped: ' + e.message + ' — remaining cases keep the OCR result'); stopAI = true; }
                        }
                        k++; refresh(false);
                    } }));
                }
            }
            if (fast && !cancelled) {
                const left = todo.filter(c => !c.ev || !c.ev.ai);
                if (left.length) { log('📷 Gemini could not read ' + left.length + ' case(s) — OCR reads them now'); await readWithOCR(left, refresh); }
            }
            if (aiOn() && modelReport()) log('🤖 Gemini requests per model: ' + modelReport() + (Object.values(MSTATE.used).includes(pacificDay()) ? ' · used up today: ' + Object.keys(MSTATE.used).filter(k => MSTATE.used[k] === pacificDay()).map(k => k.replace('gemini-', '')).join(', ') : ''));
            if (aiOn() && !cancelled) { try { await translateLeft(todo); } catch (e) { log('🌐 ' + e.message, true); } }
            TIMES.ai = Date.now() - tAi;
        } finally {
            readingNow = false;
            BLOBS.clear();   // free memory
            refresh(true);
        }
        const okN = todo.filter(c => c.ev && c.ev.read).length;
        setCallUI(okN ? 'ok' : 'bad', (aiOn() ? '🤖 ' : '📷 ') + 'Pictures read: ' + okN + '/' + todo.length + ' abnormals (' + Math.round((Date.now() - t0) / 1000) + 's)' + (okN < todo.length ? ' — see log for errors' : ' ✔'));
    }
    async function readWithOCR(todo, refresh) {
        setCallUI('ok', '📷 Starting picture reader… (first time up to 1 minute)');
        try { await loadOCR(); }
        catch (e) {
            log('OCR not loaded: ' + e.message, true); setCallUI('bad', '📷 Picture reader failed: ' + e.message);
            todo.forEach(c => { c.ev = { read: 0, failed: c.images, err: 'OCR not loaded — ' + e.message, items: [], weak: [] }; });
            return;
        }
        let k = 0, failLogs = 0;
        const t0 = Date.now();
        // all cases are queued at once; the reader limit decides how many pictures are decoded together
        await Promise.all(todo.map(async c => {
            if (cancelled) return;
            try { c.ev = await evidenceFor(c.imageLinks, c.date); } catch (e) { c.ev = { read: 0, failed: 1, err: e.message, items: [], weak: [] }; }
            if (c.ev && c.ev.failed && !c.ev.read && failLogs++ < 5) log(c.bill + ': picture NOT read — ' + (c.ev.err || '?'), true);
            k++;
            const per = (Date.now() - t0) / k / 1000;
            setCallUI('ok', '📷 Reading pictures ' + k + '/' + todo.length + ' · readers: ' + ocrCount + ' · ~' + Math.max(0, Math.round(per * (todo.length - k))) + 's left');
            refresh(false);
        }));
        refresh(true);
        TIMES.first = Date.now() - t0;
        const tCloser = Date.now();
        // v13.3: Gemini reads every chat picture anyway -> the slow Arabic closer read is skipped
        const again = (aiOn() && SET.aiAllChats !== false) ? [] : todo.filter(needsSecond);
        if (aiOn() && SET.aiAllChats !== false && todo.some(needsSecond)) log('⚡ Closer Arabic read skipped — Gemini reads the chats');
        if (again.length && !cancelled) {
            log('📷 Second, closer read for ' + again.length + ' case(s) without proof…');
            let j = 0;
            const q2 = again.slice();
            await Promise.all(Array.from({ length: 2 }, async () => {
                while (q2.length && !cancelled) {
                    const c = q2.shift();
                    await secondPass(c);
                    j++; setCallUI('ok', '📷 Closer read ' + j + '/' + again.length);
                    refresh(false);
                }
            }));
        }
        TIMES.closer = Date.now() - tCloser;
    }
    // FIX: duplicate = exactly the same picture file (SHA-256), not "looks similar"
    function markDups(list) {
        const seen = {};
        list.forEach(c => (c.ev && c.ev.hashes || []).forEach(h => { (seen[h] = seen[h] || new Set()).add(c.bill); }));
        list.forEach(c => { const hs = (c.ev && c.ev.hashes) || []; c.dup = hs.length ? Math.max(...hs.map(h => seen[h].size)) : 0; });
    }
    function rescore() {
        window.__FAD_CASES__ = CASES;
        CASES.forEach(c => {
            if (c.error) { c.score = ''; c.level = 'manual'; c.verdict = 'MANUAL'; c.flags = ['ERROR: could not load abnormal data — check by hand']; c.proof = []; c.call = null; return; }
            if (c.noAbn) {
                const call = CALLS.get(c.bill);
                c.call = call; c.score = ''; c.level = 'manual'; c.verdict = 'MANUAL'; c.proof = [];
                c.flags = ['Returned but no abnormal registered on this date'];
                if (callsLoaded && callFieldsOk() && (!call || !call.called)) c.flags.push('⚠ No call either');
                return;
            }
            Object.assign(c, assess(c));
            if (c.trackerOnly) { c.verdict = 'MANUAL'; c.level = 'manual'; c.score = ''; c.flags = ['Tracker shows the last abnormal "' + c.reason + '" at ' + String(c.time).slice(11, 16) + ', but the abnormal list has no matching record (no pictures) — check by hand'].concat((c.flags || []).slice(1)); }
        });
        const RK = { fake: 4, manual: 3, wait: 2, ok: 1 };
        CASES.sort((a, b) => (RK[b.level] || 0) - (RK[a.level] || 0));
        render();
    }
    function numsLine(c) {
        if (c.error || c.noAbn) return '';
        const n = NUMS.get(c.bill);
        const box = t => '<div style="font-size:12px;color:#fab387;margin-top:2px">' + esc(t) + '</div>';
        if (!n || (!n.l1 && !n.l2)) return numsLoaded ? box('📱 Numbers: not found in IB Mgt') : '';
        const rn = badRegNumbers(c.bill);
        const badTxt = rn && rn.bad.length ? box('⚠ Not a Saudi mobile number: ' + rn.bad.join(' / ') + ' (Saudi mobile = 05xxxxxxxx)') : '';
        const r = perNumberRows(c);
        return box('📱 Calls per number: ' + r.rows.map(x => x.f + ' — ' + x.t).join('  ·  ') + (r.company ? '  ·  company app: ' + r.company + ' call(s)' : '')) + badTxt;
    }
    function render() {
        const n = l => CASES.filter(c => c.level === l).length;
        const w = n('wait');
        $('fad-sum').innerHTML = `<div style="display:grid;grid-template-columns:repeat(4,1fr);gap:6px;text-align:center">
          ${[['Total', CASES.length, '#cdd6f4'], ['❌ Fake (0)', n('fake'), LV.fake], ['⚠ Manual' + (w ? ' (+' + w + ' reading)' : ''), n('manual'), LV.manual], ['✅ OK (100)', n('ok'), LV.ok]]
            .map(x => `<div style="background:#181825;border-radius:6px;padding:6px"><div style="font-size:18px;font-weight:bold;color:${x[2]}">${x[1]}</div><div style="font-size:11px;color:#a6adc8">${x[0]}</div></div>`).join('')}</div>`;
        $('fad-filter').style.display = CASES.length ? 'flex' : 'none';
        const list = CASES.filter(c => VIEW === 'all' || c.level === VIEW || (VIEW === 'manual' && c.level === 'wait')).slice(0, 400);
        $('fad-out').innerHTML = list.map(c => {
            const call = c.call;
            const ringTxt = call && call.waits && call.waits.length > 1 ? 'ring per call ' + call.waits.map(x => x + 's').join(' / ') : call && call.ringRange ? 'ring ' + call.ringRange : call ? 'max ring ' + call.wait + 's' : '';
            let callTxt = !callsLoaded ? 'calls: ?' : call ? `${call.count} call(s) · ${ringTxt} · ${call.through ? 'connected' + (call.talk ? ' · talked ' + fmtDur(call.talk) : '') : 'not connected'}` : 'no call in company app';
            if (c.ev && c.ev.talkSec > 0 && !c.ev.old) callTxt += c.ev.durUnknown ? ' · 📞 call log: call connected (time too small to read)' : ' · 📞 call log: talked ' + fmtDur(c.ev.talkSec);
            else if (c.ev && c.ev.callsToday) callTxt += ' · 📞 call log: ' + c.ev.callsToday + ' call(s) today, no answer';
            const key = chkKey(c), chk = CHECKS[key];
            const Q = QUESTION[category(c.reason)] || QUESTION.OTHER;
            const cb = (v, t, col) => `<button data-chk="${esc(key)}" data-v="${v}" style="background:${chk === v ? col : '#313244'};color:${chk === v ? '#11111b' : '#cdd6f4'};border:none;border-radius:5px;padding:3px 7px;cursor:pointer;font-size:11px">${t}</button>`;
            return `<div style="border-left:4px solid ${LV[c.level]};background:#181825;border-radius:6px;padding:7px 9px;margin-bottom:6px">
              <div style="display:flex;justify-content:space-between;gap:6px"><b style="font-family:monospace">${esc(c.bill)}</b><b style="color:${LV[c.level]}">${esc(c.verdict || '')}${c.score !== '' && c.score != null ? ' · ' + c.score : ''}</b></div>
              <div style="color:#a6adc8;font-size:12px">${esc(c.operator || '?')} · ${esc(c.reason)} ${c.time ? '· ' + esc(c.time.slice(11, 16)) : ''} · ${esc(callTxt)}</div>
              ${numsLine(c)}
              ${c.proof && c.proof.length ? `<div style="font-size:12px;color:#94e2d5;margin-top:2px">${c.proof.map(esc).join(' · ')}</div>` : ''}
              <div style="font-size:12px;color:${LV[c.level]};margin-top:2px">${(c.flags || []).map(esc).join(' · ')}</div>
              ${c.images ? `<div style="font-size:11px;color:#a6adc8;margin-top:2px">🔎 Pictures read by: ${esc(readBy(c))}${c.ev && c.ev.secondMsg ? ' · ' + esc(c.ev.secondMsg) : ''}</div>` : ''}
              ${c.imageLinks && c.imageLinks.length ? (c.level !== 'ok'
                  ? `<div style="margin-top:5px;display:flex;gap:6px;overflow-x:auto">${c.imageLinks.map((u, i) => `<a href="${esc(u)}" target="_blank" title="Open picture ${i + 1}"><img src="${esc(u)}" loading="lazy" referrerpolicy="no-referrer" onerror="this.parentNode.textContent='📷 Picture ${i + 1}'" style="height:150px;max-width:110px;object-fit:cover;object-position:bottom;border-radius:6px;border:1px solid #45475a;cursor:zoom-in"></a>`).join('')}</div>`
                  : `<div style="font-size:11px;margin-top:3px">${c.imageLinks.map((u, i) => `<a href="${esc(u)}" target="_blank" style="color:#89b4fa;margin-right:8px">📷 Picture ${i + 1}</a>`).join('')}</div>`) : (c.noAbn || c.error ? '' : '<div style="font-size:11px;color:#f9e2af;margin-top:3px">📷 No picture</div>')}
              ${(c.level !== 'ok' || chk) && !c.error && !c.noAbn ? `<div style="margin-top:5px;display:flex;gap:5px;align-items:center;font-size:11px;color:#a6adc8">${esc(Q.q)} ${cb('yes', Q.yes, '#a6e3a1')}${cb('no', Q.no, '#f38ba8')}${cb('na', 'Not reachable', '#cdd6f4')}</div>` : ''}
            </div>`;
        }).join('') + (CASES.length > 400 ? '<div style="color:#a6adc8">Showing first 400 — COPY/CSV has all.</div>' : '');
        const per = {};
        CASES.forEach(c => {
            if (c.error) return;
            const k = c.operator || '(unknown)';
            const p = per[k] || (per[k] = { n: 0, fake: 0, manual: 0, ok: 0, caught: 0 });
            p.n++;
            if (c.level === 'fake') p.fake++; else if (c.level === 'ok') p.ok++; else p.manual++;
            if (CHECKS[chkKey(c)] === 'no') p.caught++;
        });
        const rows = Object.entries(per).sort((a, b) => (b[1].fake / b[1].n) - (a[1].fake / a[1].n) || b[1].fake - a[1].fake);
        $('fad-cour').innerHTML = rows.length ? `<div style="font-weight:bold;color:#89b4fa;margin-bottom:4px">Courier report</div>
          <table style="width:100%;border-collapse:collapse;font-size:12px;color:#cdd6f4">
          <tr style="color:#a6adc8"><th style="text-align:left;padding:3px">Courier</th><th>Cases</th><th>❌</th><th>⚠</th><th>✅</th><th>Caught</th><th>Fake %</th></tr>
          ${rows.map(([k, p]) => `<tr style="border-top:1px solid #313244"><td style="padding:3px">${esc(k)}</td><td style="text-align:center">${p.n}</td><td style="text-align:center;color:${LV.fake}">${p.fake}</td><td style="text-align:center;color:${LV.manual}">${p.manual}</td><td style="text-align:center;color:${LV.ok}">${p.ok}</td><td style="text-align:center;color:${LV.fake};font-weight:bold">${p.caught}</td><td style="text-align:center">${Math.round(p.fake / p.n * 100)}%</td></tr>`).join('')}</table>` : '';
    }
    $('fad-filter').addEventListener('click', e => { const b = e.target.closest('[data-f]'); if (b) { VIEW = b.dataset.f; render(); } });
    $('fad-out').addEventListener('click', e => {
        const b = e.target.closest('[data-chk]'); if (!b) return;
        const k = b.dataset.chk, v = b.dataset.v;
        if (CHECKS[k] === v) delete CHECKS[k]; else CHECKS[k] = v;
        saveChecks(); rescore();
    });
    $('s-testAI').onclick = async () => {
        SET.geminiKey = $('s-geminiKey').value.trim(); SET.aiModel = $('s-aiModel').value.trim() || 'gemini-3.8-flash'; SET.useAI = $('s-useAI').checked; saveSet();
        aiModelNow = null;
        const msg = $('s-aiMsg'); msg.style.color = '#f9e2af'; msg.textContent = 'Testing…';
        try {
            await testGemini();
            SET.useAI = true; $('s-useAI').checked = true; saveSet();
            msg.style.color = '#a6e3a1'; msg.textContent = '✔ Key works (' + aiModelNow + ') — Gemini is ON'; log('🤖 Gemini key works — pictures will be read by Gemini');
        }
        catch (e) { msg.style.color = '#f38ba8'; msg.textContent = '✘ ' + e.message; log('🤖 Gemini test failed: ' + e.message, true); }
    };
    $('fad-reread').onclick = async () => {
        if (readingNow) { alert('Pictures are already being read — please wait'); return; }
        const list = CASES.filter(c => c.images > 0 && !c.noAbn && !c.error);
        if (!list.length) { alert('Run CHECK FAKES first'); return; }
        list.forEach(c => {
            delete c.ev;
            c.imageLinks.forEach(u => { const k = imgKey(u) + '|'; [...IMG_CACHE.keys()].forEach(x => { if (x.startsWith(k)) IMG_CACHE.delete(x); }); [...ANALYZE.keys()].forEach(x => { if (x.startsWith(k)) ANALYZE.delete(x); }); });
            [...AI_CACHE.keys()].forEach(k => { if (k.startsWith(c.bill + '|')) AI_CACHE.delete(k); });
        });
        saveImgCache(); saveAiCache();   // FIX: cache clear is now saved
        rescore();
        await readAllImages(list);
    };
    $('fad-clear').onclick = () => {
        if (readingNow || $('fad-start').disabled) { alert('Please wait until the current check is finished'); return; }
        $('fad-bills').value = '';
        try { localStorage.removeItem(LS_BILLS); } catch (e) {}
        CASES = []; window.__FAD_CASES__ = CASES; VIEW = 'all';
        ['fad-calls', 'fad-sum', 'fad-out', 'fad-cour'].forEach(id => { $(id).innerHTML = ''; });
        $('fad-filter').style.display = 'none';
        callsLoaded = false;
        log('🧹 Cleared — paste the next tracking numbers');
        $('fad-bills').focus();
    };
    $('fad-start').onclick = () => run().catch(e => { log('ERROR: ' + (e.message || e), true); $('fad-start').disabled = false; });

    // ---------- clean report: only what a supervisor needs ----------
    const HEAD = ['#', 'Tracking', 'Courier', 'Abnormal reason', 'Registered', 'Result', 'Score', 'Calls (company app)', 'Ring per call', 'Connected', 'Talk time', 'Calls in call log (today)', 'Why', 'Notes', 'Customer check', 'Pictures read by', 'Phone 1', 'Phone 2', 'Calls per number (call log)', 'Customer wrote (original)', 'Customer meaning (English)', 'Courier wrote (original)', 'Courier meaning (English)'];
    const CHECK_TXT = { yes: 'Customer confirmed', no: 'Customer denied', na: 'Not reachable' };
    const cleanWhy = t => { const x = String(t || '').replace(/\s*\(Gemini read the pictures\)/g, '').replace(/\s*\(OCR only — Gemini did not check\)/g, '').replace(/^Probably FAKE — /, 'Probably fake: ').replace(/\s*\(from picture reading, please confirm\)/, ' — please confirm').trim(); return x.charAt(0).toUpperCase() + x.slice(1); };
    function readBy(c) {
        const ev = c.ev;
        if (!c.images && !(c.imageLinks || []).length) return 'No picture';
        if (!ev) return 'Not read';
        if (ev.ai) return 'Gemini' + (ev.model && /lite/.test(ev.model) ? ' (lite)' : '') + (ev.looks === 2 ? ' — 2 looks' : '');
        return 'OCR only' + (ev.aiError ? ' (Gemini failed: ' + String(ev.aiError).slice(0, 40) + ')' : aiOn() ? '' : ' (no Gemini key)');
    }
    const numCell = (c, w) => {
        const n = NUMS.get(c.bill);
        if (n && (n.f1 || n.l1 || n.f2 || n.l2)) { const a = n.f1 || (n.l1 ? '…' + n.l1 : ''), b = n.f2 || (n.l2 ? '…' + n.l2 : ''); if (w === 1) return a; return b ? (b === a ? b + ' (same)' : b) : ''; }
        // v13.2: no IB Mgt number -> the customer number Gemini read on a J&T app screenshot
        const pics = ((c.ev && c.ev.appNums) || []).map(localNum).filter((x, i, a) => x && a.indexOf(x) === i);
        if (pics.length) return w === 1 ? pics[0] + ' (from picture)' : pics[1] ? pics[1] + ' (from picture)' : '';
        if (w !== 1) return '';
        if (n) return '(found in IB Mgt, phone field not recognised)';
        return NUMS_ERR ? '(not loaded: ' + NUMS_ERR.slice(0, 60) + ')' : !numsLoaded ? '(numbers not loaded)' : '(not found in IB Mgt list)';
    };
    // calls per registered number: ALWAYS one entry per number (same or different), from the call-log pictures; company-app count is added too
    function perNumberRows(c) {
        const n = NUMS.get(c.bill), ev = c.ev, per = (ev && ev.perNumber) || null, rows = [];
        const talkTxt = t => t > 0 ? 'talked ' + fmtDur(t) : 'not connected';
        const nums = [];
        if (n) { if (n.l1) nums.push({ l: n.l1, f: n.f1 || '…' + n.l1 }); if (n.l2 && n.l2 !== n.l1) nums.push({ l: n.l2, f: n.f2 || '…' + n.l2 }); }
        const same = !!(n && n.l1 && n.l2 && n.l1 === n.l2);
        const seen = ev && (ev.read || ev.ai || ev.items) ? true : false;
        const total = ev ? (ev.callsToday || 0) : 0;
        nums.forEach(x => {
            const q = per && per[x.l];
            let t;
            if (q) t = q.calls + ' call(s) in call log, ' + talkTxt(q.talk);
            else if (nums.length === 1 && seen) t = (total || 0) + ' call(s) in call log' + (total ? ', ' + talkTxt(ev.talkSec || 0) : '');
            else if (seen) t = total && !per ? 'call-log pictures do not show which number (total ' + total + ' call(s))' : '0 call(s) found in call log pictures';
            else t = 'call-log pictures not read';
            rows.push({ l: x.l, f: x.f + (same ? ' (Phone 1 = Phone 2)' : ''), t: t });
        });
        if (per) Object.keys(per).forEach(k => { if (!nums.some(x => x.l === k)) rows.push({ l: k, f: (k.length > 4 ? k : '…' + k) + ' (not a registered number)', t: per[k].calls + ' call(s) in call log, ' + talkTxt(per[k].talk) }); });
        const cc = c.call && c.call.count ? c.call.count : 0;
        return { rows: rows, company: cc };
    }
    const perNumTxt = c => {
        if (c.error || c.noAbn) return '';
        const r = perNumberRows(c);
        const a = r.rows.map(x => x.f + ': ' + x.t);
        if (r.company) a.push('Company app (all numbers): ' + r.company + ' call(s)');
        return a.join(' | ');
    };
    const perNumTxtOld = c => { const per = c.ev && c.ev.perNumber; return per ? Object.entries(per).map(([l, q]) => (l.length > 4 ? l : '…' + l) + ': ' + q.calls + ' call(s), ' + (q.talk > 0 ? 'talked ' + fmtDur(q.talk) : 'not connected')).join(' | ') : ''; };
    function reportRow(c, i) {
        const call = c.call, ev = c.ev;
        const allZero = call && !call.wait && !(call.waits || []).some(x => x > 0);   // answered at once: no ring to show
        const ring = !call || allZero ? '' : call.waits && call.waits.length > 1 ? call.waits.map(x => x + 's').join(' / ') : call.ringRange ? call.ringRange : call.count ? 'max ' + call.wait + 's' : '';
        const logTalk = ev && ev.talkSec > 0 && !ev.old;
        const connected = (call && call.through) ? 'Yes' : logTalk ? 'Yes (call log)' : (call ? 'No' : '');
        const talk = (call && call.talk) ? fmtDur(call.talk) : logTalk ? (ev.durUnknown ? 'connected' : fmtDur(ev.talkSec)) + ' (call log)' : '';
        const notes = (c.flags || []).slice(1).map(f => f.replace(/^⚠\s*/, '')).join('; ');
        const result = c.verdict === 'READING' ? 'READING' : (c.verdict || '');
        return [i + 1, c.bill, c.operator || '', c.reason || '', c.time ? String(c.time).slice(11, 16) : '', result, c.score === '' || c.score == null ? '' : c.score,
            call ? call.count : '', ring, connected, talk, ev && ev.callsToday ? ev.callsToday : '', cleanWhy((c.flags || [])[0]), notes, CHECK_TXT[CHECKS[chkKey(c)]] || '', readBy(c), numCell(c, 1), numCell(c, 2), perNumTxt(c)].concat((() => { const cw = sideWords(c, 'customer'), kw = sideWords(c, 'courier'); return [cw.orig, cw.en || (cw.orig ? noTr() : ''), kw.orig, kw.en || (kw.orig ? noTr() : '')]; })());
    }
    const RANK = { FAKE: 0, MANUAL: 1, READING: 2, OK: 3 };
    const reportCases = () => CASES.slice().sort((a, b) => (RANK[a.verdict] ?? 9) - (RANK[b.verdict] ?? 9) || String(a.operator).localeCompare(String(b.operator)));
    // every picture of the abnormal, one link per column, in the same row as its tracking number
    const maxPics = list => Math.max(1, ...list.map(c => (c.imageLinks || []).length));
    const picHead = n => Array.from({ length: n }, (_, i) => 'Picture ' + (i + 1));
    const picCells = (c, n) => Array.from({ length: n }, (_, i) => (c.imageLinks || [])[i] || '');
    const exportOk = () => !readingNow || confirm('Pictures are still being read. Export now anyway?');
    $('fad-copy').onclick = () => {
        if (!CASES.length) { alert('Run CHECK FAKES first'); return; }
        if (!exportOk()) return;
        const lst = reportCases(), nPic = maxPics(lst);
        const t = [HEAD.concat(picHead(nPic)).join('\t'), ...lst.map((c, i) => reportRow(c, i).concat(picCells(c, nPic)).map(v => String(v == null ? '' : v).replace(/[\t\n]/g, ' ')).join('\t'))].join('\n');
        navigator.clipboard.writeText(t).then(() => alert('✅ Copied! Paste in Excel with Ctrl+V'), () => { console.log(t); alert('Copy blocked — printed in Console'); });
    };
    function loadXLSX() {
        if (window.XLSX && window.XLSX.utils && window.XLSX.__styled) return Promise.resolve(window.XLSX);
        return withTimeout(new Promise((res, rej) => {
            const sc = document.createElement('script');
            sc.src = 'https://cdn.jsdelivr.net/npm/xlsx-js-style@1.2.0/dist/xlsx.bundle.js';
            sc.onload = () => { if (window.XLSX) { window.XLSX.__styled = true; res(window.XLSX); } else rej(new Error('Excel library missing')); };
            sc.onerror = () => rej(new Error('Excel library blocked'));
            document.head.appendChild(sc);
        }), 30000, 'Excel library');
    }
    function downloadCsv(rows, name, head) {
        let csv = '﻿' + (head || HEAD).join(',') + '\n';
        rows.forEach(r => { csv += r.map(v => '"' + String(v == null ? '' : v).replace(/"/g, '""') + '"').join(',') + '\n'; });
        const a = document.createElement('a');
        a.href = URL.createObjectURL(new Blob([csv], { type: 'text/csv;charset=utf-8;' }));
        a.download = name + '.csv';
        document.body.appendChild(a); a.click(); a.remove();
    }
    $('fad-csv').onclick = async () => {
        if (!CASES.length) { alert('Run CHECK FAKES first'); return; }
        if (!exportOk()) return;
        const date = $('fad-date').value || todayStr();
        const list = reportCases();
        const nPic = maxPics(list), fullHead = HEAD.concat(picHead(nPic));
        const rows = list.map((c, i) => reportRow(c, i).concat(picCells(c, nPic)));
        const name = 'Fake_Abnormal_Report_' + date;
        let X;
        try { X = await loadXLSX(); } catch (e) { log('📊 ' + e.message + ' — saved as CSV instead', true); downloadCsv(rows, name, HEAD.concat(picHead(nPic))); return; }
        // colours
        const C = { head: '1F2937', headTxt: 'FFFFFF', line: 'D1D5DB', title: '111827', sub: '6B7280',
            FAKE: ['FDE2E1', 'B42318'], MANUAL: ['FEF3C7', '92400E'], OK: ['DCFCE7', '166534'], READING: ['E5E7EB', '374151'] };
        const border = { top: { style: 'thin', color: { rgb: C.line } }, bottom: { style: 'thin', color: { rgb: C.line } }, left: { style: 'thin', color: { rgb: C.line } }, right: { style: 'thin', color: { rgb: C.line } } };
        const sHead = { font: { bold: true, color: { rgb: C.headTxt }, sz: 11 }, fill: { fgColor: { rgb: C.head } }, alignment: { vertical: 'center', horizontal: 'center', wrapText: true }, border };
        const sCell = { font: { sz: 10 }, alignment: { vertical: 'top', wrapText: true }, border };
        const sRes = r => ({ font: { bold: true, sz: 10, color: { rgb: (C[r] || C.READING)[1] } }, fill: { fgColor: { rgb: (C[r] || C.READING)[0] } }, alignment: { vertical: 'top', horizontal: 'center' }, border });
        const put = (ws, r, c, v, st, link) => { const ref = X.utils.encode_cell({ r, c }); ws[ref] = { v: v, t: typeof v === 'number' ? 'n' : 's', s: st }; if (link) ws[ref].l = { Target: link, Tooltip: 'Open picture' }; };

        // ----- Sheet 1: Summary -----
        const n = v => list.filter(c => c.verdict === v).length;
        const total = list.length, fk = n('FAKE'), mn = n('MANUAL') + n('READING'), ok = n('OK');
        const sum = {};
        put(sum, 0, 0, 'Fake Abnormal Audit Report', { font: { bold: true, sz: 16, color: { rgb: C.title } } });
        put(sum, 1, 0, 'Audit date: ' + date + '    ·    Generated: ' + new Date().toLocaleString() + '    ·    100 = OK, 0 = FAKE, MANUAL = check by hand', { font: { sz: 10, color: { rgb: C.sub } } });
        ['Shipments', 'FAKE', 'MANUAL', 'OK', 'Fake %'].forEach((h, k) => put(sum, 3, k, h, sHead));
        const kpi = [total, fk, mn, ok, total ? Math.round(fk / total * 100) + '%' : '0%'];
        kpi.forEach((v, k) => put(sum, 4, k, v, k === 1 ? Object.assign(sRes('FAKE'), { font: { bold: true, sz: 14, color: { rgb: C.FAKE[1] } }, alignment: { horizontal: 'center' } })
            : k === 2 ? Object.assign(sRes('MANUAL'), { font: { bold: true, sz: 14, color: { rgb: C.MANUAL[1] } }, alignment: { horizontal: 'center' } })
            : k === 3 ? Object.assign(sRes('OK'), { font: { bold: true, sz: 14, color: { rgb: C.OK[1] } }, alignment: { horizontal: 'center' } })
            : { font: { bold: true, sz: 14 }, alignment: { horizontal: 'center' }, border }));
        put(sum, 6, 0, 'Courier summary (most fake first)', { font: { bold: true, sz: 12, color: { rgb: C.title } } });
        ['Courier', 'Cases', 'FAKE', 'MANUAL', 'OK', 'Fake %'].forEach((h, k) => put(sum, 7, k, h, sHead));
        const per = {};
        list.forEach(c => { if (c.error) return; const k = c.operator || '(unknown)'; const p = per[k] || (per[k] = { n: 0, FAKE: 0, MANUAL: 0, OK: 0 }); p.n++; p[c.verdict === 'OK' ? 'OK' : c.verdict === 'FAKE' ? 'FAKE' : 'MANUAL']++; });
        const cr = Object.entries(per).sort((a, b) => b[1].FAKE / b[1].n - a[1].FAKE / a[1].n || b[1].FAKE - a[1].FAKE);
        cr.forEach(([k, p], i) => {
            const r = 8 + i;
            put(sum, r, 0, k, sCell); put(sum, r, 1, p.n, Object.assign({}, sCell, { alignment: { horizontal: 'center' } }));
            put(sum, r, 2, p.FAKE, p.FAKE ? sRes('FAKE') : Object.assign({}, sCell, { alignment: { horizontal: 'center' } }));
            put(sum, r, 3, p.MANUAL, p.MANUAL ? sRes('MANUAL') : Object.assign({}, sCell, { alignment: { horizontal: 'center' } }));
            put(sum, r, 4, p.OK, Object.assign({}, sCell, { alignment: { horizontal: 'center' } }));
            put(sum, r, 5, Math.round(p.FAKE / p.n * 100) + '%', Object.assign({}, sCell, { alignment: { horizontal: 'center' }, font: { bold: p.FAKE > 0, sz: 10, color: { rgb: p.FAKE ? C.FAKE[1] : '111827' } } }));
        });
        sum['!ref'] = X.utils.encode_range({ s: { r: 0, c: 0 }, e: { r: Math.max(8, 8 + cr.length), c: 5 } });
        sum['!cols'] = [{ wch: 38 }, { wch: 10 }, { wch: 10 }, { wch: 10 }, { wch: 10 }, { wch: 10 }];
        sum['!merges'] = [{ s: { r: 0, c: 0 }, e: { r: 0, c: 5 } }, { s: { r: 1, c: 0 }, e: { r: 1, c: 5 } }];

        // ----- Sheet 2: Details -----
        const det = {};
        fullHead.forEach((h, k) => put(det, 0, k, h, sHead));
        rows.forEach((row, i) => {
            const c = list[i], r = i + 1;
            row.forEach((v, k) => {
                if (k === 5) return put(det, r, k, v, sRes(v));
                const P0 = HEAD.length;
                if (k >= P0) return v ? put(det, r, k, 'Open picture ' + (k - P0 + 1), Object.assign({}, sCell, { font: { sz: 10, color: { rgb: '1D4ED8' }, underline: true } }), v) : put(det, r, k, k === P0 ? 'No picture' : '', Object.assign({}, sCell, { font: { sz: 10, color: { rgb: C.sub } } }));
                const center = [0, 4, 6, 7, 9, 11].includes(k);
                put(det, r, k, v === '' || v == null ? '' : v, center ? Object.assign({}, sCell, { alignment: { vertical: 'top', horizontal: 'center' } }) : sCell);
            });
        });
        det['!ref'] = X.utils.encode_range({ s: { r: 0, c: 0 }, e: { r: rows.length, c: fullHead.length - 1 } });
        det['!cols'] = [4, 18, 26, 26, 9, 10, 7, 9, 16, 13, 13, 11, 60, 40, 17, 22, 12, 12, 34, 40, 40, 40, 40].concat(Array(nPic).fill(14)).map(w => ({ wch: w }));
        det['!rows'] = [{ hpt: 32 }];
        det['!autofilter'] = { ref: X.utils.encode_range({ s: { r: 0, c: 0 }, e: { r: rows.length, c: fullHead.length - 1 } }) };

        const wb = X.utils.book_new();
        X.utils.book_append_sheet(wb, sum, 'Summary');
        X.utils.book_append_sheet(wb, det, 'Details');
        X.writeFile(wb, name + '.xlsx');
        log('📊 Report saved: ' + name + '.xlsx (Summary + Details)');
    };

    // token on open
    (async () => {
        const dummy = 'JTE000000000000';
        if (!PROBE_BILL) PROBE_BILL = dummy;
        const c = await autoFindToken(PROBE_BILL, null, true);
        if (PROBE_BILL === dummy) PROBE_BILL = null;
        if (c) setTokenUI('ok', '🟢 Token found (' + c.src + ') ' + clock());
        else setTokenUI('warn', '🟡 No token yet — do one Inquire on the page');
    })();
})();
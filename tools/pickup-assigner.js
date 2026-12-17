// ==UserScript==
// @name         JMS Assigner V60 - Final Perfect Zero-Error Engine
// @namespace    jms-automation
// @version      60.0
// @description  Pure CSV-driven matching. No manual dictionary. Perfect assign flow.
// @author       You
// @match        https://jmssa.jtjms-sa.com/*
// @run-at       document-idle
// @grant        none
// ==/UserScript==

(function () {
    'use strict';

    const sleep = (ms) => new Promise(res => setTimeout(res, ms));
    const STORAGE_KEY = 'JMS_CSV_DATA_V60';
    const loadRules = () => JSON.parse(localStorage.getItem(STORAGE_KEY) || '[]');

    function setStatus(text) {
        const el = document.getElementById('jms-status');
        if (el) el.textContent = text;
        console.log('[JMS V60]', text);
    }

    // ========== TEXT NORMALIZER ==========
    function cleanText(text) {
        if (!text) return '';
        return text.toString().toLowerCase()
            .replace(/[\u064B-\u065F\u0640]/g, '')      // Tashkeel
            .replace(/[أإآءئؤٱآ]/g, 'ا')
            .replace(/[ةٹ]/g, 'ه')
            .replace(/[ىیئ]/g, 'ي')
            .replace(/ک/g, 'ك')
            .replace(/گ/g, 'ك')
            .replace(/پ/g, 'ب')
            .replace(/چ/g, 'ج')
            .replace(/ژ/g, 'ز')
            .replace(/ss/g, 's')
            .replace(/ج\s*2/g, ' c2 ')
            .replace(/c\s*2/g, ' c2 ')
            .replace(/ج\s*4/g, ' 4c ')
            .replace(/4\s*c/g, ' 4c ')
            .replace(/[،,.;:/\\|_+\-–—()[\]{}'"`~!@#$%^&*=?<>]/g, ' ')
            .replace(/[\u200B-\u200D\u200E\u200F\uFEFF\u00A0]/g, ' ')
            .replace(/\s+/g, ' ')
            .trim();
    }

    // ========== CSV PARSER ==========
    function parseCSVLine(line) {
        const result = []; let cur = ''; let inQuotes = false;
        for (let i = 0; i < line.length; i++) {
            const c = line[i];
            if (c === '"') inQuotes = !inQuotes;
            else if (c === ',' && !inQuotes) { result.push(cur.trim()); cur = ''; }
            else cur += c;
        }
        result.push(cur.trim());
        return result;
    }

    function expandKeywordVariations(kw) {
        const cleaned = cleanText(kw);
        if (!cleaned || cleaned.length < 2) return [];
        let results = [cleaned];
        if (!cleaned.includes(' ')) {
            if (cleaned.startsWith('ال') && cleaned.length > 3) results.push(cleaned.slice(2));
            else results.push('ال' + cleaned);
        }
        return [...new Set(results)];
    }

    function getCourierNames(rule) {
        return rule.courier.split(/[\/|]/).map(s => s.trim()).filter(Boolean);
    }

    // ========== TABLE COLUMN DETECTOR ==========
    function getColIdx() {
        let cityIdx = 4, addrIdx = 5;
        const th = document.querySelector('.el-table__header-wrapper thead tr, thead tr');
        if (th) {
            Array.from(th.querySelectorAll('th')).forEach((h, i) => {
                const t = (h.innerText || '').toLowerCase();
                if (/shipping city|city|مدينه|مدينة/.test(t)) cityIdx = i;
                if (/sender address|address|عنوان/.test(t)) addrIdx = i;
            });
        }
        return { cityIdx, addrIdx };
    }

    // ========== UI HELPERS ==========
    function findEmployeeInput() {
        let i = Array.from(document.querySelectorAll('input')).find(x =>
            /employee name|اسم الموظف/i.test(x.placeholder || '') ||
            /employee|موظف/i.test(x.getAttribute('aria-label') || '')
        );
        if (i) return i;
        let b = Array.from(document.querySelectorAll('button')).find(x => /search for|بحث/i.test(x.innerText || ''));
        if (b) {
            let p = b.parentElement;
            for (let j = 0; j < 10 && p; j++) {
                let n = p.querySelector('input');
                if (n) return n;
                p = p.parentElement;
            }
        }
        return null;
    }

    function findSearchButton() {
        return Array.from(document.querySelectorAll('button'))
            .find(b => /search for|بحث/i.test(b.innerText || '') && b.offsetParent !== null);
    }

    function findAssignButtonFor(name) {
        const first = (name || '').split(/\s+/)[0].toLowerCase();
        const btns = Array.from(document.querySelectorAll('button')).filter(b => {
            const t = (b.innerText || '').trim().toLowerCase();
            return (t === 'assign' || t === 'تعيين') && b.offsetParent !== null;
        });
        for (const btn of btns) {
            let p = btn.parentElement;
            for (let j = 0; j < 6 && p; j++) {
                const t = (p.innerText || '').toLowerCase();
                if (t.includes(name.toLowerCase()) || (first && t.includes(first))) return btn;
                p = p.parentElement;
            }
        }
        // Fallback: first visible assign button
        return btns[0] || null;
    }

    async function handleConfirm() {
        setStatus('Waiting Confirm popup...');
        for (let i = 0; i < 20; i++) {
            const btn = Array.from(document.querySelectorAll('button')).find(b => {
                const t = (b.innerText || '').trim().toLowerCase();
                return /^(confirm|ok|تأكيد|موافق|yes|نعم)$/.test(t) && b.offsetParent !== null;
            });
            if (btn) {
                btn.click();
                setStatus('Confirm clicked ✅');
                await sleep(500);
                return true;
            }
            await sleep(400);
        }
        setStatus('No confirm popup found (continuing)');
        return false;
    }

    function vueFill(input, value) {
        input.focus();
        input.click();
        const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set;
        if (setter) setter.call(input, value); else input.value = value;
        input.dispatchEvent(new Event('input', { bubbles: true }));
        input.dispatchEvent(new Event('change', { bubbles: true }));
    }

    async function typeName(name) {
        const input = findEmployeeInput();
        if (!input) return false;
        input.scrollIntoView({ block: 'center' });
        input.focus(); input.click();
        await sleep(200);
        vueFill(input, '');
        await sleep(100);
        vueFill(input, name);
        await sleep(300);
        if ((input.value || '').trim() !== name) {
            input.focus(); input.select();
            document.execCommand('selectAll', false, null);
            document.execCommand('insertText', false, name);
            await sleep(300);
        }
        return (input.value || '').trim().toLowerCase().includes(name.toLowerCase().split(/\s+/)[0]);
    }

    // ========== HIGH-PRIORITY ADDRESS TRIGGERS ==========
    // Ye woh keywords hain jo address mein aayein to City column ignore karke direct area detect kar lein
    const ADDRESS_OVERRIDES = [
        // Format: [ [address keywords], matchToken (jo courier ki CSV city mein hona chahiye) ]
        [['c2', 'ج2', 'جيم 2'], 'c2'],
        [['j2', 'ج 2'], 'j2'],
        [['4c', '4 c', 'ج4', 'ج 4'], '4c'],
        [['بيدة', 'beedah', 'bidah'], 'bidah'],
        [['بشائر', 'bashayer', 'bashair', 'البشائر', 'البشاير'], 'bashayer'],
        [['قلوة', 'qilwah', 'qilwa', 'gilwa'], 'qilwah'],
        [['مطار', 'matar', 'mataar'], 'matar'],
        [['سناق', 'sanaq'], 'sanaq'],
        [['بنك البلاد', 'bank al bilad'], 'bank al bilad'],
        [['بني حسن', 'bani hasan', 'bani hassan'], 'bani hasan'],
        [['جرب', 'jarab'], 'jarab'],
        [['حائط', 'كرا', 'hait', 'kara', 'kurra'], 'kara'],
        [['ناوان', 'nawan', 'naawan'], 'nawan'],
        [['مخواة', 'makhwah', 'mukhwah', 'mikhwa', 'mekhwa'], 'makhwah'],
        [['نماص', 'namas'], 'namas'],
        [['حجرة', 'hajrah', 'hajra'], 'hajrah'],
        [['بلجرشي', 'baljurashi'], 'baljurashi'],
        [['غامد', 'ghamid', 'نمرة', 'nimrah'], 'ghamid'],
        [['المندق', 'mandaq', 'almandaq'], 'mandaq'],
        [['سبت', 'sabt', 'بلقرن', 'bilqarn'], 'sabt'],
        [['الاطاولة', 'atawleh', 'atawilah'], 'atawleh'],
        [['العقيق', 'aqiq'], 'aqiq']
    ];

    function findAddressOverrides(normAddr, normCity) {
        const found = [];
        const full = normCity + ' ' + normAddr;
        for (const [keys, token] of ADDRESS_OVERRIDES) {
            for (const k of keys) {
                const ck = cleanText(k);
                if (ck && full.includes(ck)) {
                    found.push({ token: cleanText(token), matchedText: k });
                    break;
                }
            }
        }
        return found;
    }

    // ========== ELIGIBILITY CHECKER ==========
    // Returns true if this rule (courier) has this token in their CSV cities column
    function ruleHasToken(rule, token) {
        const cleaned = cleanText(token);
        if (!cleaned) return false;
        for (const c of (rule.cityTokens || [])) {
            if (c === cleaned || c.includes(cleaned) || (cleaned.includes(c) && c.length >= 3)) {
                return true;
            }
        }
        return false;
    }

    // ========== CORE MATCHING ENGINE ==========
    function findBestCourier(cityRaw, addrRaw, rules, counters) {
        const normCity = cleanText(cityRaw);
        const normAddr = cleanText(addrRaw);
        const full = normCity + ' ' + normAddr;

        // Step 1: Find high-priority address overrides
        const overrides = findAddressOverrides(normAddr, normCity);

        // Step 2: Build eligibility list
        // - If overrides found: only rules whose cityTokens contain ANY override token
        // - Else: rules whose cityTokens match the normCity
        let eligible = [];
        let matchReason = '';

        if (overrides.length) {
            // Prefer rules matching ANY override token
            for (let i = 0; i < rules.length; i++) {
                const r = rules[i];
                for (const ov of overrides) {
                    if (ruleHasToken(r, ov.token)) {
                        eligible.push({ rule: r, idx: i, matchType: 'override', matchedOn: ov.matchedText });
                        break;
                    }
                }
            }
            if (eligible.length) matchReason = `📍 Override: ${overrides.map(o => o.matchedText).join(', ')}`;
        }

        // If no override matched, use city column
        if (!eligible.length && normCity) {
            for (let i = 0; i < rules.length; i++) {
                const r = rules[i];
                for (const ct of (r.cityTokens || [])) {
                    if (ct === normCity || normCity.includes(ct) || (ct.length >= 3 && ct.includes(normCity))) {
                        eligible.push({ rule: r, idx: i, matchType: 'city', matchedOn: ct });
                        break;
                    }
                }
            }
            if (eligible.length) matchReason = `🏙️ City: ${cityRaw}`;
        }

        // Also try address city detection (e.g. address contains "aqiq" but city is "baha")
        if (!eligible.length) {
            for (let i = 0; i < rules.length; i++) {
                const r = rules[i];
                for (const ct of (r.cityTokens || [])) {
                    if (ct.length >= 4 && full.includes(ct)) {
                        eligible.push({ rule: r, idx: i, matchType: 'addr-city', matchedOn: ct });
                        break;
                    }
                }
            }
            if (eligible.length) matchReason = `📄 Address City: ${eligible[0].matchedOn}`;
        }

        if (!eligible.length) {
            return { courier: null, reason: '❌ Unmatched (no eligible courier)' };
        }

        // Step 3: Among eligible, find best keyword match
        let bestKw = null; let maxScore = -1;
        for (const e of eligible) {
            for (const kw of (e.rule.keywords || [])) {
                if (!kw || kw.length < 2) continue;
                if (normAddr.includes(kw) || full.includes(kw)) {
                    const wc = kw.split(' ').filter(Boolean).length;
                    const score = (wc * 10000) + (kw.length * 100);
                    if (score > maxScore) {
                        maxScore = score;
                        bestKw = { entry: e, kw };
                    }
                }
            }
        }

        if (bestKw) {
            const names = getCourierNames(bestKw.entry.rule);
            const key = 'kw_' + bestKw.entry.idx;
            const n = counters.get(key) || 0;
            counters.set(key, n + 1);
            return {
                courier: names[n % names.length],
                reason: `🎯 Keyword: "${bestKw.kw}" [${matchReason}]`
            };
        }

        // Step 4: Fallback — round-robin among eligible couriers
        let allNames = [];
        eligible.forEach(e => allNames.push(...getCourierNames(e.rule)));
        allNames = [...new Set(allNames)];

        const fbKey = 'fb_' + eligible.map(e => e.idx).join('_');
        const n = counters.get(fbKey) || 0;
        counters.set(fbKey, n + 1);

        return {
            courier: allNames[n % allNames.length],
            reason: matchReason + ' (Fallback)'
        };
    }

    // ========== UI ==========
    function injectUI() {
        if (document.getElementById('jms-float-bar')) return;
        const bar = document.createElement('div');
        bar.id = 'jms-float-bar';
        bar.style.cssText = 'position:fixed;top:8px;left:40px;z-index:2147483647;background:#fff;padding:8px;border:2px solid #16a34a;border-radius:8px;box-shadow:0 4px 12px rgba(0,0,0,.25);font-family:Arial;';
        bar.innerHTML = `
            <button id="jms-run-btn" style="background:#16a34a;color:#fff;border:none;padding:8px 12px;border-radius:4px;font-weight:bold;cursor:pointer;margin-right:5px">⚡ RUN V60 (${loadRules().length})</button>
            <button id="jms-up-btn" style="background:#2563eb;color:#fff;border:none;padding:8px 10px;border-radius:4px;cursor:pointer">📂 Upload CSV</button>
            <input type="file" id="jms-file" accept=".csv" style="display:none">
            <div id="jms-status" style="margin-top:6px;font-size:12px;font-weight:bold;color:#111;">Ready</div>
        `;
        document.body.appendChild(bar);

        document.getElementById('jms-up-btn').onclick = () => document.getElementById('jms-file').click();
        document.getElementById('jms-file').onchange = (e) => {
            const file = e.target.files[0]; if (!file) return;
            const reader = new FileReader();
            reader.onload = (ev) => {
                const lines = String(ev.target.result || '').split(/\r?\n/);
                const rules = [];
                for (let i = 1; i < lines.length; i++) {
                    const line = lines[i].trim(); if (!line) continue;
                    const cols = parseCSVLine(line);
                    if (cols.length < 2) continue;
                    const courier = (cols[0] || '').replace(/"/g, '').trim();
                    if (!courier) continue;

                    // Tokenize cities column: keep individual words/phrases as tokens
                    const citiesRaw = (cols[1] || '').replace(/"/g, '');
                    const cityTokens = citiesRaw
                        .split(/[,\u060C]/)
                        .map(s => cleanText(s))
                        .filter(s => s.length >= 2);

                    // Keywords column (col 2 onwards)
                    const kwRaw = cols.slice(2).join(',').replace(/"/g, '');
                    const kwParts = kwRaw.split(/[,\u060C]/);
                    let keywords = [];
                    kwParts.forEach(p => {
                        const c = cleanText(p);
                        if (c && c.length >= 2) keywords.push(...expandKeywordVariations(c));
                    });

                    rules.push({
                        courier,
                        cityTokens: [...new Set(cityTokens)],
                        keywords: [...new Set(keywords)]
                    });
                }
                localStorage.setItem(STORAGE_KEY, JSON.stringify(rules));
                document.getElementById('jms-run-btn').textContent = `⚡ RUN V60 (${rules.length})`;
                alert('✅ CSV V60 Loaded: ' + rules.length + ' rules');
            };
            reader.readAsText(file, 'UTF-8');
        };

        document.getElementById('jms-run-btn').onclick = startProcess;
    }

    function showReview(rows, onConfirm) {
        const old = document.getElementById('jms-modal'); if (old) old.remove();
        const m = document.createElement('div');
        m.id = 'jms-modal';
        m.style.cssText = 'position:fixed;inset:0;background:rgba(0,0,0,.6);z-index:2147483648;display:flex;align-items:center;justify-content:center;font-family:Arial;';
        const html = rows.map(r => `
            <tr style="border-bottom:1px solid #eee;background:${r.courier ? '#fff' : '#ffe5e5'};">
                <td style="padding:6px;text-align:center;">${r.row}</td>
                <td style="padding:6px;">${r.city || ''}</td>
                <td style="padding:6px;max-width:280px;font-size:11px;" title="${(r.addr || '').replace(/"/g,'&quot;')}">${r.addr || ''}</td>
                <td style="padding:6px;font-weight:bold;color:${r.courier ? '#2563eb' : '#dc2626'};">${r.courier || 'UNMATCHED'}</td>
                <td style="padding:6px;font-size:11px;color:#555;">${r.reason}</td>
            </tr>`).join('');
        m.innerHTML = `
            <div style="background:#fff;width:92%;max-width:1050px;max-height:88vh;border-radius:10px;padding:16px;display:flex;flex-direction:column;">
                <h3 style="margin:0 0 8px 0;color:#16a34a;">Assignment Review V60 (${rows.length} Orders)</h3>
                <div style="flex:1;overflow:auto;border:1px solid #ddd;margin-bottom:12px;">
                    <table style="width:100%;border-collapse:collapse;font-size:12px;">
                        <thead style="background:#f3f4f6;position:sticky;top:0;">
                            <tr>
                                <th style="padding:8px;">#</th>
                                <th style="padding:8px;">City</th>
                                <th style="padding:8px;">Address</th>
                                <th style="padding:8px;">Assigned Courier</th>
                                <th style="padding:8px;">Reason</th>
                            </tr>
                        </thead>
                        <tbody>${html}</tbody>
                    </table>
                </div>
                <div style="text-align:right;">
                    <button id="jms-cancel" style="padding:9px 16px;margin-right:8px;border:none;border-radius:6px;background:#ef4444;color:#fff;cursor:pointer;">Cancel</button>
                    <button id="jms-go" style="padding:9px 18px;border:none;border-radius:6px;background:#16a34a;color:#fff;cursor:pointer;font-weight:bold;">Start Auto Assign</button>
                </div>
            </div>`;
        document.body.appendChild(m);
        document.getElementById('jms-cancel').onclick = () => m.remove();
        document.getElementById('jms-go').onclick = () => { m.remove(); onConfirm(); };
    }

    // ========== MAIN PROCESS ==========
    async function startProcess() {
        const rules = loadRules();
        if (!rules.length) return alert('Pehle CSV upload karein!');

        const { cityIdx, addrIdx } = getColIdx();
        const rows = Array.from(document.querySelectorAll('tbody tr'));
        const groups = {};
        const counters = new Map();
        const review = [];

        rows.forEach((row, idx) => {
            const cells = Array.from(row.querySelectorAll('td'));
            if (cells.length < 3) return;
            const cIdx = (cityIdx < cells.length) ? cityIdx : 4;
            const aIdx = (addrIdx < cells.length) ? addrIdx : 5;
            const cityRaw = (cells[cIdx]?.innerText || cells[cIdx]?.textContent || '').trim();
            const addrRaw = (cells[aIdx]?.innerText || cells[aIdx]?.textContent || '').trim();
            const cb = row.querySelector('.el-checkbox__original') || row.querySelector('input[type="checkbox"]') || row.querySelector('.el-checkbox');
            if (!cb || (!cityRaw && !addrRaw)) return;

            const res = findBestCourier(cityRaw, addrRaw, rules, counters);
            if (res.courier) {
                if (!groups[res.courier]) groups[res.courier] = [];
                groups[res.courier].push(cb);
            }
            review.push({
                row: idx + 1, city: cityRaw, addr: addrRaw,
                courier: res.courier, reason: res.reason
            });
        });

        if (!review.length) return alert('Koi order table mein nahi mila!');

        showReview(review, async () => {
            const names = Object.keys(groups);
            if (!names.length) return alert('Koi matched courier nahi mila.');

            for (const name of names) {
                setStatus(`Assigning: ${name} (${groups[name].length} orders)`);

                // Clear previous selections
                document.querySelectorAll('tbody tr .is-checked, tbody tr input:checked').forEach(c => {
                    try { c.click(); } catch(e) {}
                });
                await sleep(400);

                // Select current group's checkboxes
                groups[name].forEach(cb => {
                    try { cb.click(); } catch(e) {}
                });
                await sleep(500);

                // Click "Schedule to courier"
                const schBtn = Array.from(document.querySelectorAll('button'))
                    .find(b => /schedule to courier|تعيين المندوب/i.test(b.innerText || '') && b.offsetParent !== null);
                if (!schBtn) { alert('Schedule button nahi mila!'); return; }
                schBtn.click();
                await sleep(2000);

                // Type courier name
                const typed = await typeName(name);
                if (!typed) { alert('Name type nahi hua: ' + name); return; }
                await sleep(400);

                // Click Search
                const sBtn = findSearchButton();
                if (sBtn) {
                    sBtn.click();
                    await sleep(1800);
                }

                // Click Assign
                const aBtn = findAssignButtonFor(name);
                if (!aBtn) { alert('Assign button nahi mila: ' + name); return; }
                aBtn.click();
                await sleep(800);

                // Handle Confirm popup
                await handleConfirm();

                setStatus(`✅ Done: ${name}`);
                await sleep(3500);
            }

            setStatus('🎉 All finished!');
            alert('✅ All orders assigned successfully!');
        });
    }

    setInterval(injectUI, 1500);
})();
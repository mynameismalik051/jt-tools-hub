(function () {
  'use strict';

  // ============================================================
  // J&T PICKUP ABNORMAL REPORT (v2)
  // Har pickup ke abnormal reasons ki ginti + last status + update time
  // ============================================================

  const API_URL = 'https://gw.jtjms-sa.com/operatingplatform/abnormalPieceScanList/pageList';
  const LS_BILLS = 'JT_PICKUP_ABN_SAVED_BILLS';
  const CONCURRENCY = 4;

  const old = document.getElementById('jt-pickup-abn-panel');
  if (old) old.remove();

  // ---------- Token finder ----------
  function getCandidateTokens() {
    const HEX32 = /\b[a-f0-9]{32}\b/gi;
    const out = [];
    const scan = (text, key, score) => {
      if (!text || typeof text !== 'string') return;
      (text.match(HEX32) || []).forEach(m => out.push({ token: m, key, score }));
    };
    document.cookie.split(';').forEach(c => {
      const i = c.indexOf('=');
      if (i < 1) return;
      const k = c.slice(0, i).trim();
      scan(c.slice(i + 1), 'cookie:' + k, /token|auth/i.test(k) ? 90 : 50);
    });
    [['localStorage', localStorage], ['sessionStorage', sessionStorage]].forEach(([name, store]) => {
      for (let i = 0; i < store.length; i++) {
        const key = store.key(i);
        const val = store.getItem(key);
        if (!val) continue;
        let score = 40;
        if (/authtoken|admin-token|jwt_token/i.test(key)) score = 100;
        else if (/token|auth/i.test(key)) score = 80;
        else if (/user|login/i.test(key)) score = 60;
        scan(val, name + ':' + key, score);
      }
    });
    const uniq = new Map();
    out.sort((a, b) => b.score - a.score).forEach(c => { if (!uniq.has(c.token)) uniq.set(c.token, c); });
    return Array.from(uniq.values());
  }

  let tokenList = getCandidateTokens();
  let activeToken = tokenList.length ? tokenList[0].token : null;

  // ---------- Helpers ----------
  const esc = v => String(v ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  const pick = (r, keys) => { for (const k of keys) if (r[k]) return r[k]; return ''; };
  const getTime = r => String(pick(r, ['scanTime', 'scanDate', 'scanTimeStr', 'createTime', 'uploadTime']));
  const getReason = r => String(pick(r, ['abnormalPieceName', 'abnormalTypeName', 'abnormalName']) || 'Unknown');
  const getOutlet = r => String(pick(r, ['scanNetworkName', 'networkName', 'scanNetwork']));
  const getOperator = r => String(pick(r, ['scanByName', 'operatorName', 'scanUserName', 'scanByCode']));
  const pad = n => String(n).padStart(2, '0');
  function nowStr() {
    const d = new Date();
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  }
  function classify(name) {
    const s = String(name || '').toLowerCase();
    if (s.includes('no answer') || s.includes('not answer') || s.includes('unanswered')) return 'No Answer';
    if (s.includes('reschedule') || s.includes('re-schedule')) return 'Reschedule';
    if (s.includes('cancel')) return 'Cancel';
    return 'Other';
  }
  const fmtMap = o => Object.entries(o).sort((a, b) => b[1] - a[1]).map(([k, v]) => `${k} (${v})`).join(', ') || '-';

  // ---------- UI ----------
  const panel = document.createElement('div');
  panel.id = 'jt-pickup-abn-panel';
  panel.style.cssText = `
    position:fixed; top:16px; right:16px; z-index:999999; width:860px; max-width:calc(100vw - 32px);
    max-height:calc(100vh - 32px); overflow:auto; background:#ffffff; color:#1f2937;
    border-radius:14px; box-shadow:0 20px 50px rgba(15,23,42,.35); border:1px solid #e5e7eb;
    font-family:'Segoe UI',Tahoma,Arial,sans-serif; font-size:13px;`;
  panel.innerHTML = `
    <div style="background:linear-gradient(135deg,#1e3a8a,#2563eb); color:#fff; padding:14px 18px; border-radius:14px 14px 0 0; display:flex; justify-content:space-between; align-items:center;">
      <div>
        <div style="font-size:16px; font-weight:700;">Pickup Abnormal Report</div>
        <div style="font-size:11px; opacity:.85; margin-top:2px;">No Answer · Reschedule · Cancel · Other reasons · Last status</div>
      </div>
      <div style="display:flex; align-items:center; gap:14px;">
        <div id="pa-updated" style="font-size:11px; opacity:.9; text-align:right;">Last updated: --</div>
        <button id="pa-close" style="background:rgba(255,255,255,.18); border:none; color:#fff; width:28px; height:28px; border-radius:50%; cursor:pointer; font-size:14px;">✕</button>
      </div>
    </div>

    <div style="padding:16px 18px;">
      <div style="display:flex; gap:14px; align-items:stretch;">
        <div style="flex:1;">
          <label style="font-weight:600; color:#374151; display:block; margin-bottom:6px;">Tracking Numbers <span style="font-weight:400; color:#6b7280;">(ek line mein ek)</span></label>
          <textarea id="pa-input" style="width:100%; height:96px; box-sizing:border-box; border:1px solid #d1d5db; border-radius:8px; padding:8px; font-family:Consolas,monospace; font-size:12px; resize:vertical; color:#111827; background:#f9fafb;"></textarea>
        </div>
        <div style="width:190px; display:flex; flex-direction:column; gap:8px; justify-content:flex-end;">
          <button id="pa-start" style="background:#2563eb; color:#fff; border:none; padding:11px; border-radius:8px; font-weight:700; cursor:pointer;">▶ Generate Report</button>
          <div style="display:flex; gap:8px;">
            <button id="pa-excel" disabled style="flex:1; background:#16a34a; color:#fff; border:none; padding:9px; border-radius:8px; font-weight:600; cursor:pointer; opacity:.4;">Excel</button>
            <button id="pa-copy" disabled style="flex:1; background:#0f766e; color:#fff; border:none; padding:9px; border-radius:8px; font-weight:600; cursor:pointer; opacity:.4;">Copy</button>
          </div>
        </div>
      </div>

      <div id="pa-progress" style="margin-top:14px; display:none;">
        <div style="display:flex; justify-content:space-between; margin-bottom:5px; font-weight:600; color:#374151;">
          <span id="pa-status">Starting...</span><span id="pa-pct">0%</span>
        </div>
        <div style="height:10px; background:#e5e7eb; border-radius:6px; overflow:hidden;">
          <div id="pa-bar" style="height:100%; width:0%; background:linear-gradient(90deg,#3b82f6,#22c55e); transition:width .25s;"></div>
        </div>
        <div id="pa-current" style="margin-top:5px; font-size:11px; color:#6b7280; font-family:Consolas,monospace;"></div>
      </div>

      <div id="pa-cards" style="display:none; margin-top:14px; gap:10px; grid-template-columns:repeat(5,1fr);"></div>

      <div id="pa-filters" style="display:none; margin-top:14px; padding:12px; background:#f8fafc; border:1px solid #e5e7eb; border-radius:10px;"></div>

      <div id="pa-tablewrap" style="display:none; margin-top:14px; border:1px solid #e5e7eb; border-radius:10px; overflow:auto; max-height:340px;"></div>
      <div id="pa-msg" style="margin-top:10px; font-size:12px; color:#b91c1c;"></div>
    </div>`;
  document.body.appendChild(panel);
  const $ = id => panel.querySelector('#' + id);

  try {
    const saved = localStorage.getItem(LS_BILLS);
    if (saved) $('pa-input').value = saved;
    $('pa-input').addEventListener('input', () => localStorage.setItem(LS_BILLS, $('pa-input').value));
  } catch (e) {}

  let cancelled = false;
  $('pa-close').onclick = () => { cancelled = true; panel.remove(); };

  // ---------- API ----------
  async function fetchAbnormal(tn, token) {
    const res = await fetch(API_URL, {
      method: 'POST',
      headers: {
        'accept': 'application/json, text/plain, */*',
        'content-type': 'application/json;charset=UTF-8',
        'authtoken': token, 'lang': 'en_US', 'langtype': 'EN'
      },
      credentials: 'omit',
      body: JSON.stringify({ current: 1, size: 100, waybillId: tn, countryId: '1' })
    });
    if (res.status === 401) throw new Error('UNAUTHORIZED');
    if (!res.ok) throw new Error('HTTP_' + res.status);
    const d = await res.json();
    if (d.code === 401) throw new Error('UNAUTHORIZED');
    return d;
  }

  async function fetchWithFallback(tn) {
    try { return await fetchAbnormal(tn, activeToken); }
    catch (err) {
      if (err.message === 'UNAUTHORIZED') {
        for (const t of tokenList) {
          if (t.token === activeToken) continue;
          try { const d = await fetchAbnormal(tn, t.token); activeToken = t.token; return d; } catch (e) {}
        }
      }
      throw err;
    }
  }

  async function processOne(tn) {
    try {
      const data = await fetchWithFallback(tn);
      const records = (data && data.data && data.data.records) || [];
      const sorted = records.slice().sort((a, b) => getTime(a).localeCompare(getTime(b)));
      const c = { 'No Answer': 0, 'Reschedule': 0, 'Cancel': 0, 'Other': 0 };
      const other = {}, all = {};
      sorted.forEach(r => {
        const reason = getReason(r);
        const cat = classify(reason);
        c[cat]++;
        if (cat === 'Other') other[reason] = (other[reason] || 0) + 1;
        all[reason] = (all[reason] || 0) + 1;
      });
      const last = sorted[sorted.length - 1];
      return {
        tn, error: null, total: records.length,
        noAnswer: c['No Answer'], resch: c['Reschedule'], cancel: c['Cancel'], other: c['Other'],
        otherDetail: fmtMap(other), allDetail: fmtMap(all), reasons: all,
        lastReason: last ? getReason(last) : 'No abnormal records',
        lastCat: last ? classify(getReason(last)) : '-',
        lastTime: last ? getTime(last) : '-',
        lastOutlet: last ? getOutlet(last) : '-',
        lastOperator: last ? getOperator(last) : '-',
        fetchedAt: nowStr()
      };
    } catch (err) {
      if (err.message === 'UNAUTHORIZED') throw err;
      return { tn, error: String(err.message || err), total: 0, noAnswer: 0, resch: 0, cancel: 0, other: 0,
        otherDetail: '-', allDetail: '-', reasons: {}, lastReason: 'ERROR: ' + (err.message || err), lastCat: '-',
        lastTime: '-', lastOutlet: '-', lastOperator: '-', fetchedAt: nowStr() };
    }
  }

  // ---------- Render ----------
  let results = [];
  let reportTime = '';

  const badge = (text, bg, fg) => `<span style="background:${bg}; color:${fg}; padding:2px 8px; border-radius:10px; font-weight:600; font-size:11px; white-space:nowrap;">${esc(text)}</span>`;
  function catBadge(cat, text) {
    const m = { 'No Answer': ['#fef3c7', '#92400e'], 'Reschedule': ['#dbeafe', '#1e40af'], 'Cancel': ['#fee2e2', '#991b1b'], 'Other': ['#ede9fe', '#5b21b6'] };
    const s = m[cat] || ['#f3f4f6', '#374151'];
    return badge(text, s[0], s[1]);
  }
  const numCell = (n, bg, fg) => n > 0
    ? `<span style="display:inline-block; min-width:22px; text-align:center; background:${bg}; color:${fg}; border-radius:6px; font-weight:700; padding:1px 6px;">${n}</span>`
    : `<span style="color:#9ca3af;">0</span>`;

  // ---------- Filters ----------
  const filter = { cats: new Set(), reason: '', mode: 'any', q: '' };
  const CATS = [['No Answer', '#fef3c7', '#92400e'], ['Reschedule', '#dbeafe', '#1e40af'], ['Cancel', '#fee2e2', '#991b1b'], ['Other', '#ede9fe', '#5b21b6']];
  const catCount = (r, c) => c === 'No Answer' ? r.noAnswer : c === 'Reschedule' ? r.resch : c === 'Cancel' ? r.cancel : r.other;

  function getView() {
    const q = filter.q.trim().toLowerCase();
    return results.filter(r => {
      if (q && !r.tn.toLowerCase().includes(q)) return false;
      if (filter.cats.size) {
        const ok = filter.mode === 'last'
          ? filter.cats.has(r.lastCat)
          : Array.from(filter.cats).some(c => catCount(r, c) > 0);
        if (!ok) return false;
      }
      if (filter.reason) {
        const ok = filter.mode === 'last' ? r.lastReason === filter.reason : (r.reasons[filter.reason] || 0) > 0;
        if (!ok) return false;
      }
      return true;
    });
  }

  function refreshView() {
    renderCards();
    renderTable();
    const n = getView().length;
    const el = $('pa-fcount');
    if (el) el.textContent = `Showing ${n} of ${results.length} parcels`;
    panel.querySelectorAll('[data-cat]').forEach(b => {
      const on = filter.cats.has(b.dataset.cat);
      const c = CATS.find(x => x[0] === b.dataset.cat);
      b.style.background = on ? c[2] : c[1];
      b.style.color = on ? '#fff' : c[2];
    });
  }

  function renderFilters() {
    const reasons = new Set();
    results.forEach(r => Object.keys(r.reasons || {}).forEach(k => reasons.add(k)));
    const box = $('pa-filters');
    box.style.display = 'block';
    filter.cats = new Set(); filter.reason = ''; filter.mode = 'any'; filter.q = '';
    const sel = 'border:1px solid #d1d5db; border-radius:6px; padding:5px 8px; font-size:12px; background:#fff; color:#111827;';
    box.innerHTML = `
      <div style="display:flex; flex-wrap:wrap; gap:8px; align-items:center;">
        <span style="font-weight:700; color:#374151;">Filters:</span>
        ${CATS.map(([c, bg, fg]) => {
          const n = results.filter(r => catCount(r, c) > 0).length;
          return `<button data-cat="${c}" style="background:${bg}; color:${fg}; border:none; border-radius:16px; padding:5px 12px; font-weight:600; font-size:12px; cursor:pointer;">${c} <span style="opacity:.75;">(${n})</span></button>`;
        }).join('')}
        <select id="pa-freason" style="${sel} max-width:220px;">
          <option value="">All reasons</option>
          ${Array.from(reasons).sort().map(k => `<option value="${esc(k)}">${esc(k)}</option>`).join('')}
        </select>
        <select id="pa-fmode" style="${sel}">
          <option value="any">Kabhi bhi hua ho</option>
          <option value="last">Sirf Last status</option>
        </select>
        <input id="pa-fq" placeholder="Search tracking no." style="${sel} width:150px;">
        <button id="pa-freset" style="background:#e5e7eb; color:#374151; border:none; border-radius:6px; padding:6px 12px; font-size:12px; font-weight:600; cursor:pointer;">Reset</button>
        <span id="pa-fcount" style="margin-left:auto; color:#6b7280; font-size:12px;"></span>
      </div>`;
    panel.querySelectorAll('[data-cat]').forEach(b => b.onclick = () => {
      const c = b.dataset.cat;
      filter.cats.has(c) ? filter.cats.delete(c) : filter.cats.add(c);
      refreshView();
    });
    $('pa-freason').onchange = e => { filter.reason = e.target.value; refreshView(); };
    $('pa-fmode').onchange = e => { filter.mode = e.target.value; refreshView(); };
    $('pa-fq').oninput = e => { filter.q = e.target.value; refreshView(); };
    $('pa-freset').onclick = () => {
      filter.cats = new Set(); filter.reason = ''; filter.mode = 'any'; filter.q = '';
      $('pa-freason').value = ''; $('pa-fmode').value = 'any'; $('pa-fq').value = '';
      refreshView();
    };
  }

  function renderCards() {
    const results = getView();
    const sum = k => results.reduce((a, r) => a + (r[k] || 0), 0);
    const items = [
      ['Parcels', results.length, '#1e3a8a', '#eff6ff'],
      ['No Answer', sum('noAnswer'), '#92400e', '#fef3c7'],
      ['Reschedule', sum('resch'), '#1e40af', '#dbeafe'],
      ['Cancel', sum('cancel'), '#991b1b', '#fee2e2'],
      ['Other', sum('other'), '#5b21b6', '#ede9fe']
    ];
    const box = $('pa-cards');
    box.style.display = 'grid';
    box.innerHTML = items.map(([l, v, fg, bg]) =>
      `<div style="background:${bg}; border-radius:10px; padding:10px 12px;"><div style="font-size:11px; color:${fg}; opacity:.8;">${l}</div><div style="font-size:22px; font-weight:700; color:${fg};">${v}</div></div>`).join('');
  }

  function renderTable() {
    const results = getView();
    const th = 'padding:8px 10px; text-align:left; background:#f3f4f6; color:#374151; font-size:11px; text-transform:uppercase; letter-spacing:.3px; position:sticky; top:0; white-space:nowrap; border-bottom:1px solid #e5e7eb;';
    const td = 'padding:8px 10px; border-bottom:1px solid #f1f5f9; vertical-align:top;';
    const rows = results.map((r, i) => `
      <tr style="background:${i % 2 ? '#fafafa' : '#fff'};">
        <td style="${td}">${i + 1}</td>
        <td style="${td} font-family:Consolas,monospace; font-weight:600;">${esc(r.tn)}</td>
        <td style="${td} text-align:center;">${r.total}</td>
        <td style="${td} text-align:center;">${numCell(r.noAnswer, '#fef3c7', '#92400e')}</td>
        <td style="${td} text-align:center;">${numCell(r.resch, '#dbeafe', '#1e40af')}</td>
        <td style="${td} text-align:center;">${numCell(r.cancel, '#fee2e2', '#991b1b')}</td>
        <td style="${td}">${r.other ? numCell(r.other, '#ede9fe', '#5b21b6') + ' <span style="color:#6b7280; font-size:11px;">' + esc(r.otherDetail) + '</span>' : '<span style="color:#9ca3af;">0</span>'}</td>
        <td style="${td}">${catBadge(r.lastCat, r.lastReason)}<div style="color:#6b7280; font-size:11px; margin-top:3px;">${esc(r.lastTime)}${r.lastOutlet && r.lastOutlet !== '-' ? ' · ' + esc(r.lastOutlet) : ''}</div></td>
      </tr>`).join('');
    const wrap = $('pa-tablewrap');
    wrap.style.display = 'block';
    wrap.innerHTML = `<table style="border-collapse:collapse; width:100%;"><thead><tr>
      <th style="${th}">#</th><th style="${th}">Tracking No.</th><th style="${th} text-align:center;">Total</th>
      <th style="${th} text-align:center;">No Answer</th><th style="${th} text-align:center;">Reschedule</th>
      <th style="${th} text-align:center;">Cancel</th><th style="${th}">Other</th><th style="${th}">Last Status</th>
    </tr></thead><tbody>${rows}</tbody></table>`;
  }

  // ---------- Main ----------
  async function run() {
    const bills = Array.from(new Set($('pa-input').value.split(/[\n,\s]+/).map(s => s.trim()).filter(Boolean)));
    if (!bills.length) { $('pa-msg').textContent = 'Kam az kam ek tracking number paste karein.'; return; }
    if (!activeToken) {
      activeToken = prompt('Authtoken auto-detect nahi hua. Please paste karein:');
      if (!activeToken) { $('pa-msg').textContent = 'Token zaroori hai.'; return; }
    }

    $('pa-msg').textContent = '';
    const startBtn = $('pa-start');
    startBtn.disabled = true; startBtn.style.opacity = '.6'; startBtn.textContent = 'Processing...';
    ['pa-excel', 'pa-copy'].forEach(id => { $(id).disabled = true; $(id).style.opacity = '.4'; });
    $('pa-cards').style.display = 'none';
    $('pa-filters').style.display = 'none';
    $('pa-tablewrap').style.display = 'none';
    $('pa-progress').style.display = 'block';

    const bar = $('pa-bar');
    const out = new Array(bills.length);
    let done = 0, idx = 0, authFailed = false;
    const t0 = Date.now();

    async function worker() {
      while (!cancelled && !authFailed) {
        const i = idx++;
        if (i >= bills.length) return;
        $('pa-current').textContent = 'Checking: ' + bills[i];
        try { out[i] = await processOne(bills[i]); }
        catch (e) { authFailed = true; return; }
        done++;
        const pct = Math.round((done / bills.length) * 100);
        bar.style.width = pct + '%';
        $('pa-pct').textContent = pct + '%';
        const el = (Date.now() - t0) / 1000;
        const eta = done ? Math.max(0, Math.round((el / done) * (bills.length - done))) : 0;
        $('pa-status').textContent = `Processed ${done} / ${bills.length}  ·  ~${eta}s remaining`;
      }
    }
    await Promise.all(Array.from({ length: Math.min(CONCURRENCY, bills.length) }, worker));

    startBtn.disabled = false; startBtn.style.opacity = '1'; startBtn.textContent = '▶ Generate Report';
    if (cancelled) return;
    if (authFailed) {
      $('pa-msg').textContent = 'Token expire ho gaya. Portal se log out karke dobara login karein, phir script chalayein.';
      return;
    }

    results = out.filter(Boolean);
    reportTime = nowStr();
    $('pa-updated').textContent = 'Last updated: ' + reportTime;
    $('pa-status').textContent = `Completed ${results.length} parcels in ${((Date.now() - t0) / 1000).toFixed(1)}s`;
    $('pa-current').textContent = '';
    renderFilters();
    refreshView();
    ['pa-excel', 'pa-copy'].forEach(id => { $(id).disabled = false; $(id).style.opacity = '1'; });
    const errs = results.filter(r => r.error).length;
    if (errs) $('pa-msg').textContent = `${errs} parcel(s) mein error aaya. Dobara Generate Report dabayein.`;
  }
  $('pa-start').onclick = () => run().catch(e => { $('pa-msg').textContent = 'ERROR: ' + (e.message || e); $('pa-start').disabled = false; });

  // ---------- Copy ----------
  const HEAD = ['No.', 'Tracking Number', 'Total Abnormal', 'No Answer', 'Reschedule', 'Cancel', 'Other', 'Other Reasons', 'All Reasons Breakdown',
    'Last Status', 'Last Scan Time', 'Last Outlet', 'Last Operator', 'Data Fetched At'];
  const rowArr = (r, i) => [i + 1, r.tn, r.total, r.noAnswer, r.resch, r.cancel, r.other, r.otherDetail, r.allDetail,
    r.lastReason, r.lastTime, r.lastOutlet, r.lastOperator, r.fetchedAt];

  $('pa-copy').onclick = () => {
    const results = getView();
    const text = HEAD.join('\t') + '\n' + results.map((r, i) => rowArr(r, i).join('\t')).join('\n');
    navigator.clipboard.writeText(text).then(() => { $('pa-msg').style.color = '#15803d'; $('pa-msg').textContent = 'Table copy ho gaya.'; });
  };

  function filterNote() {
    const p = [];
    if (filter.cats.size) p.push(Array.from(filter.cats).join('/'));
    if (filter.reason) p.push(filter.reason);
    if (filter.q) p.push('search: ' + filter.q);
    if (!p.length) return '';
    return '   |   Filter: ' + p.join(', ') + (filter.mode === 'last' ? ' (last status only)' : '');
  }

  // ---------- Professional Excel ----------
  $('pa-excel').onclick = () => {
    const results = getView();
    const sum = k => results.reduce((a, r) => a + (r[k] || 0), 0);
    const widths = [34, 120, 70, 70, 75, 60, 50, 200, 240, 150, 120, 130, 140, 120];
    const S = (id, extra) => `<Style ss:ID="${id}">${extra}</Style>`;
    const border = '<Borders><Border ss:Position="Bottom" ss:LineStyle="Continuous" ss:Weight="1" ss:Color="#D1D5DB"/><Border ss:Position="Top" ss:LineStyle="Continuous" ss:Weight="1" ss:Color="#D1D5DB"/><Border ss:Position="Left" ss:LineStyle="Continuous" ss:Weight="1" ss:Color="#D1D5DB"/><Border ss:Position="Right" ss:LineStyle="Continuous" ss:Weight="1" ss:Color="#D1D5DB"/></Borders>';
    const base = '<Font ss:FontName="Calibri" ss:Size="11"/>';
    let xml = '<?xml version="1.0"?><?mso-application progid="Excel.Sheet"?><Workbook xmlns="urn:schemas-microsoft-com:office:spreadsheet" xmlns:ss="urn:schemas-microsoft-com:office:spreadsheet"><Styles>';
    xml += S('title', '<Font ss:FontName="Calibri" ss:Size="18" ss:Bold="1" ss:Color="#FFFFFF"/><Interior ss:Color="#1E3A8A" ss:Pattern="Solid"/><Alignment ss:Vertical="Center"/>');
    xml += S('sub', '<Font ss:FontName="Calibri" ss:Size="10" ss:Color="#E0E7FF"/><Interior ss:Color="#1E3A8A" ss:Pattern="Solid"/><Alignment ss:Vertical="Center"/>');
    xml += S('sumL', '<Font ss:FontName="Calibri" ss:Size="10" ss:Bold="1" ss:Color="#374151"/><Interior ss:Color="#F3F4F6" ss:Pattern="Solid"/>' + border + '<Alignment ss:Horizontal="Center"/>');
    xml += S('sumV', '<Font ss:FontName="Calibri" ss:Size="14" ss:Bold="1" ss:Color="#111827"/>' + border + '<Alignment ss:Horizontal="Center"/>');
    xml += S('hdr', '<Font ss:FontName="Calibri" ss:Size="11" ss:Bold="1" ss:Color="#FFFFFF"/><Interior ss:Color="#2563EB" ss:Pattern="Solid"/><Alignment ss:Horizontal="Center" ss:Vertical="Center" ss:WrapText="1"/>' + border);
    xml += S('txt', base + border + '<Alignment ss:Vertical="Center" ss:WrapText="1"/>');
    xml += S('txtAlt', base + '<Interior ss:Color="#F9FAFB" ss:Pattern="Solid"/>' + border + '<Alignment ss:Vertical="Center" ss:WrapText="1"/>');
    xml += S('ctr', base + border + '<Alignment ss:Horizontal="Center" ss:Vertical="Center"/>');
    xml += S('ctrAlt', base + '<Interior ss:Color="#F9FAFB" ss:Pattern="Solid"/>' + border + '<Alignment ss:Horizontal="Center" ss:Vertical="Center"/>');
    xml += S('na', '<Font ss:FontName="Calibri" ss:Size="11" ss:Bold="1" ss:Color="#92400E"/><Interior ss:Color="#FEF3C7" ss:Pattern="Solid"/>' + border + '<Alignment ss:Horizontal="Center" ss:Vertical="Center"/>');
    xml += S('rs', '<Font ss:FontName="Calibri" ss:Size="11" ss:Bold="1" ss:Color="#1E40AF"/><Interior ss:Color="#DBEAFE" ss:Pattern="Solid"/>' + border + '<Alignment ss:Horizontal="Center" ss:Vertical="Center"/>');
    xml += S('cn', '<Font ss:FontName="Calibri" ss:Size="11" ss:Bold="1" ss:Color="#991B1B"/><Interior ss:Color="#FEE2E2" ss:Pattern="Solid"/>' + border + '<Alignment ss:Horizontal="Center" ss:Vertical="Center"/>');
    xml += S('ot', '<Font ss:FontName="Calibri" ss:Size="11" ss:Bold="1" ss:Color="#5B21B6"/><Interior ss:Color="#EDE9FE" ss:Pattern="Solid"/>' + border + '<Alignment ss:Horizontal="Center" ss:Vertical="Center"/>');
    xml += '</Styles><Worksheet ss:Name="Pickup Abnormal Report"><Table>';
    widths.forEach(w => { xml += `<Column ss:Width="${w}"/>`; });

    const cols = HEAD.length;
    xml += `<Row ss:Height="30"><Cell ss:MergeAcross="${cols - 1}" ss:StyleID="title"><Data ss:Type="String">  Pickup Abnormal Report</Data></Cell></Row>`;
    xml += `<Row ss:Height="20"><Cell ss:MergeAcross="${cols - 1}" ss:StyleID="sub"><Data ss:Type="String">  Last Updated: ${esc(reportTime)}   |   Total Parcels: ${results.length}${filterNote()}</Data></Cell></Row>`;
    xml += '<Row ss:Height="8"/>';

    // Summary block (labels row + values row)
    const sumItems = [['Parcels', results.length], ['No Answer', sum('noAnswer')], ['Reschedule', sum('resch')], ['Cancel', sum('cancel')], ['Other', sum('other')]];
    xml += '<Row ss:Height="18"><Cell ss:Index="2" ss:StyleID="sumL"><Data ss:Type="String">SUMMARY</Data></Cell>';
    sumItems.forEach(([l]) => { xml += `<Cell ss:StyleID="sumL"><Data ss:Type="String">${l}</Data></Cell>`; });
    xml += '</Row><Row ss:Height="26"><Cell ss:Index="2" ss:StyleID="sumL"><Data ss:Type="String">Total</Data></Cell>';
    sumItems.forEach(([, v]) => { xml += `<Cell ss:StyleID="sumV"><Data ss:Type="Number">${v}</Data></Cell>`; });
    xml += '</Row><Row ss:Height="10"/>';

    xml += '<Row ss:Height="30">';
    HEAD.forEach(h => { xml += `<Cell ss:StyleID="hdr"><Data ss:Type="String">${esc(h)}</Data></Cell>`; });
    xml += '</Row>';

    results.forEach((r, i) => {
      const alt = i % 2 === 1;
      const T = alt ? 'txtAlt' : 'txt', C = alt ? 'ctrAlt' : 'ctr';
      const cell = (v, st, num) => `<Cell ss:StyleID="${st}"><Data ss:Type="${num ? 'Number' : 'String'}">${esc(v)}</Data></Cell>`;
      xml += '<Row ss:Height="22">';
      xml += cell(i + 1, C, true) + cell(r.tn, T) + cell(r.total, C, true);
      xml += cell(r.noAnswer, r.noAnswer > 0 ? 'na' : C, true);
      xml += cell(r.resch, r.resch > 0 ? 'rs' : C, true);
      xml += cell(r.cancel, r.cancel > 0 ? 'cn' : C, true);
      xml += cell(r.other, r.other > 0 ? 'ot' : C, true);
      xml += cell(r.otherDetail, T) + cell(r.allDetail, T) + cell(r.lastReason, T);
      xml += cell(r.lastTime, C) + cell(r.lastOutlet, T) + cell(r.lastOperator, T) + cell(r.fetchedAt, C);
      xml += '</Row>';
    });
    xml += '</Table><WorksheetOptions xmlns="urn:schemas-microsoft-com:office:excel"><FreezePanes/><FrozenNoSplit/><SplitHorizontal>8</SplitHorizontal><TopRowBottomPane>8</TopRowBottomPane><ProtectObjects>False</ProtectObjects></WorksheetOptions></Worksheet></Workbook>';

    const blob = new Blob([xml], { type: 'application/vnd.ms-excel;charset=utf-8;' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'Pickup_Abnormal_Report_' + reportTime.replace(/[: ]/g, '-') + '.xls';
    document.body.appendChild(a); a.click(); document.body.removeChild(a);
  };
})();

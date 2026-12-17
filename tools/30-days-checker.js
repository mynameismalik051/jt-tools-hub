(function () {
  'use strict';

  // ============================================================
  // J&T 30-DAY PICKUP SLA TRACKER (v2 interface)
  // ============================================================

  // ============================================================
  // SHARED UI (professional panel: progress, cards, filters, table, Excel)
  // ============================================================
  function JTUI(cfg) {
    const esc = v => String(v ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
    const pad = n => String(n).padStart(2, '0');
    const nowStr = () => {
      const d = new Date();
      return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
    };

    const old = document.getElementById(cfg.id);
    if (old) old.remove();

    const panel = document.createElement('div');
    panel.id = cfg.id;
    panel.style.cssText = 'position:fixed; top:16px; right:16px; z-index:999999; width:900px; max-width:calc(100vw - 32px); max-height:calc(100vh - 32px); overflow:auto; background:#ffffff; color:#1f2937; border-radius:14px; box-shadow:0 20px 50px rgba(15,23,42,.35); border:1px solid #e5e7eb; font-family:"Segoe UI",Tahoma,Arial,sans-serif; font-size:13px; text-align:left; line-height:1.35;';
    const btn = 'border:none; border-radius:8px; font-weight:600; cursor:pointer; color:#fff;';
    panel.innerHTML = `
      <div style="background:linear-gradient(135deg,${cfg.c1},${cfg.c2}); color:#fff; padding:14px 18px; border-radius:14px 14px 0 0; display:flex; justify-content:space-between; align-items:center;">
        <div>
          <div style="font-size:16px; font-weight:700;">${esc(cfg.title)}</div>
          <div style="font-size:11px; opacity:.85; margin-top:2px;">${esc(cfg.subtitle)}</div>
        </div>
        <div style="display:flex; align-items:center; gap:14px;">
          <div id="u-updated" style="font-size:11px; opacity:.9; text-align:right;">Last updated: --</div>
          <button id="u-close" style="background:rgba(255,255,255,.18); border:none; color:#fff; width:28px; height:28px; border-radius:50%; cursor:pointer; font-size:14px;">✕</button>
        </div>
      </div>
      <div style="padding:16px 18px;">
        <div id="u-token" style="display:inline-block; padding:4px 10px; border-radius:12px; font-size:11px; font-weight:600; background:#f3f4f6; color:#6b7280;">Token: checking...</div>
        <div style="display:flex; gap:14px; align-items:stretch; margin-top:10px;">
          <div style="flex:1;">
            <label style="font-weight:600; color:#374151; display:block; margin-bottom:6px;">${esc(cfg.inputLabel || 'Tracking Numbers')} <span style="font-weight:400; color:#6b7280;">(ek line mein ek)</span></label>
            <textarea id="u-input" style="width:100%; height:96px; box-sizing:border-box; border:1px solid #d1d5db; border-radius:8px; padding:8px; font-family:Consolas,monospace; font-size:12px; resize:vertical; color:#111827; background:#f9fafb;"></textarea>
          </div>
          <div style="width:200px; display:flex; flex-direction:column; gap:8px; justify-content:flex-end;">
            <button id="u-start" style="${btn} background:${cfg.c2}; padding:11px; font-weight:700;">${esc(cfg.startLabel || '▶ Generate Report')}</button>
            <div style="display:flex; gap:6px;">
              <button id="u-excel" disabled style="${btn} flex:1; background:#16a34a; padding:9px 4px; opacity:.4;">Excel</button>
              <button id="u-copy" disabled style="${btn} flex:1; background:#0f766e; padding:9px 4px; opacity:.4;">Copy</button>
              <button id="u-csv" disabled style="${btn} flex:1; background:#7c3aed; padding:9px 4px; opacity:.4;">CSV</button>
            </div>
          </div>
        </div>

        <div id="u-progress" style="margin-top:14px; display:none;">
          <div style="display:flex; justify-content:space-between; margin-bottom:5px; font-weight:600; color:#374151;">
            <span id="u-status">Starting...</span><span id="u-pct">0%</span>
          </div>
          <div style="height:10px; background:#e5e7eb; border-radius:6px; overflow:hidden;">
            <div id="u-bar" style="height:100%; width:0%; background:linear-gradient(90deg,#3b82f6,#22c55e); transition:width .25s;"></div>
          </div>
          <div id="u-current" style="margin-top:5px; font-size:11px; color:#6b7280; font-family:Consolas,monospace;"></div>
        </div>

        <div id="u-cards" style="display:none; margin-top:14px; gap:10px; grid-template-columns:repeat(5,1fr);"></div>
        <div id="u-filters" style="display:none; margin-top:14px; padding:12px; background:#f8fafc; border:1px solid #e5e7eb; border-radius:10px;"></div>
        <div id="u-tablewrap" style="display:none; margin-top:14px; border:1px solid #e5e7eb; border-radius:10px; overflow:auto; max-height:340px;"></div>
        <div id="u-msg" style="margin-top:10px; font-size:12px; color:#b91c1c;"></div>

        <details style="margin-top:12px;">
          <summary style="cursor:pointer; color:#6b7280; font-size:12px;">Activity log</summary>
          <div id="u-log" style="margin-top:6px; max-height:140px; overflow-y:auto; background:#111827; color:#9ca3af; padding:8px; border-radius:6px; font-family:Consolas,monospace; font-size:11px; user-select:text;"></div>
        </details>
      </div>`;
    document.body.appendChild(panel);
    const $ = id => panel.querySelector('#' + id);

    try {
      const saved = localStorage.getItem(cfg.storeKey);
      if (saved) $('u-input').value = saved;
      $('u-input').addEventListener('input', () => localStorage.setItem(cfg.storeKey, $('u-input').value));
    } catch (e) {}

    let results = [];
    let reportTime = '';
    const filter = { chips: new Set(), drop: '', q: '' };
    const closeHandlers = [];
    const chips = cfg.chips || [];

    $('u-close').onclick = () => { closeHandlers.forEach(fn => { try { fn(); } catch (e) {} }); panel.remove(); };

    // ---------- filtering ----------
    function getView() {
      const q = filter.q.trim().toLowerCase();
      return results.filter(r => {
        if (q && cfg.search && !String(cfg.search(r)).toLowerCase().includes(q)) return false;
        if (filter.chips.size && !chips.some(c => filter.chips.has(c.label) && c.test(r))) return false;
        if (filter.drop && cfg.dropdown) {
          const v = cfg.dropdown.get(r);
          if (!(Array.isArray(v) ? v : [v]).includes(filter.drop)) return false;
        }
        return true;
      });
    }

    function filterNote() {
      const p = [];
      if (filter.chips.size) p.push(Array.from(filter.chips).join(' / '));
      if (filter.drop) p.push(filter.drop);
      if (filter.q) p.push('search: ' + filter.q);
      return p.length ? '   |   Filter: ' + p.join(', ') : '';
    }

    // ---------- rendering ----------
    function renderCards() {
      const items = cfg.cards(getView());
      const box = $('u-cards');
      box.style.display = 'grid';
      box.innerHTML = items.map(([l, v, fg, bg]) =>
        `<div style="background:${bg}; border-radius:10px; padding:10px 12px;"><div style="font-size:11px; color:${fg}; opacity:.8;">${esc(l)}</div><div style="font-size:22px; font-weight:700; color:${fg};">${esc(v)}</div></div>`).join('');
    }

    function renderTable() {
      const rows = getView();
      const cols = cfg.columns.filter(c => !c.excelOnly);
      const th = 'padding:8px 10px; background:#f3f4f6; color:#374151; font-size:11px; text-transform:uppercase; letter-spacing:.3px; position:sticky; top:0; white-space:nowrap; border-bottom:1px solid #e5e7eb;';
      const td = 'padding:8px 10px; border-bottom:1px solid #f1f5f9; vertical-align:top;';
      const al = c => c.align === 'c' ? 'center' : 'left';
      const head = `<th style="${th} text-align:center;">#</th>` + cols.map(c => `<th style="${th} text-align:${al(c)};">${esc(c.label)}</th>`).join('');
      const body = rows.map((r, i) => {
        const tint = cfg.rowTint ? cfg.rowTint(r) : null;
        const bg = tint || (i % 2 ? '#fafafa' : '#ffffff');
        const cells = cols.map(c => {
          const v = c.get(r);
          const col = c.color ? c.color(r) : null;
          let inner;
          if (col && c.pill) inner = `<span style="background:${col[0]}; color:${col[1]}; padding:2px 9px; border-radius:10px; font-weight:600; font-size:11px; white-space:nowrap;">${esc(v)}</span>`;
          else if (col) inner = `<span style="display:inline-block; min-width:22px; text-align:center; background:${col[0]}; color:${col[1]}; border-radius:6px; font-weight:700; padding:1px 6px;">${esc(v)}</span>`;
          else inner = `<span style="${c.mono ? 'font-family:Consolas,monospace; font-weight:600;' : ''}${c.muted ? 'color:#6b7280;' : ''}">${esc(v)}</span>`;
          return `<td style="${td} text-align:${al(c)};">${inner}</td>`;
        }).join('');
        return `<tr style="background:${bg};"><td style="${td} text-align:center; color:#6b7280;">${i + 1}</td>${cells}</tr>`;
      }).join('');
      const wrap = $('u-tablewrap');
      wrap.style.display = 'block';
      wrap.innerHTML = `<table style="border-collapse:collapse; width:100%;"><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table>`;
    }

    function refresh() {
      renderCards();
      renderTable();
      const el = $('u-fcount');
      if (el) el.textContent = `Showing ${getView().length} of ${results.length}`;
      panel.querySelectorAll('[data-chip]').forEach(b => {
        const c = chips.find(x => x.label === b.dataset.chip);
        const on = filter.chips.has(c.label);
        b.style.background = on ? c.fg : c.bg;
        b.style.color = on ? '#ffffff' : c.fg;
      });
    }

    function renderFilters() {
      filter.chips = new Set(); filter.drop = ''; filter.q = '';
      const sel = 'border:1px solid #d1d5db; border-radius:6px; padding:5px 8px; font-size:12px; background:#fff; color:#111827;';
      let dropHtml = '';
      if (cfg.dropdown) {
        const cnt = new Map();
        results.forEach(r => {
          const v = cfg.dropdown.get(r);
          (Array.isArray(v) ? v : [v]).forEach(x => { if (x !== undefined && x !== null && x !== '') cnt.set(x, (cnt.get(x) || 0) + 1); });
        });
        dropHtml = `<select id="u-fdrop" style="${sel} max-width:240px;"><option value="">${esc(cfg.dropdown.label)}: All</option>` +
          Array.from(cnt.entries()).sort((a, b) => b[1] - a[1]).map(([k, n]) => `<option value="${esc(k)}">${esc(k)} (${n})</option>`).join('') + '</select>';
      }
      const box = $('u-filters');
      box.style.display = 'block';
      box.innerHTML = `<div style="display:flex; flex-wrap:wrap; gap:8px; align-items:center;">
        <span style="font-weight:700; color:#374151;">Filters:</span>
        ${chips.map(c => `<button data-chip="${esc(c.label)}" style="background:${c.bg}; color:${c.fg}; border:none; border-radius:16px; padding:5px 12px; font-weight:600; font-size:12px; cursor:pointer;">${esc(c.label)} <span style="opacity:.75;">(${results.filter(c.test).length})</span></button>`).join('')}
        ${dropHtml}
        <input id="u-fq" placeholder="Search..." style="${sel} width:150px;">
        <button id="u-freset" style="background:#e5e7eb; color:#374151; border:none; border-radius:6px; padding:6px 12px; font-size:12px; font-weight:600; cursor:pointer;">Reset</button>
        <span id="u-fcount" style="margin-left:auto; color:#6b7280; font-size:12px;"></span>
      </div>`;
      panel.querySelectorAll('[data-chip]').forEach(b => b.onclick = () => {
        const k = b.dataset.chip;
        filter.chips.has(k) ? filter.chips.delete(k) : filter.chips.add(k);
        refresh();
      });
      if ($('u-fdrop')) $('u-fdrop').onchange = e => { filter.drop = e.target.value; refresh(); };
      $('u-fq').oninput = e => { filter.q = e.target.value; refresh(); };
      $('u-freset').onclick = () => {
        filter.chips = new Set(); filter.drop = ''; filter.q = '';
        if ($('u-fdrop')) $('u-fdrop').value = '';
        $('u-fq').value = '';
        refresh();
      };
    }

    // ---------- exports ----------
    const flat = r => cfg.columns.map(c => c.get(r));
    const HEAD = () => ['No.'].concat(cfg.columns.map(c => c.label));

    function copyTable() {
      const rows = getView();
      const text = HEAD().join('\t') + '\n' + rows.map((r, i) => [i + 1].concat(flat(r)).join('\t')).join('\n');
      navigator.clipboard.writeText(text).then(() => { $('u-msg').style.color = '#15803d'; $('u-msg').textContent = 'Table copy ho gaya.'; });
    }

    function download(name, blob) {
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = name;
      document.body.appendChild(a); a.click(); document.body.removeChild(a);
    }
    const stamp = () => reportTime.replace(/[: ]/g, '-');

    function exportCsv() {
      const rows = getView();
      let csv = '\uFEFF' + HEAD().map(h => '"' + h + '"').join(',') + '\n';
      rows.forEach((r, i) => { csv += [i + 1].concat(flat(r)).map(v => '"' + String(v ?? '').replace(/"/g, '""') + '"').join(',') + '\n'; });
      download(cfg.fileName + '_' + stamp() + '.csv', new Blob([csv], { type: 'text/csv;charset=utf-8;' }));
    }

    function exportExcel() {
      const rows = getView();
      const cols = cfg.columns;
      const head = HEAD();
      const widths = [34].concat(cols.map(c => c.width || 110));
      const nc = head.length;
      const border = '<Borders><Border ss:Position="Bottom" ss:LineStyle="Continuous" ss:Weight="1" ss:Color="#D1D5DB"/><Border ss:Position="Top" ss:LineStyle="Continuous" ss:Weight="1" ss:Color="#D1D5DB"/><Border ss:Position="Left" ss:LineStyle="Continuous" ss:Weight="1" ss:Color="#D1D5DB"/><Border ss:Position="Right" ss:LineStyle="Continuous" ss:Weight="1" ss:Color="#D1D5DB"/></Borders>';
      const styles = new Map();
      const sid = (bg, fg, align, bold) => {
        const k = [bg, fg, align, bold].join('|');
        if (!styles.has(k)) styles.set(k, 's' + styles.size);
        return styles.get(k);
      };
      const cell = (v, st, num) => `<Cell ss:StyleID="${st}"><Data ss:Type="${num ? 'Number' : 'String'}">${esc(v)}</Data></Cell>`;

      let body = '';
      body += `<Row ss:Height="30"><Cell ss:MergeAcross="${nc - 1}" ss:StyleID="title"><Data ss:Type="String">  ${esc(cfg.title)}</Data></Cell></Row>`;
      body += `<Row ss:Height="20"><Cell ss:MergeAcross="${nc - 1}" ss:StyleID="sub"><Data ss:Type="String">  Last Updated: ${esc(reportTime)}   |   Total Rows: ${rows.length}${esc(filterNote())}</Data></Cell></Row>`;
      body += '<Row ss:Height="8"/>';
      const items = cfg.cards(rows);
      body += '<Row ss:Height="18"><Cell ss:Index="2" ss:StyleID="sumL"><Data ss:Type="String">SUMMARY</Data></Cell>';
      items.forEach(([l]) => { body += `<Cell ss:StyleID="sumL"><Data ss:Type="String">${esc(l)}</Data></Cell>`; });
      body += '</Row><Row ss:Height="26"><Cell ss:Index="2" ss:StyleID="sumL"><Data ss:Type="String">Total</Data></Cell>';
      items.forEach(([, v]) => { body += `<Cell ss:StyleID="sumV"><Data ss:Type="Number">${esc(v)}</Data></Cell>`; });
      body += '</Row><Row ss:Height="10"/>';
      body += '<Row ss:Height="30">' + head.map(h => `<Cell ss:StyleID="hdr"><Data ss:Type="String">${esc(h)}</Data></Cell>`).join('') + '</Row>';

      rows.forEach((r, i) => {
        const alt = i % 2 === 1;
        const tint = cfg.rowTint ? cfg.rowTint(r) : null;
        const baseBg = tint || (alt ? '#F9FAFB' : '');
        body += '<Row ss:Height="22">' + cell(i + 1, sid(baseBg, '#6B7280', 'Center', 0), true);
        cols.forEach(c => {
          const v = c.get(r);
          const col = c.color ? c.color(r) : null;
          const num = c.num && typeof v === 'number';
          body += cell(v, sid(col ? col[0] : baseBg, col ? col[1] : '#111827', c.align === 'c' ? 'Center' : 'Left', col ? 1 : 0), num);
        });
        body += '</Row>';
      });

      let xml = '<?xml version="1.0"?><?mso-application progid="Excel.Sheet"?><Workbook xmlns="urn:schemas-microsoft-com:office:spreadsheet" xmlns:ss="urn:schemas-microsoft-com:office:spreadsheet"><Styles>';
      const F = (sz, bold, color) => `<Font ss:FontName="Calibri" ss:Size="${sz}"${bold ? ' ss:Bold="1"' : ''} ss:Color="${color}"/>`;
      xml += `<Style ss:ID="title">${F(18, 1, '#FFFFFF')}<Interior ss:Color="${cfg.c1}" ss:Pattern="Solid"/><Alignment ss:Vertical="Center"/></Style>`;
      xml += `<Style ss:ID="sub">${F(10, 0, '#E0E7FF')}<Interior ss:Color="${cfg.c1}" ss:Pattern="Solid"/><Alignment ss:Vertical="Center"/></Style>`;
      xml += `<Style ss:ID="sumL">${F(10, 1, '#374151')}<Interior ss:Color="#F3F4F6" ss:Pattern="Solid"/>${border}<Alignment ss:Horizontal="Center"/></Style>`;
      xml += `<Style ss:ID="sumV">${F(14, 1, '#111827')}${border}<Alignment ss:Horizontal="Center"/></Style>`;
      xml += `<Style ss:ID="hdr">${F(11, 1, '#FFFFFF')}<Interior ss:Color="${cfg.c2}" ss:Pattern="Solid"/><Alignment ss:Horizontal="Center" ss:Vertical="Center" ss:WrapText="1"/>${border}</Style>`;
      styles.forEach((id, k) => {
        const [bg, fg, align, bold] = k.split('|');
        xml += `<Style ss:ID="${id}">${F(11, bold === '1', fg)}${bg ? `<Interior ss:Color="${bg}" ss:Pattern="Solid"/>` : ''}${border}<Alignment ss:Horizontal="${align}" ss:Vertical="Center" ss:WrapText="1"/></Style>`;
      });
      xml += `</Styles><Worksheet ss:Name="${esc((cfg.sheet || 'Report').slice(0, 31))}"><Table>`;
      widths.forEach(w => { xml += `<Column ss:Width="${w}"/>`; });
      xml += body + '</Table><WorksheetOptions xmlns="urn:schemas-microsoft-com:office:excel"><FreezePanes/><FrozenNoSplit/><SplitHorizontal>7</SplitHorizontal><TopRowBottomPane>7</TopRowBottomPane></WorksheetOptions></Worksheet></Workbook>';
      download(cfg.fileName + '_' + stamp() + '.xls', new Blob([xml], { type: 'application/vnd.ms-excel;charset=utf-8;' }));
    }

    $('u-excel').onclick = exportExcel;
    $('u-copy').onclick = copyTable;
    $('u-csv').onclick = exportCsv;

    // ---------- public API ----------
    const api = {
      getInput: () => $('u-input').value,
      onStart: fn => { $('u-start').onclick = () => Promise.resolve().then(fn).catch(e => { api.setMsg('ERROR: ' + ((e && e.message) || e)); api.busy(false); }); },
      onClose: fn => closeHandlers.push(fn),
      log: (msg, isErr) => {
        const d = document.createElement('div');
        d.style.color = isErr ? '#fca5a5' : '#9ca3af';
        d.textContent = '> ' + msg;
        $('u-log').appendChild(d);
        $('u-log').scrollTop = $('u-log').scrollHeight;
      },
      setToken: (state, msg) => {
        const m = { ok: ['#dcfce7', '#166534'], warn: ['#fef3c7', '#92400e'], bad: ['#fee2e2', '#991b1b'] }[state] || ['#f3f4f6', '#6b7280'];
        const t = $('u-token');
        if (!t) return;
        t.style.background = m[0]; t.style.color = m[1]; t.textContent = msg;
        panel.style.borderColor = state === 'bad' ? '#f87171' : '#e5e7eb';
      },
      setMsg: (text, color) => { $('u-msg').style.color = color || '#b91c1c'; $('u-msg').textContent = text || ''; },
      busy: b => {
        const s = $('u-start');
        if (!s) return;
        s.disabled = b; s.style.opacity = b ? '.6' : '1';
        s.textContent = b ? 'Processing...' : (cfg.startLabel || '▶ Generate Report');
        if (b) {
          ['u-excel', 'u-copy', 'u-csv'].forEach(id => { $(id).disabled = true; $(id).style.opacity = '.4'; });
          $('u-cards').style.display = 'none'; $('u-filters').style.display = 'none'; $('u-tablewrap').style.display = 'none';
          $('u-progress').style.display = 'block';
          $('u-bar').style.width = '0%'; $('u-pct').textContent = '0%'; $('u-status').textContent = 'Starting...';
        }
      },
      progress: (done, total, text, current) => {
        const pct = total ? Math.round((done / total) * 100) : 0;
        $('u-bar').style.width = pct + '%';
        $('u-pct').textContent = pct + '%';
        $('u-status').textContent = text;
        $('u-current').textContent = current || '';
      },
      show: res => {
        results = res;
        reportTime = nowStr();
        $('u-updated').textContent = 'Last updated: ' + reportTime;
        $('u-current').textContent = '';
        ['u-excel', 'u-copy', 'u-csv'].forEach(id => { $(id).disabled = false; $(id).style.opacity = '1'; });
        renderFilters();
        refresh();
      }
    };
    return api;
  }

  const C = {
    green: ['#dcfce7', '#166534'], red: ['#fee2e2', '#991b1b'], amber: ['#fef3c7', '#92400e'],
    blue: ['#dbeafe', '#1e40af'], purple: ['#ede9fe', '#5b21b6'], gray: ['#f3f4f6', '#374151']
  };

    if (!window.__NATIVE_FETCH__) {
        window.__NATIVE_FETCH__ = window.fetch.bind(window);
    }
    const NATIVE_FETCH = window.__NATIVE_FETCH__;
    const TRACE_URL = 'https://gw.jtjms-sa.com/operatingplatform/read/waybill/trace';
    const LS_KEY = 'jt_live_token_v33';
    const sleep = ms => new Promise(r => setTimeout(r, ms));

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

    function savedLiveToken() {
        try {
            const o = JSON.parse(localStorage.getItem(LS_KEY));
            return o && o.v ? o.v : null;
        } catch (e) { return null; }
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

  const slaText = r => String(r.slaStatus || '').replace(/^[^A-Za-z]+/, '') || (String(r.status || '').startsWith('ERROR') ? 'Error' : '-');
  const slaKey = r => { const s = String(r.slaStatus || ''); return s.includes('BREACHED') ? 'b' : s.includes('WARNING') ? 'w' : s.includes('NORMAL') ? 'n' : s.includes('No Pickup') ? 'p' : String(r.status || '').startsWith('ERROR') ? 'e' : 't'; };
  const slaColor = r => ({ b: C.red, w: C.amber, n: C.green, p: C.gray, e: C.amber, t: C.gray })[slaKey(r)];
  const ui = JTUI({
    id: 'jt-sla-v2-panel', title: '30-Day Pickup SLA Report', subtitle: 'Pickup date · days passed · days left · SLA status (date-only)',
    c1: '#14532d', c2: '#16a34a', storeKey: 'JT_SLA_SAVED_WAYBILLS', startLabel: '▶ Start SLA Tracking',
    fileName: 'JT_30Day_Pickup_SLA_Report', sheet: '30 Day SLA', inputLabel: 'Waybills',
    search: r => r.waybill,
    chips: [
      { label: 'Breached', bg: '#fee2e2', fg: '#991b1b', test: r => slaKey(r) === 'b' },
      { label: 'Warning', bg: '#fef3c7', fg: '#92400e', test: r => slaKey(r) === 'w' },
      { label: 'Normal', bg: '#dcfce7', fg: '#166534', test: r => slaKey(r) === 'n' },
      { label: 'No Pickup / Error', bg: '#f3f4f6', fg: '#374151', test: r => ['p', 'e', 't'].includes(slaKey(r)) }
    ],
    dropdown: { label: 'Last status', get: r => r.status },
    rowTint: r => slaKey(r) === 'b' ? '#FEF2F2' : null,
    columns: [
      { label: 'Waybill', get: r => r.waybill, width: 120, mono: true },
      { label: 'Pickup Date', get: r => r.pickupTime === undefined ? 'N/A' : r.pickupTime, width: 130, muted: true },
      { label: 'Days Passed', get: r => r.daysElapsed === undefined ? 'N/A' : r.daysElapsed, width: 70, align: 'c', num: true, color: r => ({ b: C.red, w: C.amber })[slaKey(r)] || null },
      { label: 'Days Left (30 SLA)', get: r => r.daysRemaining === undefined ? 'N/A' : r.daysRemaining, width: 80, align: 'c', num: true, color: r => typeof r.daysRemaining === 'number' && r.daysRemaining < 0 ? C.red : null },
      { label: 'SLA Status', get: r => slaText(r), width: 150, pill: true, color: slaColor },
      { label: 'Last Status', get: r => r.status, width: 160 },
      { label: 'Last Location', get: r => r.location, width: 160 },
      { label: 'Last Scan Time', get: r => r.timestamp, width: 130, muted: true },
      { label: 'Pickup Row Matched', get: r => r.pickupRow === undefined ? 'N/A' : r.pickupRow, width: 140, excelOnly: true }
    ],
    cards: rows => [
      ['Waybills', rows.length, '#14532d', '#f0fdf4'],
      ['Breached (>30d)', rows.filter(r => slaKey(r) === 'b').length, '#991b1b', '#fee2e2'],
      ['Warning (25-30d)', rows.filter(r => slaKey(r) === 'w').length, '#92400e', '#fef3c7'],
      ['Normal (<25d)', rows.filter(r => slaKey(r) === 'n').length, '#166534', '#dcfce7'],
      ['No Pickup / Error', rows.filter(r => ['p', 'e', 't'].includes(slaKey(r))).length, '#374151', '#f3f4f6']
    ]
  });

  // ---- glue: UI <-> token engine ----
  let cancelled = false;
  const baseTitle = document.title.replace(/^⚠️ TOKEN NEEDED — /, '');
  ui.onClose(() => { cancelled = true; document.title = baseTitle; });
  const log = (msg, isErr) => ui.log(msg, isErr);
  const clock = () => new Date().toLocaleTimeString();
  function setTokenUI(state, msg) {
    ui.setToken(state, msg);
    document.title = state === 'bad' ? '⚠️ TOKEN NEEDED — ' + baseTitle : baseTitle;
  }
  window.__JT_TOK__.listeners.push(() => setTokenUI('ok', 'Live token updated ' + clock()));
  if (window.__JT_TOK__.value) setTokenUI('ok', 'Live token ready (' + clock() + ')');
  else if (savedLiveToken()) setTokenUI('warn', 'Stored token mil gaya (page activity par live token pakad liya jayega)');
  else setTokenUI('warn', 'Abhi token nahi mila — page par koi bhi Inquire/Search karein');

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
  // MAIN RUN
  // ============================================================
  let finalResults = [];

  ui.onStart(async function () {
    const bills = Array.from(new Set(ui.getInput().split(/[\n,\s]+/).map(s => s.trim()).filter(Boolean)));
    if (!bills.length) { ui.setMsg('Kam az kam ek waybill paste karein.'); return; }
    PROBE_BILL = bills[0];
    ui.setMsg('');
    log('START: ' + bills.length + ' waybills');

    if (!window.__JT_TOK__.value) {
      const c = await autoFindToken(PROBE_BILL, null);
      if (!c) log('Token abhi nahi mila — kaam shuru kar raha hoon, token milte hi chal parega.', true);
    }

    ui.busy(true);
    const BATCH_SIZE = 25;
    const CONCURRENCY = 6;
    const chunks = [];
    for (let i = 0; i < bills.length; i += BATCH_SIZE) chunks.push(bills.slice(i, i + BATCH_SIZE));
    log(`Downloading ${bills.length} waybills (${chunks.length} batches)...`);

    const resultMap = new Map();
    const queue = chunks.slice();
    let completed = 0, doneBills = 0;
    const t0 = Date.now();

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
              log(pt ? 'Page ki apni request: ' + pt.url + ' | body: ' + pt.body : 'Page par ek tracking Inquire karein, phir dobara START dabayein.', true);
            }
          }
          chunk.forEach(b => resultMap.set(b, buildSlaRow(b, parsed.get(b))));
        } catch (err) {
          log('Batch error: ' + err.message, true);
          chunk.forEach(b => resultMap.set(b, (b, m) => ({ waybill: b, status: 'ERROR: ' + m, location: 'N/A', timestamp: 'N/A' })(b, err.message)));
        } finally {
          completed++;
          doneBills += chunk.length;
          const el = (Date.now() - t0) / 1000;
          const eta = Math.max(0, Math.round((el / completed) * (chunks.length - completed)));
          ui.progress(completed, chunks.length, `Processed ${Math.min(doneBills, bills.length)} / ${bills.length} waybills  ·  ~${eta}s remaining`, 'Batch ' + completed + ' / ' + chunks.length);
        }
      }
    }

    await Promise.all(Array.from({ length: Math.min(CONCURRENCY, chunks.length) }, worker));
    ui.busy(false);
    if (cancelled) return;

    finalResults = bills.map(b => resultMap.get(b)).filter(Boolean);
    const errCount = finalResults.filter(r => String(r.status).startsWith('ERROR')).length;
    ui.progress(1, 1, `Completed ${finalResults.length} waybills in ${((Date.now() - t0) / 1000).toFixed(1)}s`, '');
    if (errCount) ui.setMsg(`${errCount} waybills mein error aaya. Dobara Generate dabayein.`);
    log(`Done: ${finalResults.length} waybills (${errCount} errors)`);
    ui.show(finalResults);
  });

  // Panel khulte hi token dhoond lo
  (async () => {
    const dummy = 'JTE000000000000';
    if (!PROBE_BILL) PROBE_BILL = dummy;
    const c = await autoFindToken(PROBE_BILL, null, true);
    if (PROBE_BILL === dummy) PROBE_BILL = null;
    if (c) setTokenUI('ok', 'Token ready (' + c.src + ') ' + clock());
    else if (!window.__JT_TOK__.value) setTokenUI('warn', 'Token abhi nahi mila — Generate dabayein, script khud dhoondhti rahegi');
  })();

})();

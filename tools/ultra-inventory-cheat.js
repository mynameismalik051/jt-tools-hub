(function () {
  'use strict';

  // ============================================================
  // J&T ZERO-DISPATCH CHECKER (Al Baha) - v2 interface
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

  const classify = name => {
    const t = String(name || '').toLowerCase().replace(/\s+/g, ' ');
    if (t.includes('no answer') || t.includes('not answer') || t.includes('unanswered')) return 'noAnswer';
    if (t.includes('reschedule') || t.includes('re-schedule')) return 'resch';
    if (/wrong address|incorrect address|address (is )?wrong|address incorrect/.test(t)) return 'wrongAdd';
    if (/change.{0,12}add|add.{0,12}change|modify.{0,10}address|address modif/.test(t)) return 'changeAdd';
    if (t.includes('cancel') || t.includes('no longer required') || t.includes('no reason provided') ||
        t.includes('open package') || t.includes('item not as expected') || t.includes('not as expected')) return 'cancel';
    return 'other';
  };
  // Reason columns count Al Baha scans only
  const reasonCounts = records => {
    const c = { noAnswer: 0, resch: 0, cancel: 0, wrongAdd: 0, changeAdd: 0, other: 0 };
    records.forEach(r => { c[classify(r.abnormalPieceName || r.abnormalTypeName || r.abnormalName)]++; });
    return c;
  };
  const numOr0 = v => (typeof v === 'number' ? v : 0);
  const ui = JTUI({
    id: 'jt-ultra-panel', title: 'Al Baha Zero-Dispatch Report', subtitle: 'Abnormal scans · Delivery scans · Zero dispatch detection',
    c1: '#7f1d1d', c2: '#dc2626', storeKey: 'JT_ULTRA_SAVED_WAYBILLS', startLabel: '▶ Generate Report',
    fileName: 'AlBaha_Zero_Dispatch', sheet: 'Zero Dispatch',
    search: r => r.tn,
    rowTint: r => r.zero === 'YES' ? '#FEF2F2' : null,
    chips: [
      { label: 'Zero Dispatch YES', bg: '#fee2e2', fg: '#991b1b', test: r => r.zero === 'YES' },
      { label: 'Zero Dispatch NO', bg: '#dcfce7', fg: '#166534', test: r => r.zero === 'NO' },
      { label: 'Al Baha Abnormal', bg: '#ede9fe', fg: '#5b21b6', test: r => numOr0(r.bahaAbn) > 0 },
      { label: 'Error', bg: '#fef3c7', fg: '#92400e', test: r => r.zero === 'ERROR' }
    ],
    dropdown: { label: 'Abnormal type', get: r => r.typeList },
    columns: [
      { label: 'Tracking Number', get: r => r.tn, width: 120, mono: true },
      { label: 'Zero Dispatch', get: r => r.zero, width: 80, align: 'c', pill: true, color: r => r.zero === 'YES' ? C.red : r.zero === 'NO' ? C.green : C.amber },
      { label: 'Al Baha Delivery Scans', get: r => r.bahaDel, width: 80, align: 'c', num: true },
      { label: 'Total Abnormal', get: r => r.total, width: 70, align: 'c', num: true },
      { label: 'No Answer', get: r => r.noAnswer, width: 70, align: 'c', num: true, color: r => numOr0(r.noAnswer) > 0 ? C.amber : null },
      { label: 'Reschedule', get: r => r.resch, width: 70, align: 'c', num: true, color: r => numOr0(r.resch) > 0 ? C.blue : null },
      { label: 'Cancel', get: r => r.cancel, width: 70, align: 'c', num: true, color: r => numOr0(r.cancel) > 0 ? C.red : null },
      { label: 'Wrong Address', get: r => r.wrongAdd, width: 70, align: 'c', num: true, color: r => numOr0(r.wrongAdd) > 0 ? C.red : null },
      { label: 'Change Address', get: r => r.changeAdd, width: 70, align: 'c', num: true, color: r => numOr0(r.changeAdd) > 0 ? C.blue : null },
      { label: 'Other', get: r => r.other, width: 70, align: 'c', num: true, color: r => numOr0(r.other) > 0 ? C.purple : null },
      { label: 'Al Baha Abnormal', get: r => r.bahaAbn, width: 75, align: 'c', num: true, color: r => numOr0(r.bahaAbn) > 0 ? C.purple : null },
      { label: 'Abnormal Types at Al Baha', get: r => r.types, width: 220 },
      { label: 'All Delivery Outlets', get: r => r.deliveryOutlets, width: 220 },
      { label: 'All Scan Outlets', get: r => r.outlets, width: 240, excelOnly: true }
    ],
    cards: rows => [
      ['Waybills', rows.length, '#7f1d1d', '#fef2f2'],
      ['Zero Dispatch YES', rows.filter(r => r.zero === 'YES').length, '#991b1b', '#fee2e2'],
      ['Zero Dispatch NO', rows.filter(r => r.zero === 'NO').length, '#166534', '#dcfce7'],
      ['Al Baha Abnormal', rows.filter(r => numOr0(r.bahaAbn) > 0).length, '#5b21b6', '#ede9fe'],
      ['Errors', rows.filter(r => r.zero === 'ERROR').length, '#92400e', '#fef3c7']
    ]
  });

  let cancelled = false;
  ui.onClose(() => { cancelled = true; });

  // ===== SMART TOKEN FINDER =====
  function getCandidateTokens() {
    const HEX32_RE = /\b[a-f0-9]{32}\b/gi;
    const candidates = [];

    function add(token, keyName, score) {
      if (!token || typeof token !== "string") return;
      const clean = token.trim();
      if (/^[a-f0-9]{32}$/i.test(clean)) {
        candidates.push({ token: clean, key: keyName, score });
      }
    }

    function scanText(text, keyName, baseScore) {
      if (!text || typeof text !== "string") return;
      const matches = text.match(HEX32_RE);
      if (matches) {
        matches.forEach(m => add(m, keyName, baseScore));
      }
    }

    // 1. Scan Cookies
    if (document.cookie) {
      document.cookie.split(";").forEach(c => {
        const [k, v] = c.split("=");
        const score = /token|auth/i.test(k) ? 90 : 50;
        scanText(v, `cookie:${k.trim()}`, score);
      });
    }

    // 2. Scan Storage
    [localStorage, sessionStorage].forEach((store, isSession) => {
      const storeName = isSession ? "sessionStorage" : "localStorage";
      for (let i = 0; i < store.length; i++) {
        const key = store.key(i);
        const val = store.getItem(key);
        if (!val) continue;

        let score = 40;
        if (/authtoken|admin-token|jwt_token/i.test(key)) score = 100;
        else if (/token|auth/i.test(key)) score = 80;
        else if (/user|login/i.test(key)) score = 60;

        scanText(val, `${storeName}:${key}`, score);

        try {
          const parsed = JSON.parse(val);
          scanText(JSON.stringify(parsed), `${storeName}:${key}:json`, score);
        } catch (e) {}
      }
    });

    // Sort by best score & remove duplicates
    const unique = new Map();
    candidates
      .sort((a, b) => b.score - a.score)
      .forEach(c => {
        if (!unique.has(c.token)) unique.set(c.token, c);
      });

    return Array.from(unique.values());
  }

  let tokenList = getCandidateTokens();
  let activeToken = tokenList.length > 0 ? tokenList[0].token : null;
  if (tokenList.length) {
    ui.setToken('ok', 'Token detected (' + tokenList[0].key + ')');
    ui.log('Detected tokens: ' + tokenList.map(t => t.key + ' -> ' + t.token.slice(0, 8) + '...').join(', '));
  } else {
    ui.setToken('warn', 'Token auto-detect nahi hua (start par poocha jayega)');
  }

  const CONCURRENCY = 6;
  const makeHeaders = (token) => ({
    "accept": "application/json, text/plain, */*",
    "content-type": "application/json;charset=UTF-8",
    "authtoken": token,
    "lang": "en_US",
    "langtype": "EN"
  });

  function isAlBahaOutlet(name) {
    const s = String(name || "").toLowerCase();
    return s.includes("al baha") || s.includes("albaha") || s.includes("al-baha") || s.includes("الباحة");
  }

  function isDeliveryScan(type, desc) {
    const t = `${type || ""} ${desc || ""}`.toLowerCase();
    if (t.includes("station sending") || t.includes("station send")) return false;
    return t.includes("delivery scan") || t.includes("out for delivery") || t.includes("assigned for delivery");
  }

  function extractTraceRows(data) {
    const arrs = [];
    (function walk(n, d) {
      if (!n || d > 10) return;
      if (Array.isArray(n)) {
        if (n.length && typeof n[0] === "object") arrs.push(n);
        n.forEach(x => walk(x, d + 1));
        return;
      }
      if (typeof n === "object") Object.values(n).forEach(v => walk(v, d + 1));
    })(data, 0);
    if (!arrs.length) return [];
    let best = arrs[0], score = -1;
    for (const a of arrs) {
      const s = JSON.stringify(a).toLowerCase();
      let sc = a.length;
      if (s.includes("delivery scan")) sc += 100000;
      if (s.includes("al baha")) sc += 5000;
      if (sc > score) { score = sc; best = a; }
    }
    return best;
  }

  async function fetchAbnormal(tn, token) {
    const res = await fetch("https://gw.jtjms-sa.com/operatingplatform/abnormalPieceScanList/pageList", {
      method: "POST",
      headers: makeHeaders(token),
      credentials: "omit",
      body: JSON.stringify({ current: 1, size: 100, waybillId: tn, countryId: "1" })
    });
    if (res.status === 401) throw new Error("UNAUTHORIZED");
    if (!res.ok) throw new Error("HTTP_" + res.status);
    return res.json();
  }

  async function fetchTraceDelivery(tn, token) {
    try {
      const res = await fetch("https://gw.jtjms-sa.com/operatingplatform/read/waybill/trace", {
        method: "POST",
        headers: makeHeaders(token),
        credentials: "omit",
        body: JSON.stringify({
          keywordList: [tn],
          trackingTypeEnum: "WAYBILL",
          countryId: "1",
          source: 1
        })
      });
      if (!res.ok) return { bahaDelivery: 0, deliveryOutletsStr: "Trace failed", bahaSeen: false };

      const data = await res.json();
      const rows = extractTraceRows(data);

      let bahaDelivery = 0;
      let bahaSeen = false;
      const counts = {};

      for (const r of rows) {
        const outlet = r.scanNetworkName || r.networkName || r.stationName || r.siteName || "Unknown";
        const type = r.scanTypeName || r.scanType || r.statusName || r.status || "";
        const desc = r.desc || r.description || r.scanDescribe || r.content || "";

        if (isAlBahaOutlet(outlet)) bahaSeen = true;

        if (isDeliveryScan(type, desc)) {
          counts[outlet] = (counts[outlet] || 0) + 1;
          if (isAlBahaOutlet(outlet)) bahaDelivery++;
        }
      }

      const deliveryOutletsStr = Object.entries(counts)
        .sort((a, b) => b[1] - a[1])
        .map(([k, v]) => `${k} (${v})`)
        .join(", ") || "None";

      return { bahaDelivery, deliveryOutletsStr, bahaSeen, rows: rows.length };
    } catch (e) {
      return { bahaDelivery: 0, deliveryOutletsStr: "Error", bahaSeen: false, rows: 0 };
    }
  }

  async function fetchWithFallback(tn) {
    try {
      return await fetchAbnormal(tn, activeToken);
    } catch (err) {
      if (err.message === 'UNAUTHORIZED' && tokenList.length > 1) {
        for (const t of tokenList) {
          if (t.token === activeToken) continue;
          try {
            const d = await fetchAbnormal(tn, t.token);
            activeToken = t.token;
            ui.log('Switched to working token: ' + activeToken.slice(0, 8) + '...');
            return d;
          } catch (e) {}
        }
      }
      throw err;
    }
  }

  const fmt = o => Object.entries(o).sort((a, b) => b[1] - a[1]).map(([k, v]) => `${k} (${v})`).join(', ');

  async function processOne(tn) {
    try {
      const data = await fetchWithFallback(tn);
      if (data.code === 401) throw new Error('UNAUTHORIZED');

      if (data.code === 1 && data.data && data.data.records && data.data.records.length > 0) {
        const records = data.data.records;
        const alBahaRecords = records.filter(r => r.scanNetworkName && isAlBahaOutlet(r.scanNetworkName));

        let traceInfo = { bahaDelivery: 0, deliveryOutletsStr: 'None', bahaSeen: false, rows: 0 };
        if (alBahaRecords.length > 0) traceInfo = await fetchTraceDelivery(tn, activeToken);

        const typeCounts = {};
        alBahaRecords.forEach(r => { const t = r.abnormalPieceName || 'Unknown'; typeCounts[t] = (typeCounts[t] || 0) + 1; });
        const outletCounts = {};
        records.forEach(r => { const o = r.scanNetworkName || 'Unknown'; outletCounts[o] = (outletCounts[o] || 0) + 1; });

        const atAlBaha = alBahaRecords.length > 0 || traceInfo.bahaSeen;
        const zeroDispatch = atAlBaha && traceInfo.bahaDelivery === 0;
        ui.log(`${zeroDispatch ? 'ZERO' : 'ok  '} ${tn} | BahaDel=${traceInfo.bahaDelivery} | Abn=${alBahaRecords.length}`);

        return {
          tn, zero: zeroDispatch ? 'YES' : 'NO', bahaDel: traceInfo.bahaDelivery, deliveryOutlets: traceInfo.deliveryOutletsStr,
          total: records.length, ...reasonCounts(alBahaRecords), bahaAbn: alBahaRecords.length, types: fmt(typeCounts) || 'None',
          typeList: Object.keys(typeCounts), outlets: fmt(outletCounts)
        };
      }

      ui.log(`-- ${tn} | No abnormal`);
      return { tn, zero: 'NO', bahaDel: 0, deliveryOutlets: 'None', total: 0, noAnswer: 0, resch: 0, cancel: 0, wrongAdd: 0, changeAdd: 0, other: 0, bahaAbn: 0, types: 'No Abnormal Records', typeList: [], outlets: 'None' };
    } catch (err) {
      if (String(err.message || '').includes('UNAUTHORIZED')) throw err;
      ui.log('ERROR ' + tn + ': ' + (err.message || err), true);
      return { tn, zero: 'ERROR', bahaDel: 'ERROR', deliveryOutlets: '', total: 'ERROR', noAnswer: 'ERROR', resch: 'ERROR', cancel: 'ERROR', wrongAdd: 'ERROR', changeAdd: 'ERROR', other: 'ERROR', bahaAbn: 'ERROR', types: String(err.message || err), typeList: [], outlets: '' };
    }
  }

  ui.onStart(async function () {
    const bills = Array.from(new Set(ui.getInput().split(/[\n,\s]+/).map(s => s.trim()).filter(Boolean)));
    if (!bills.length) { ui.setMsg('Kam az kam ek tracking number paste karein.'); return; }
    if (!activeToken) {
      activeToken = prompt('Authtoken auto-detect nahi hua. Please paste karein:');
      if (!activeToken) { ui.setMsg('Token zaroori hai.'); return; }
      tokenList = [{ token: activeToken, key: 'manual', score: 100 }];
      ui.setToken('ok', 'Token set (manual)');
    }
    ui.setMsg('');
    ui.busy(true);

    const out = new Array(bills.length);
    let done = 0, idx = 0, authFailed = false;
    const t0 = Date.now();

    async function worker() {
      while (!cancelled && !authFailed) {
        const i = idx++;
        if (i >= bills.length) return;
        try { out[i] = await processOne(bills[i]); } catch (e) { authFailed = true; return; }
        done++;
        const el = (Date.now() - t0) / 1000;
        const eta = Math.max(0, Math.round((el / done) * (bills.length - done)));
        ui.progress(done, bills.length, `Processed ${done} / ${bills.length}  ·  ~${eta}s remaining`, 'Checked: ' + bills[i]);
      }
    }
    await Promise.all(Array.from({ length: Math.min(CONCURRENCY, bills.length) }, worker));

    ui.busy(false);
    if (cancelled) return;
    if (authFailed) {
      ui.setToken('bad', 'Token expire');
      ui.setMsg('Token expire ho gaya. Portal se log out karke dobara login karein, phir script chalayein.');
      return;
    }
    ui.progress(1, 1, `Completed ${out.length} waybills in ${((Date.now() - t0) / 1000).toFixed(1)}s`, '');
    ui.show(out.filter(Boolean));
  });
})();

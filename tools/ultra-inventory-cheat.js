(async function () {
  console.clear();
  console.log("%c⚡ FAST Version (Auto-Token Fix)", "color:#22c55e;font-weight:bold;font-size:14px");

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

  if (tokenList.length > 0) {
    console.log("🔑 Detected Tokens:", tokenList.map(t => `${t.key} -> ${t.token.slice(0, 8)}...`));
  }

  if (!activeToken) {
    activeToken = prompt("Authtoken auto-detect nahi hua. Please paste karein:");
    if (!activeToken) return alert("Token zaroori hai!");
  }

  console.log("🔑 Active Token in Use:", activeToken.slice(0, 12) + "...");

  const input = prompt("Tracking Numbers paste karein (ek line me ek):");
  if (!input) return;
  const trackingNumbers = input.split(/[\n,\s]+/).map(s => s.trim()).filter(Boolean);
  console.log("📦 Total Waybills:", trackingNumbers.length);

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

  async function processOne(tn, index, total) {
    try {
      let data;
      try {
        data = await fetchAbnormal(tn, activeToken);
      } catch (err) {
        // Token Fallback Retry Logic
        if (err.message === "UNAUTHORIZED" && tokenList.length > 1) {
          console.warn(`⚠️ Token ${activeToken.slice(0, 8)}... failed. Trying fallback token...`);
          for (let tObj of tokenList) {
            if (tObj.token !== activeToken) {
              try {
                data = await fetchAbnormal(tn, tObj.token);
                activeToken = tObj.token; // Switch active token on success
                console.log(`✅ Switched to working token: ${activeToken.slice(0, 8)}...`);
                break;
              } catch (e) {}
            }
          }
        }
        if (!data) throw err;
      }

      if (data.code === 401) throw new Error("UNAUTHORIZED");

      if (data.code === 1 && data.data && data.data.records && data.data.records.length > 0) {
        const records = data.data.records;

        const alBahaRecords = records.filter(r =>
          r.scanNetworkName && isAlBahaOutlet(r.scanNetworkName)
        );

        let traceInfo = { bahaDelivery: 0, deliveryOutletsStr: "None", bahaSeen: false, rows: 0 };
        if (alBahaRecords.length > 0) {
          traceInfo = await fetchTraceDelivery(tn, activeToken);
        }

        const abnormalTypeCounts = {};
        alBahaRecords.forEach(r => {
          const type = r.abnormalPieceName || "Unknown";
          abnormalTypeCounts[type] = (abnormalTypeCounts[type] || 0) + 1;
        });

        const outletCounts = {};
        records.forEach(r => {
          const o = r.scanNetworkName || "Unknown";
          outletCounts[o] = (outletCounts[o] || 0) + 1;
        });

        const abnormalTypesStr = Object.entries(abnormalTypeCounts)
          .sort((a, b) => b[1] - a[1])
          .map(([k, v]) => `${k} (${v})`)
          .join(", ") || "None";

        const outletsStr = Object.entries(outletCounts)
          .sort((a, b) => b[1] - a[1])
          .map(([k, v]) => `${k} (${v})`)
          .join(", ");

        const atAlBaha = alBahaRecords.length > 0 || traceInfo.bahaSeen;
        const zeroDispatch = atAlBaha && traceInfo.bahaDelivery === 0;

        console.log(
          `${zeroDispatch ? "🔴" : "🟢"} [${index + 1}/${total}] ${tn} | BahaDel=${traceInfo.bahaDelivery} | Abn=${alBahaRecords.length}`
        );

        return {
          "Tracking Number": tn,
          "Zero Dispatch at Al Baha?": zeroDispatch ? "YES" : "NO",
          "Al Baha Delivery Scans": traceInfo.bahaDelivery,
          "All Delivery Outlets (with count)": traceInfo.deliveryOutletsStr,
          "Total Abnormal Records": records.length,
          "Al Baha Abnormal Count": alBahaRecords.length,
          "Abnormal Types at Al Baha": abnormalTypesStr,
          "All Scan Outlets (with count)": outletsStr
        };
      }

      console.log(`⚪ [${index + 1}/${total}] ${tn} | No abnormal`);
      return {
        "Tracking Number": tn,
        "Zero Dispatch at Al Baha?": "NO",
        "Al Baha Delivery Scans": 0,
        "All Delivery Outlets (with count)": "None",
        "Total Abnormal Records": 0,
        "Al Baha Abnormal Count": 0,
        "Abnormal Types at Al Baha": "No Abnormal Records",
        "All Scan Outlets (with count)": "None"
      };
    } catch (err) {
      console.error(`❌ [${index + 1}/${total}] ${tn}`, err.message || err);
      if (String(err.message || "").includes("UNAUTHORIZED")) throw err;
      return {
        "Tracking Number": tn,
        "Zero Dispatch at Al Baha?": "ERROR",
        "Al Baha Delivery Scans": "ERROR",
        "All Delivery Outlets (with count)": "",
        "Total Abnormal Records": "ERROR",
        "Al Baha Abnormal Count": "ERROR",
        "Abnormal Types at Al Baha": String(err.message || err),
        "All Scan Outlets (with count)": ""
      };
    }
  }

  // ===== PARALLEL QUEUE =====
  const summary = new Array(trackingNumbers.length);
  let doneCount = 0;
  const startedAt = Date.now();

  async function worker(startId) {
    for (let i = startId; i < trackingNumbers.length; i += CONCURRENCY) {
      const tn = trackingNumbers[i];
      summary[i] = await processOne(tn, i, trackingNumbers.length);
      doneCount++;
      if (doneCount % 10 === 0 || doneCount === trackingNumbers.length) {
        const sec = ((Date.now() - startedAt) / 1000).toFixed(1);
        console.log(` Progressive: ${doneCount}/${trackingNumbers.length} done | ${sec}s`);
      }
    }
  }

  try {
    const workers = [];
    for (let w = 0; w < Math.min(CONCURRENCY, trackingNumbers.length); w++) {
      workers.push(worker(w));
    }
    await Promise.all(workers);
  } catch (e) {
    if (String(e.message || "").includes("UNAUTHORIZED")) {
      alert("Token Expire ho gaya hai. System se Log out karke dobara Login karein, phir script chalayein.");
      return;
    }
    throw e;
  }

  // ===== Excel export =====
  function xmlEscape(v) {
    return String(v ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function toExcel(arr) {
    const hdrs = Object.keys(arr[0] || {});
    let xml = '<?xml version="1.0"?><?mso-application progid="Excel.Sheet"?>';
    xml += '<Workbook xmlns="urn:schemas-microsoft-com:office:spreadsheet" xmlns:ss="urn:schemas-microsoft-com:office:spreadsheet">';
    xml += '<Styles>';
    xml += '<Style ss:ID="hdr"><Font ss:Bold="1"/><Interior ss:Color="#E5E7EB" ss:Pattern="Solid"/></Style>';
    xml += '<Style ss:ID="red"><Font ss:Bold="1" ss:Color="#7F1D1D"/><Interior ss:Color="#FCA5A5" ss:Pattern="Solid"/></Style>';
    xml += '</Styles><Worksheet ss:Name="Report"><Table>';

    xml += '<Row>';
    hdrs.forEach(h => { xml += `<Cell ss:StyleID="hdr"><Data ss:Type="String">${xmlEscape(h)}</Data></Cell>`; });
    xml += '</Row>';

    arr.forEach(row => {
      const red = row["Zero Dispatch at Al Baha?"] === "YES";
      xml += `<Row${red ? ' ss:StyleID="red"' : ""}>`;
      hdrs.forEach(h => {
        const val = row[h];
        const pureNum = typeof val === "number" || (/^-?\d+$/.test(String(val ?? "").trim()));
        if (pureNum) xml += `<Cell><Data ss:Type="Number">${xmlEscape(val)}</Data></Cell>`;
        else xml += `<Cell><Data ss:Type="String">${xmlEscape(val)}</Data></Cell>`;
      });
      xml += '</Row>';
    });

    xml += '</Table></Worksheet></Workbook>';
    return xml;
  }

  const finalRows = summary.filter(Boolean);
  const ts = new Date().toISOString().slice(0, 19).replace(/[:T]/g, "-");
  const blob = new Blob([toExcel(finalRows)], { type: "application/vnd.ms-excel;charset=utf-8;" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = `AlBaha_FAST_${ts}.xls`;
  a.click();

  const sec = ((Date.now() - startedAt) / 1000).toFixed(1);
  const yes = finalRows.filter(x => x["Zero Dispatch at Al Baha?"] === "YES").length;

  console.log(`✅ DONE in ${sec}s`);
  console.table(finalRows);
  alert(`⚡ Fast Done!\n\nTotal: ${finalRows.length}\nZero Dispatch YES: ${yes}\nTime: ${sec} sec`);
})();
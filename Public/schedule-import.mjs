// Reads the weekly "All Schedule" PDF (printed from the store's scheduling site) into DC SH!FTZ's schedule format.
// Runs in the browser; pdf.js (Apache-2.0, Mozilla) is bundled in /vendor/pdfjs and only loads when a manager uploads.
//
// The PDF has one column per day: a heading ("Monday" over "12/07/2026"), then repeated entries of
//   "Last, First" / "08:30A-03:30P" / "BUDTENDER"   (a shift)
//   "Last, First" / "TIME OFF PTO" / "All Day"      (time off)
// plus section labels such as ONLINE, RECEPTION or TIME OFF. Columns continue onto the next page.
// A day whose heading isn't on the page (e.g. Sunday cut off at the right edge) is reported as missing.

const DAYS = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"];
const TIME = /^(\d{1,2}):(\d{2})\s*([AP])M?\s*-\s*(\d{1,2}):(\d{2})\s*([AP])M?$/i;
const DATE = /^(\d{2})\/(\d{2})\/(\d{4})$/;

const to24 = (h, m, ap) => { h = Number(h) % 12 + (/p/i.test(ap) ? 12 : 0); return String(h).padStart(2, "0") + ":" + m; };
const iso = (m) => m[3] + "-" + m[1] + "-" + m[2];
const addDays = (ds, n) => { const d = new Date(ds + "T12:00:00Z"); d.setUTCDate(d.getUTCDate() + n); return d.toISOString().slice(0, 10); };
// "Paramo Zamudio, Juana" -> "Juana Paramo Zamudio"
export const displayName = (raw) => { const i = raw.indexOf(","); return i < 0 ? raw.trim() : (raw.slice(i + 1).trim() + " " + raw.slice(0, i).trim()).trim(); };

// pages: [{ items: [{ str, x, y, w }] }] in PDF units (y grows upward).
export function parseSchedule(pages) {
  // 1. day columns, from the headings
  const cols = [];
  pages.forEach((pg, pi) => {
    for (const h of pg.items) {
      const day = DAYS.indexOf(h.str.trim()); if (day < 0 || cols.some(c => c.day === day)) continue;
      const hc = h.x + h.w / 2;
      const d = pg.items.find(it => DATE.test(it.str.trim()) && Math.abs(it.x + it.w / 2 - hc) < 35 && h.y - it.y > 0 && h.y - it.y < 20);
      if (!d) continue;
      cols.push({ day, date: iso(DATE.exec(d.str.trim())), x: d.x + d.w / 2, page: pi, top: d.y });
    }
  });
  if (!cols.length) throw new Error("This doesn't look like the weekly schedule PDF. No day headings (Monday 12/07/2026…) were found.");
  cols.sort((a, b) => a.x - b.x);
  const gaps = cols.slice(1).map((c, i) => c.x - cols[i].x).sort((a, b) => a - b);
  const span = gaps.length ? gaps[Math.floor(gaps.length / 2)] : 87;
  const headTop = Math.max(...cols.map(c => c.top)); // anything at or above the date row on the heading page is page header

  // 2. text lines per column, top to bottom, page after page
  const lines = cols.map(() => []);
  pages.forEach((pg, pi) => {
    const per = cols.map(() => []);
    for (const it of pg.items) {
      const s = it.str.replace(/\s+/g, " ").trim(); if (!s) continue;
      if (pi === cols[0].page && it.y >= headTop - 2) continue;
      const cx = it.x + it.w / 2;
      let best = -1, dist = Infinity;
      cols.forEach((c, i) => { const dd = Math.abs(c.x - cx); if (dd < dist) { dist = dd; best = i; } });
      if (dist > span * 0.45) continue; // outside every column (e.g. a cut-off day at the page edge)
      per[best].push({ s, x: it.x, y: it.y });
    }
    per.forEach((arr, i) => {
      arr.sort((a, b) => b.y - a.y || a.x - b.x);
      const out = [];
      for (const it of arr) { const last = out[out.length - 1]; if (last && Math.abs(last.y - it.y) < 2) last.s += " " + it.s; else out.push({ ...it }); }
      lines[i].push(...out.map(o => o.s));
    });
  });

  // 3. entries
  const days = {};
  cols.forEach((c, i) => {
    const shifts = [], off = [], seen = new Set();
    let cur = null;
    const flush = () => {
      if (!cur) return;
      const name = displayName(cur.raw);
      if (cur.kind === "shift") { const k = name + "|" + cur.start + "|" + cur.end; if (!seen.has(k)) { seen.add(k); shifts.push([name, cur.start, cur.end, cur.role || ""]); } }
      else if (cur.kind === "off") off.push(cur.start ? [name, cur.type, cur.start, cur.end] : [name, cur.type]);
      cur = null;
    };
    for (const s of lines[i]) {
      const t = TIME.exec(s);
      if (cur && cur.wait === "time" && t) { Object.assign(cur, { kind: "shift", start: to24(t[1], t[2], t[3]), end: to24(t[4], t[5], t[6]), wait: "role" }); continue; }
      if (cur && cur.wait === "time" && /^TIME OFF\b/i.test(s)) { Object.assign(cur, { kind: "off", type: s.replace(/^TIME OFF\s*/i, "") || "Time off", wait: "when" }); continue; }
      if (cur && cur.wait === "when") { if (t) Object.assign(cur, { start: to24(t[1], t[2], t[3]), end: to24(t[4], t[5], t[6]) }); cur.wait = null; if (t || /^all day$/i.test(s)) continue; }
      if (/^[^,]{1,60},\s*\S/.test(s) && !t) { flush(); cur = { raw: s, wait: "time" }; continue; }
      if (cur && cur.wait === "role") { cur.role = s; cur.wait = null; continue; }
      // otherwise a section label (ONLINE, RECEPTION, TIME OFF…) or a stray line: ignore
    }
    flush();
    shifts.sort((a, b) => a[1].localeCompare(b[1]) || a[0].localeCompare(b[0]));
    off.sort((a, b) => a[0].localeCompare(b[0]));
    days[c.date] = { shifts, off };
  });

  const first = cols[0];
  const weekStart = addDays(first.date, -first.day);
  const found = new Set(cols.map(c => c.day));
  const missing = DAYS.filter((_, i) => !found.has(i));
  for (const c of cols) if (addDays(weekStart, c.day) !== c.date) throw new Error("The dates in this PDF don't line up as one Monday–Sunday week.");
  return { weekStart, days, missing };
}

export async function readSchedulePdf(file) {
  const pdfjs = await import("./vendor/pdfjs/pdf.min.mjs");
  pdfjs.GlobalWorkerOptions.workerSrc = new URL("./vendor/pdfjs/pdf.worker.min.mjs", import.meta.url).href;
  const doc = await pdfjs.getDocument({ data: new Uint8Array(await file.arrayBuffer()) }).promise;
  const pages = [];
  for (let p = 1; p <= Math.min(doc.numPages, 12); p++) {
    const tc = await (await doc.getPage(p)).getTextContent();
    pages.push({ items: tc.items.filter(it => typeof it.str === "string").map(it => ({ str: it.str, x: it.transform[4], y: it.transform[5], w: it.width })) });
  }
  return parseSchedule(pages);
}

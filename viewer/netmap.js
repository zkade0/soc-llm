(() => {
// Competition network map viewer. Data: netmap.py output (format 1), listed in events.json or opened as a file.
let N = [], E = [], byId = new Map(), ringTeams = [], infra = [], META = {}, INC = {};
function ingest(doc) {
N = doc.nodes.map(([id, role, team, ips, conns, tt, ev, svc]) => ({ id, role, team, ips, conns, tt, ev, svc, adj: [] }));
byId = new Map(N.map(n => [n.id, n]));
E = []; META = doc.meta || {}; INC = doc.incidents || {};  // optional: review.py verdicts per team host
for (const [s, t, c, b] of doc.edges) {
  const a = byId.get(s), z = byId.get(t);
  if (!a || !z) continue;
  const e = { s: a, t: z, c, b };
  const roles = [a.role, z.role];
  e.layer = roles.some(r => r === 'red' || r === 'c2' || r === 'red-rotating') ? 'attack'
    : roles.includes('scoring') ? 'scoring' : roles.includes('internet') ? 'internet' : roles.includes('other') ? 'other' : 'internal';
  e.c2 = roles.includes('c2');
  E.push(e); a.adj.push(e); z.adj.push(e);
}
// the ring = team networks that look like competing teams (numbered, 3+ real hosts); the rest goes to "other internal"
const counts = {};
N.forEach(n => { if (n.role === 'team' && typeof n.team === 'number') counts[n.team] = (counts[n.team] || 0) + 1; });
ringTeams = Object.keys(counts).map(Number).filter(t => counts[t] >= 3).sort((a, b) => a - b);
infra = N.filter(n => n.role === 'team' && !ringTeams.includes(n.team));
}
const COLL = { INTERNET: 'Internet', SCORING: 'Scoring engine', OTHER: 'Other outside hosts', 'RED-ROTATING': 'Red team, rotating sources' };
const ROLE = { team: 'Team host', red: 'Red team', c2: 'C2 / payload server', 'red-rotating': 'Red team (rotating)', scoring: 'Scoring engine', internet: 'Internet', other: 'Other outside' };
const fmt = x => x.toLocaleString('en-US');
const oct = ip => +ip.split('.').pop();

// ---- summary chips
const chip = (color, text) => `<span class="chip"><i class="dot" style="background:var(${color})"></i>${text}</span>`;
function chips() {
const teamHosts = N.filter(n => n.role === 'team').length;
const g = id => byId.get(id) || { ips: 0 };
document.getElementById('chips').innerHTML = [
  chip('--team', `${fmt(teamHosts)} team hosts · ${ringTeams.length} team networks`),
  chip('--red', `${N.filter(n => n.role === 'red').length} red-team hosts + ${fmt(g('RED-ROTATING').ips)} rotating`),
  chip('--c2', `${N.filter(n => n.role === 'c2').length} C2 / payload`),
  chip('--net', `${fmt(g('INTERNET').ips)} internet IPs`),
].join('');
}

// ---- layout
const cv = document.getElementById('map'), ctx = cv.getContext('2d'), stage = document.getElementById('stage');
let W = 800, H = 800, sel = null, hover = null;
const clusters = [];
function layout() {
  const w = cv.clientWidth; W = w; H = Math.max(420, Math.min(w, 860));
  const dpr = window.devicePixelRatio || 1;
  cv.style.height = H + 'px'; cv.width = Math.round(W * dpr); cv.height = Math.round(H * dpr);
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  const cx = W / 2, cy = H / 2, R = Math.min(W, H) * 0.37, small = Math.min(W, H) < 560;
  clusters.length = 0;
  const grid = (list, x0, y0, cell, r, label, lx, ly) => {
    const cols = Math.ceil(Math.sqrt(list.length)), rows = Math.ceil(list.length / cols);
    list.sort((a, b) => oct(a.id) - oct(b.id)).forEach((n, i) => {
      n.x = x0 + ((i % cols) - (cols - 1) / 2) * cell; n.y = y0 + (Math.floor(i / cols) - (rows - 1) / 2) * cell; n.r = r;
    });
    clusters.push({ x: x0, y: y0, w: cols * cell + 8, h: rows * cell + 8, label, lx, ly });
  };
  ringTeams.forEach((t, i) => {
    const a = -Math.PI / 2 + i * 2 * Math.PI / ringTeams.length;
    const hosts = N.filter(n => n.role === 'team' && n.team === t);
    const dense = hosts.length > 30, cell = dense ? (small ? 2.6 : 4.2) : (small ? 6 : 10), r = dense ? (small ? 0.9 : 1.5) : (small ? 1.9 : 3.2);
    const x = cx + R * Math.cos(a), y = cy + R * Math.sin(a);
    const lr = R + (dense ? (small ? 30 : 48) : (small ? 18 : 30));
    grid(hosts, x, y, cell, r, 'T' + t, cx + lr * Math.cos(a), cy + lr * Math.sin(a));
  });
  if (infra.length) grid(infra, W * 0.09 + 10, H - 40, small ? 6 : 10, small ? 1.9 : 3.2, 'Other internal', W * 0.09 + 10, H - 72);
  const place = (list, rad, r) => list.forEach((n, i) => { const a = -Math.PI / 2 + (i + 0.5) * 2 * Math.PI / list.length; n.x = cx + rad * Math.cos(a); n.y = cy + rad * Math.sin(a); n.r = r; });
  place(N.filter(n => n.role === 'c2').sort((a, b) => b.conns - a.conns), R * 0.17, small ? 4.5 : 6.5);
  place(N.filter(n => n.role === 'red').sort((a, b) => b.conns - a.conns), R * 0.42, small ? 3.8 : 5.5);
  const fixed = { 'RED-ROTATING': [cx, cy], SCORING: [44, 50], INTERNET: [W - 44, 50], OTHER: [W - 44, H - 44] };
  for (const [id, [x, y]] of Object.entries(fixed)) { const n = byId.get(id); if (n) Object.assign(n, { x, y, r: small ? 7 : 10 }); }
}

// ---- drawing
let C = {};
const readColors = () => { const s = getComputedStyle(document.documentElement); for (const k of ['bg', 'panel', 'ink', 'muted', 'line', 'grid', 'team', 'red', 'c2', 'score', 'net', 'other', 'edge']) C[k] = s.getPropertyValue('--' + k).trim(); };
const colorOf = n => ({ team: C.team, red: C.red, c2: C.c2, 'red-rotating': C.red, scoring: C.score, internet: C.net, other: C.other })[n.role];
const layers = () => Object.fromEntries(['attack', 'internal', 'scoring', 'internet', 'other'].map(k => [k, document.getElementById('l-' + k).checked]));
function curve(a, b, color, alpha, lw) {
  const mx = (a.x + b.x) / 2, my = (a.y + b.y) / 2, px = mx + (W / 2 - mx) * 0.25, py = my + (H / 2 - my) * 0.25;
  ctx.globalAlpha = alpha; ctx.strokeStyle = color; ctx.lineWidth = lw;
  ctx.beginPath(); ctx.moveTo(a.x, a.y); ctx.quadraticCurveTo(px, py, b.x, b.y); ctx.stroke();
}
function shape(n) {
  ctx.fillStyle = colorOf(n);
  const r = n.r;
  if (n.role === 'c2') { ctx.beginPath(); ctx.moveTo(n.x, n.y - r * 1.3); ctx.lineTo(n.x + r * 1.3, n.y); ctx.lineTo(n.x, n.y + r * 1.3); ctx.lineTo(n.x - r * 1.3, n.y); ctx.closePath(); ctx.fill(); }
  else if (['scoring', 'internet', 'other', 'red-rotating'].includes(n.role)) { ctx.beginPath(); ctx.roundRect(n.x - r, n.y - r, 2 * r, 2 * r, 3); ctx.fill(); }
  else { ctx.beginPath(); ctx.arc(n.x, n.y, r, 0, 2 * Math.PI); ctx.fill(); }
}
function draw() {
  readColors();
  ctx.globalAlpha = 1; ctx.fillStyle = C.panel; ctx.fillRect(0, 0, W, H);
  ctx.font = `600 ${W < 560 ? 10 : 12}px "Barlow Condensed", "Arial Narrow", sans-serif`; ctx.textAlign = 'center'; ctx.textBaseline = 'middle';
  for (const k of clusters) {
    ctx.fillStyle = C.grid; ctx.beginPath(); ctx.roundRect(k.x - k.w / 2, k.y - k.h / 2, k.w, k.h, 4); ctx.fill();
    ctx.fillStyle = C.muted; ctx.fillText(k.label, k.lx, k.ly);
  }
  const L = layers(), focus = sel;
  const edges = focus ? focus.adj : E.filter(e => L[e.layer]);
  const maxc = Math.log10(1 + Math.max(1, ...edges.map(e => e.c)));
  for (const e of edges) {
    const w = Math.log10(1 + e.c) / maxc;
    const col = e.layer === 'attack' ? (e.c2 ? C.c2 : C.red) : C.edge;
    curve(e.s, e.t, col, focus ? 0.25 + 0.6 * w : (e.layer === 'attack' ? 0.08 + 0.35 * w : 0.05 + 0.2 * w), 0.4 + 2.2 * w);
  }
  ctx.globalAlpha = 1;
  const near = focus ? new Set(focus.adj.map(e => e.s === focus ? e.t : e.s)) : null;
  for (const n of N) { ctx.globalAlpha = !focus || n === focus || near.has(n) ? 1 : 0.25; shape(n); }
  ctx.globalAlpha = 1;
  ctx.font = `500 ${W < 560 ? 9 : 11}px "JetBrains Mono", ui-monospace, monospace`; ctx.fillStyle = C.ink;
  for (const n of N) {
    if (n.role === 'red' || n.role === 'c2') { if (W >= 560 || n.role === 'c2') ctx.fillText(n.id, n.x, n.y + n.r + 9); }
    else if (COLL[n.id]) { ctx.fillText(COLL[n.id], n.x + (n.x > W / 2 ? -1 : n.x < W / 3 ? 1 : 0) * 0, n.y + n.r + 12); }
  }
  ctx.lineWidth = 1.6; ctx.strokeStyle = C.red;  // compromised hosts (incident review): red ring
  for (const n of N) if (INC[n.id] && INC[n.id].compromised === 'yes') { ctx.beginPath(); ctx.arc(n.x, n.y, n.r + 2.2, 0, 2 * Math.PI); ctx.stroke(); }
  for (const n of [hover, sel]) if (n) { ctx.strokeStyle = C.ink; ctx.lineWidth = 1.5; ctx.beginPath(); ctx.arc(n.x, n.y, n.r + 4, 0, 2 * Math.PI); ctx.stroke(); }
}

// ---- interaction
function pick(x, y) {
  let best = null, bd = Infinity;
  for (const n of N) { const d = Math.hypot(n.x - x, n.y - y); const lim = Math.max(7, n.r + 4); if (d < lim && d < bd) { bd = d; best = n; } }
  return best;
}
const tip = document.getElementById('tip');
cv.addEventListener('mousemove', ev => {
  const b = cv.getBoundingClientRect(), x = ev.clientX - b.left, y = ev.clientY - b.top, n = pick(x, y);
  if (n !== hover) { hover = n; draw(); }
  if (n) { tip.hidden = false; tip.textContent = `${COLL[n.id] || n.id} · ${ROLE[n.role]} · ${fmt(n.conns)} conns`; tip.style.left = Math.min(x + 14, W - tip.offsetWidth - 6) + 'px'; tip.style.top = (y + 52) + 'px'; }
  else tip.hidden = true;
});
cv.addEventListener('mouseleave', () => { hover = null; tip.hidden = true; draw(); });
cv.addEventListener('click', ev => { const b = cv.getBoundingClientRect(); select(pick(ev.clientX - b.left, ev.clientY - b.top)); });
document.querySelectorAll('.bar input[type=checkbox]').forEach(i => i.addEventListener('change', draw));
document.getElementById('find').addEventListener('submit', ev => {
  ev.preventDefault();
  const q = document.getElementById('q').value.trim(), n = byId.get(q);
  if (n) select(n); else panelMsg(`${q || 'That address'} is not shown as its own host. It never started or answered 10 connections, or it is part of a collapsed group (rotating red-team sources, scoring engine, Internet or other outside hosts).`);
});

// ---- panel
const panel = document.getElementById('panel');
const pretty = k => k.startsWith('tool:') ? `${k.slice(5)} user-agent` : k.startsWith('alert:') ? `Suricata: ${k.slice(6)}`
  : k === 'c2:http-post-443-target' ? 'target of HTTP POST on port 443 (C2 pattern)' : k === 'c2:non-http-on-80-target' ? 'non-HTTP traffic on port 80 (C2 pattern)'
  : k.startsWith('c2:beacon-target-of-') ? `regular beacon target of ${k.split('-').pop()} hosts` : k === 'received-attack-response' ? 'received leaked data (Suricata ATTACK_RESPONSE)'
  : k === 'served-executable' ? 'served executables to team hosts' : k;
const esc = s => String(s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' })[c]);
function panelMsg(html) { panel.innerHTML = `<p class="note">${html}</p>` + intro(); }
function intro() {
  const top = N.filter(n => n.role === 'red' || n.role === 'c2').sort((a, b) => b.conns - a.conns).slice(0, 8);
  return `<div><p class="lbl">How to read it</p><p class="note" style="color:var(--ink)">Each outer cluster is one team network (${ringTeams.length ? 'T' + ringTeams[0] + ' to T' + ringTeams[ringTeams.length - 1] : 'none found'}), one dot per real machine. Red-team hosts sit inside the ring and C2 / payload servers (diamonds) at the centre. Lines show who talked to whom; thicker means more connections.</p></div>
  <div><p class="lbl">Busiest red-team and C2 hosts</p><ul class="plain">${top.map(n => `<li><button class="peer" data-id="${esc(n.id)}">${esc(n.id)}</button><span>${ROLE[n.role]}</span></li>`).join('')}</ul></div>`;
}
function select(n) {
  sel = n; draw();
  if (!n) { panel.innerHTML = intro(); return; }
  const peers = n.adj.map(e => ({ p: e.s === n ? e.t : e.s, c: e.c, out: e.s === n })).sort((a, b) => b.c - a.c).slice(0, 12);
  const ev = Object.entries(n.ev || {});
  panel.innerHTML = `
    <div><p class="lbl">${n.role === 'team' ? (typeof n.team === 'number' ? 'Team ' + n.team : 'Internal') : 'Outside host'}</p>
      <h2><span class="${COLL[n.id] ? '' : 'mono'}">${esc(COLL[n.id] || n.id)}</span></h2>
      <span class="pill" style="background:${colorOf(n)}">${ROLE[n.role]}</span></div>
    <dl class="kv">
      ${n.ips > 1 ? `<dt>Addresses</dt><dd>${fmt(n.ips)}</dd>` : ''}
      <dt>Connections</dt><dd>${fmt(n.conns)}</dd>
      <dt>Teams reached</dt><dd>${n.tt}</dd>
      <dt>Linked hosts</dt><dd>${fmt(n.adj.length)}</dd>
    </dl>
    ${INC[n.id] ? `<div><p class="lbl">Incident review (Qwen3.8-27B)</p><dl class="kv">
      <dt>Verdict</dt><dd><strong>${esc(INC[n.id].compromised)}</strong> (confidence ${esc(INC[n.id].confidence)})</dd>
      ${INC[n.id].first_evidence_time ? `<dt>First evidence</dt><dd>${esc(INC[n.id].first_evidence_time)} UTC</dd>` : ''}
      ${INC[n.id].initial_access ? `<dt>Access</dt><dd>${esc(INC[n.id].initial_access)}</dd>` : ''}
      ${INC[n.id].c2 ? `<dt>C2</dt><dd>${esc(INC[n.id].c2)}</dd>` : ''}</dl>
      <p class="note" style="color:var(--ink)">${esc(INC[n.id].summary || '')}</p></div>` : ''}
    ${n.svc && n.svc.length ? `<div><p class="lbl">Services it answered on</p><p class="mono" style="margin:0">${n.svc.map(esc).join(' · ')}</p></div>` : ''}
    ${ev.length ? `<div><p class="lbl">Evidence</p><ul class="plain">${ev.map(([k, v]) => `<li><span>${esc(pretty(k))}</span><span>${k.startsWith('c2:beacon') ? '' : fmt(v)}</span></li>`).join('')}</ul></div>` : ''}
    <div><p class="lbl">Top peers</p><ul class="plain">${peers.map(({ p, c, out }) => `<li><button class="peer" data-id="${esc(p.id)}">${esc(COLL[p.id] || p.id)}</button><span>${out ? '→' : '←'} ${fmt(c)}</span></li>`).join('')}</ul></div>
    <button class="peer" data-id="">Clear selection</button>`;
}
panel.addEventListener('click', ev => { const b = ev.target.closest('button.peer'); if (b) select(b.dataset.id ? byId.get(b.dataset.id) : null); });

// ---- loading
const status = document.getElementById('status'), picker = document.getElementById('event');
const redraw = () => { if (N.length) { layout(); draw(); } };
function load(doc, label) {
  if (!doc || doc.format !== 1 || !Array.isArray(doc.nodes)) { status.textContent = `${label} is not a netmap.py file (format 1).`; return; }
  ingest(doc); sel = hover = null;
  const name = META.name || label;
  document.getElementById('title').textContent = name + ' Network Map';
  document.title = name + ' Network Map';
  document.getElementById('sub').textContent = `${META.date ? META.date + '. ' : ''}Every host that talked or served traffic, grouped by team network (${META.team_net || 'team networks'}), with roles inferred from Zeek and Suricata evidence. Click any host.`;
  status.textContent = `${fmt(N.length)} hosts, ${fmt(E.length)} links`;
  chips(); select(null); redraw();
}
async function fetchEvent(e) {
  status.textContent = `Loading ${e.name}…`;
  try { const r = await fetch(e.file); if (!r.ok) throw new Error(r.status); load(await r.json(), e.name); }
  catch (err) { status.textContent = `Couldn't load ${e.file} (${err.message}). Serve this folder over HTTP, or open the file with the button.`; }
}
let EVENTS = [];
picker.addEventListener('change', () => { const e = EVENTS.find(x => x.id === picker.value); if (e) fetchEvent(e); });
const readFile = f => f.text().then(t => load(JSON.parse(t), f.name)).catch(() => { status.textContent = `${f.name} is not valid JSON.`; });
document.getElementById('file').addEventListener('change', ev => { const f = ev.target.files[0]; if (f) readFile(f); });
document.addEventListener('dragover', ev => { ev.preventDefault(); stage.classList.add('drop'); });
document.addEventListener('dragleave', () => stage.classList.remove('drop'));
document.addEventListener('drop', ev => { ev.preventDefault(); stage.classList.remove('drop'); const f = ev.dataTransfer.files[0]; if (f) readFile(f); });

// ---- boot
new ResizeObserver(redraw).observe(stage);
matchMedia('(prefers-color-scheme: dark)').addEventListener('change', () => N.length && draw());
new MutationObserver(() => N.length && draw()).observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] });
document.fonts && document.fonts.ready.then(() => N.length && draw());
panel.innerHTML = '<p class="note">Choose an event, or open a netmap file.</p>';
fetch('events.json').then(r => r.json()).then(list => {
  EVENTS = list;
  picker.innerHTML = list.map(e => `<option value="${esc(e.id)}">${esc(e.name)}${e.date ? ' · ' + esc(e.date) : ''}</option>`).join('');
  const want = location.hash.slice(1), first = list.find(e => e.id === want) || list[list.length - 1];
  if (first) { picker.value = first.id; fetchEvent(first); }
}).catch(() => { picker.innerHTML = '<option>no events.json</option>'; status.textContent = 'No event list found. Open a netmap file, or serve this folder over HTTP.'; });
})();

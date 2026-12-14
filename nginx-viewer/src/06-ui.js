/* ============================================================
 * APP STATE
 * ============================================================ */
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));
const STORE_KEY = 'nginxViewer.v1';

const state = {
  files: {}, main: 'nginx.conf', active: 'nginx.conf', presetId: null,
  model: null, lint: [], sel: null, tab: 'topology',
  codeFile: null, expanded: new Set(), sim: null, search: '', searchHits: null, topoSel: null,
};

function toast(msg) {
  const t = $('#toast'); t.textContent = msg; t.classList.remove('hidden');
  clearTimeout(toast._t); toast._t = setTimeout(() => t.classList.add('hidden'), 2200);
}
function save() {
  try { localStorage.setItem(STORE_KEY, JSON.stringify({ files: state.files, main: state.main, active: state.active, presetId: state.presetId, fs: $('#simFs').value })); } catch (e) { /* storage full or disabled */ }
}
function loadPreset(id) {
  const p = PRESETS.find(x => x.id === id) || PRESETS[0];
  state.files = JSON.parse(JSON.stringify(p.files));
  state.main = p.main; state.active = p.main; state.presetId = p.id;
  state.sel = null; state.expanded = new Set(); state.sim = null; state.codeFile = p.main;
  $('#simFs').value = p.fs || '';
  if (p.samples && p.samples[0]) { $('#simMethod').value = p.samples[0][0]; $('#simUrl').value = p.samples[0][1]; }
  $('#presetSel').value = p.id;
  $('#simOut').innerHTML = '<div class="text-slate-500">Enter a URL and press <b>Simulate request</b>.</div>';
  renderSamples();
  refreshEditor();
  analyze();
}

/* ============================================================
 * ANALYZE
 * ============================================================ */
function analyze() {
  const t0 = performance.now();
  state.model = buildModel(state.files, state.main);
  state.lint = lintConfig(state.model);
  if (state.sel != null) {
    // keep selection if a node at the same file:line still exists
    const old = state.selRef;
    const n = old && state.model.allNodes.find(x => x.file === old.file && x.line === old.line && x.name === old.name);
    state.sel = n ? n.id : null;
  }
  if (!state.files[state.codeFile]) state.codeFile = state.main;
  const ms = (performance.now() - t0).toFixed(1);
  const m = state.model;
  const counts = { error: 0, warning: 0, info: 0 };
  state.lint.forEach(l => counts[l.sev]++);
  const pill = $('#statusPill');
  const nLoc = m.allNodes.filter(n => n.name === 'location').length;
  pill.innerHTML = `${m.errors.length ? '<span class="text-red-400">● syntax errors</span>' : '<span class="text-emerald-400">● parsed</span>'} · ${Object.keys(m.files).length} files · ${m.httpServers.length + m.streamServers.length} servers · ${nLoc} locations · ${ms} ms`;
  const badge = $('#lintBadge');
  badge.textContent = counts.error + counts.warning + counts.info;
  badge.className = 'ml-1 text-[10px] px-1.5 py-0.5 rounded ' + (counts.error ? 'bg-red-700 text-white' : counts.warning ? 'bg-amber-700 text-white' : 'bg-slate-700');
  $('#parseErrors').innerHTML = m.errors.map(e => `<div class="cursor-pointer hover:underline" data-goto="${esc(e.file)}:${e.line}">✖ ${esc(e.file)}:${e.line} — ${esc(e.msg)}</div>`).join('');
  if (state.files[m.mainName] == null) $('#parseErrors').innerHTML = `<div>✖ Main file "${esc(m.mainName)}" not found. Use "Set main".</div>`;
  if (state.search) runSearch(state.search, false);
  renderFileList();
  renderCodeFileSel();
  renderTab();
  save();
}
let analyzeTimer = null;
function analyzeSoon() { clearTimeout(analyzeTimer); analyzeTimer = setTimeout(analyze, 250); }

/* ============================================================
 * FILES PANEL
 * ============================================================ */
function renderFileList() {
  const names = Object.keys(state.files).sort((a, b) => (a === state.main ? -1 : b === state.main ? 1 : a.localeCompare(b)));
  const incUse = new Map();
  for (const inc of state.model.includes) for (const f of inc.matched) incUse.set(f, (incUse.get(f) || 0) + 1);
  $('#fileList').innerHTML = names.map(n => {
    const isMain = n === state.main, isActive = n === state.active;
    const used = incUse.get(n);
    const badge = isMain ? '<span class="text-[10px] px-1 rounded bg-emerald-800 text-emerald-200">main</span>'
      : used ? `<span class="text-[10px] px-1 rounded bg-violet-900 text-violet-200" title="included ${used}×">included ×${used}</span>`
        : '<span class="text-[10px] px-1 rounded bg-slate-700 text-slate-300" title="Not referenced by any include">unused</span>';
    const lines = state.files[n].split('\n').length;
    return `<div class="flex items-center gap-2 px-2 py-1 rounded cursor-pointer ${isActive ? 'bg-sky-900/50 border border-sky-800' : 'hover:bg-slate-800 border border-transparent'}" data-file="${esc(n)}">
      <span class="mono text-[12px] truncate flex-1" title="${esc(n)}">${esc(n)}</span><span class="text-[10px] text-slate-500">${lines}L</span>${badge}</div>`;
  }).join('');
}
function refreshEditor() {
  $('#editor').value = state.files[state.active] ?? '';
  $('#editingName').textContent = state.active;
}
function addFiles(list) {
  const pending = Array.from(list);
  let done = 0;
  pending.forEach(f => {
    const r = new FileReader();
    r.onload = () => {
      let name = f.name;
      state.files[name] = String(r.result);
      if (name === 'nginx.conf' || (!state.files[state.main])) state.main = name;
      state.active = name;
      if (++done === pending.length) { refreshEditor(); analyze(); toast(`Loaded ${pending.length} file(s). Rename snippets to match their include path (e.g. sites-enabled/app.conf).`); }
    };
    r.readAsText(f);
  });
}

/* ============================================================
 * TABS
 * ============================================================ */
function setTab(t) {
  state.tab = t;
  $$('.tabbtn').forEach(b => b.classList.toggle('active', b.dataset.tab === t));
  $$('.tab').forEach(s => s.classList.toggle('hidden', s.id !== 'tab-' + t));
  renderTab();
}
function renderTab() {
  if (state.tab === 'topology') renderTopology();
  else if (state.tab === 'explorer') { renderTree(); renderCode(); renderInspector($('#inspector'), state.sel); }
  else if (state.tab === 'linter') renderLint();
  else if (state.tab === 'export') renderExport();
  else if (state.tab === 'simulator') { if (state.sim) runSim(); }
}

/* ============================================================
 * TOPOLOGY
 * ============================================================ */
function locTargets(locNode) {
  const m = state.model;
  const out = [];
  const pass = (locNode.children || []).find(c => /^(proxy|fastcgi|grpc|uwsgi|scgi|memcached)_pass$/.test(c.name));
  const ret = (locNode.children || []).find(c => c.name === 'return');
  if (ret) {
    const code = /^\d{3}$/.test(ret.args[0]) ? ret.args[0] : '302';
    const tgt = /^\d{3}$/.test(ret.args[0]) ? (ret.args[1] || '') : ret.args[0];
    out.push({ key: 'ret:' + code + ' ' + tgt, kind: 'ret', label: `return ${code}`, sub: tgt.length > 34 ? tgt.slice(0, 33) + '…' : tgt, node: ret });
    return out;
  }
  if (pass) {
    const raw = pass.args[0] || '';
    const host = (raw.match(/^[a-z]+:\/\/([^/]+)/i) || [null, raw])[1];
    const hn = host.replace(/:\d+$/, '');
    if (/^\$/.test(hn) && m.maps.has(hn.slice(1))) {
      const mp = m.maps.get(hn.slice(1));
      const vals = [...new Set(mp.children.map(c => c.name === 'default' ? c.args[0] : c.args[0]).filter(v => v && m.upstreams.has(v)))];
      vals.forEach(v => out.push({ key: 'up:' + v, kind: 'up', label: 'upstream ' + v, node: m.upstreams.get(v), dashed: true, via: `via map $${hn.slice(1)}` }));
      if (vals.length) return out;
    }
    if (m.upstreams.has(hn)) out.push({ key: 'up:' + hn, kind: 'up', label: 'upstream ' + hn, node: m.upstreams.get(hn) });
    else out.push({ key: 'url:' + host, kind: 'url', label: pass.name.replace('_pass', '') + '://' + host, sub: 'direct (no upstream block)', node: pass });
    return out;
  }
  if (dir1(locNode, 'stub_status')) return [{ key: 'misc:stub_status', kind: 'url', label: 'stub_status', sub: 'built-in status page', node: dir1(locNode, 'stub_status') }];
  const ifPass = (locNode.children || []).filter(c => c.name === 'if').flatMap(i => locTargets(i));
  const al = dir1(locNode, 'alias');
  if (al) return [{ key: 'fs:' + al.args[0], kind: 'fs', label: 'alias', sub: al.args[0], node: al }].concat(ifPass);
  const eff = effectiveDirectives(locNode);
  const root = effValues(eff, 'root')[0];
  const deny = effGet(eff, 'allow');
  if (deny && deny.entries.length === 1 && deny.entries[0].name === 'deny' && deny.entries[0].args[0] === 'all') return [{ key: 'ret:403 deny', kind: 'ret', label: 'deny all → 403', sub: '', node: deny.entries[0] }];
  const tf = dir1(locNode, 'try_files');
  const p = root ? root.args[0] : '/etc/nginx/html';
  return [{ key: 'fs:' + p, kind: 'fs', label: 'root', sub: p + (tf ? '' : ''), node: root || locNode }].concat(ifPass);
}

function renderTopology() {
  const m = state.model;
  const svg = $('#topo');
  const COLS = { lis: 16, srv: 170, loc: 420, tgt: 740 };
  const W = { lis: 120, srv: 215, loc: 280, tgt: 250 };
  const nodes = []; const edges = [];
  const nodeByKey = new Map();
  let y = 50;
  const lisMap = new Map();
  const tgtMap = new Map();
  let tgtY = 50;
  const putTarget = (t, refY) => {
    if (tgtMap.has(t.key)) return tgtMap.get(t.key);
    let h = 40, lines = [];
    if (t.kind === 'up') {
      const mem = dirs(t.node, 'server');
      const meth = ['least_conn', 'ip_hash', 'hash', 'random'].map(n => dir1(t.node, n)).find(Boolean);
      lines = [meth ? (meth.name + ' ' + meth.args.join(' ')).trim() : 'round-robin'].concat(mem.map(s => '• ' + s.args.join(' ')));
      h = 26 + lines.length * 14;
    }
    const ty = Math.max(tgtY, refY - 4);
    const n = { key: t.key, kind: t.kind, x: COLS.tgt, y: ty, w: W.tgt, h, title: t.label, sub: t.sub, lines, astId: t.node ? t.node.id : null };
    tgtY = ty + h + 10;
    tgtMap.set(t.key, n); nodes.push(n); nodeByKey.set(n.key, n);
    return n;
  };
  const section = (label) => { nodes.push({ kind: 'section', y, label }); y += 26; };

  if (m.httpServers.length) section('http');
  for (const srv of m.httpServers) {
    const rows = [];
    const walk = (blk, depth) => { for (const l of dirs(blk, 'location')) { rows.push({ l, depth }); walk(l, depth + 1); } };
    walk(srv, 0);
    const srvRet = dirs(srv, 'return')[0];
    const srvRewrites = dirs(srv, 'rewrite');
    const startY = y;
    const srvKey = 'srv:' + srv.id;
    const rowNodes = [];
    if (srvRet) rows.unshift({ pseudo: srvRet, depth: 0 });
    for (const r of rows) {
      if (r.pseudo) {
        const n = { key: 'pseudo:' + r.pseudo.id, kind: 'pseudo', x: COLS.loc, y, w: W.loc, h: 30, title: '(server-level) ' + shortRaw(r.pseudo, 40), astId: r.pseudo.id };
        nodes.push(n); nodeByKey.set(n.key, n); rowNodes.push(n);
        const code = /^\d{3}$/.test(r.pseudo.args[0]) ? r.pseudo.args[0] : '302';
        const tgtS = /^\d{3}$/.test(r.pseudo.args[0]) ? (r.pseudo.args[1] || '') : r.pseudo.args[0];
        const t = putTarget({ key: 'ret:' + code + ' ' + tgtS, kind: 'ret', label: 'return ' + code, sub: tgtS.length > 34 ? tgtS.slice(0, 33) + '…' : tgtS, node: r.pseudo }, y);
        edges.push({ a: n.key, b: t.key });
        y += 36; continue;
      }
      const li = locInfo(r.l);
      const n = { key: 'loc:' + r.l.id, kind: 'loc', x: COLS.loc + r.depth * 18, y, w: W.loc - r.depth * 18, h: 30, title: (li.mod ? li.mod + ' ' : '') + li.pattern, sub: KIND_LABEL[li.kind], astId: r.l.id, prio: KIND_PRIO[li.kind] };
      nodes.push(n); nodeByKey.set(n.key, n); rowNodes.push(n);
      for (const t of locTargets(r.l)) {
        const tn = putTarget(t, y);
        edges.push({ a: n.key, b: tn.key, dashed: t.dashed, label: t.via });
      }
      y += 36;
    }
    if (!rows.length) { y += 44; }
    const names = serverNames(srv);
    const ls = serverListens(srv);
    const effS = effectiveDirectives(srv);
    const info = [];
    if (names.length > 1) names.slice(1, 4).forEach(nm => info.push('+ ' + nm));
    if (names.length > 4) info.push(`+ ${names.length - 4} more names`);
    const rootD = effValues(effS, 'root')[0]; if (rootD) info.push('root ' + rootD.args[0]);
    if (ls.some(l => l.ssl)) { const pr = effValues(effS, 'ssl_protocols')[0]; info.push('TLS ' + (pr ? pr.args.join(' ') : '(default)')); }
    srvRewrites.forEach(rw => info.push('rewrite ' + rw.args.join(' ')));
    const lr = effValues(effS, 'limit_req'); if (lr.length) info.push('limit_req ' + lr.map(x => (x.args.find(a => a.startsWith('zone=')) || '').slice(5)).join(','));
    const ah = effHeaders(effS, 'add_header'); if (ah.length) info.push(ah.length + ' add_header');
    const maxLines = Math.max(0, Math.floor((Math.max(44, y - startY - 6) - 40) / 14));
    const sn = { key: srvKey, kind: 'srv', x: COLS.srv, y: startY, w: W.srv, h: Math.max(44, y - startY - 6, rows.length ? 0 : 40 + Math.min(info.length, 3) * 14), title: names[0] || '(no server_name)', sub: [...new Set(ls.map(l => (l.port || l.addr) + (l.ssl ? ' ssl' : '') + (l.def ? ' default' : '')))].join(', '), lines: info.slice(0, Math.max(maxLines, rows.length ? maxLines : 3)), linesFrom: 46, astId: srv.id, names };
    nodes.push(sn); nodeByKey.set(sn.key, sn);
    rowNodes.forEach(rn => edges.push({ a: srvKey, b: rn.key }));
    for (const l of ls) {
      const k = 'lis:' + (l.port || l.addr) + (l.ssl ? ':ssl' : '');
      if (!lisMap.has(k)) {
        const ln = { key: k, kind: 'lis', x: COLS.lis, y: startY, w: W.lis, h: 40, title: l.port ? ':' + l.port : l.addr, sub: [l.ssl ? 'TLS' : 'HTTP', l.http2 ? 'h2' : ''].filter(Boolean).join(' · '), port: l.port };
        lisMap.set(k, ln); nodes.push(ln); nodeByKey.set(k, ln);
      }
      if (!edges.some(e => e.a === k && e.b === srvKey)) edges.push({ a: k, b: srvKey, label: l.def ? 'default' : '' });
    }
    y += 18;
  }
  y = Math.max(y, tgtY) + 10;
  if (m.streamServers.length) {
    section('stream (TCP / UDP)');
    tgtY = Math.max(tgtY, y);
    for (const srv of m.streamServers) {
      const ls = serverListens(srv);
      const pp = dir1(srv, 'proxy_pass');
      const k = 'ssrv:' + srv.id;
      const sn = { key: k, kind: 'srv', x: COLS.srv, y, w: W.srv, h: 44, title: 'stream server', sub: ls.map(l => l.raw).join(', '), astId: srv.id };
      nodes.push(sn); nodeByKey.set(k, sn);
      for (const l of ls) {
        const lk = 'slis:' + l.raw;
        if (!lisMap.has(lk)) { const ln = { key: lk, kind: 'lis', x: COLS.lis, y, w: W.lis, h: 40, title: ':' + (l.port || l.addr), sub: l.udp ? 'UDP' : 'TCP' + (l.ssl ? ' · TLS' : ''), port: l.port }; lisMap.set(lk, ln); nodes.push(ln); nodeByKey.set(lk, ln); }
        edges.push({ a: lk, b: k });
      }
      if (pp) {
        const name = pp.args[0];
        const up = m.streamUpstreams.get(name);
        const t = up ? putTarget({ key: 'sup:' + name, kind: 'up', label: 'upstream ' + name, node: up }, y) : putTarget({ key: 'surl:' + name, kind: 'url', label: name, sub: 'direct', node: pp }, y);
        edges.push({ a: k, b: t.key });
      }
      y += 60;
    }
  }
  const totalH = Math.max(y, tgtY) + 30;
  const totalW = COLS.tgt + W.tgt + 30;
  svg.setAttribute('viewBox', `0 0 ${totalW} ${totalH}`);
  if ($('#topoFit').checked) { svg.setAttribute('width', '100%'); svg.removeAttribute('height'); svg.style.minWidth = Math.round(totalW * 0.72) + 'px'; svg.style.maxWidth = (totalW * 1.25) + 'px'; }
  else { svg.setAttribute('width', totalW); svg.setAttribute('height', totalH); svg.style.minWidth = ''; svg.style.maxWidth = ''; }

  const colors = {
    lis: ['#064e3b', '#10b981'], srv: ['#0c4a6e', '#0ea5e9'], loc: ['#1e293b', '#64748b'], pseudo: ['#1e293b', '#f43f5e'],
    up: ['#2e1065', '#8b5cf6'], fs: ['#451a03', '#f59e0b'], ret: ['#4c0519', '#f43f5e'], url: ['#1f2937', '#9ca3af'],
  };
  const prioColor = { 1: '#22d3ee', 2: '#a3e635', 3: '#f472b6', 4: '#94a3b8', 5: '#64748b' };
  const fit = (s, w) => { s = String(s || ''); const max = Math.floor((w - 16) / 6.6); return s.length > max ? s.slice(0, max - 1) + '…' : s; };
  let html = '';
  html += `<text x="${COLS.lis}" y="22" fill="#64748b" font-size="11" font-weight="600">LISTENERS</text><text x="${COLS.srv}" y="22" fill="#64748b" font-size="11" font-weight="600">SERVER BLOCKS (server_name)</text><text x="${COLS.loc}" y="22" fill="#64748b" font-size="11" font-weight="600">LOCATION BLOCKS (priority color)</text><text x="${COLS.tgt}" y="22" fill="#64748b" font-size="11" font-weight="600">UPSTREAMS / FILESYSTEM / RESPONSES</text>`;
  for (const e of edges) {
    const a = nodeByKey.get(e.a), b = nodeByKey.get(e.b);
    if (!a || !b) continue;
    const x1 = a.x + a.w, y1 = a.y + Math.min(a.h / 2, 20), x2 = b.x, y2 = b.y + Math.min(b.h / 2, 20);
    const dx = Math.max(30, (x2 - x1) / 2);
    html += `<path class="topo-edge" data-a="${esc(e.a)}" data-b="${esc(e.b)}" d="M${x1},${y1} C${x1 + dx},${y1} ${x2 - dx},${y2} ${x2},${y2}" ${e.dashed ? 'stroke-dasharray="5 4"' : ''}><title>${esc((e.label || '') + '')}</title></path>`;
    if (e.label) html += `<text x="${x2 - 4}" y="${y2 - 5}" fill="#94a3b8" font-size="9" text-anchor="end">${esc(e.label)}</text>`;
  }
  for (const n of nodes) {
    if (n.kind === 'section') { html += `<text x="20" y="${n.y + 14}" fill="#38bdf8" font-size="12" font-weight="700" letter-spacing="1">${esc(n.label.toUpperCase())}</text><line x1="20" x2="${totalW - 20}" y1="${n.y + 20}" y2="${n.y + 20}" stroke="#1e293b"/>`; continue; }
    const [fill, stroke] = colors[n.kind];
    html += `<g class="topo-node" data-key="${esc(n.key)}" ${n.astId != null ? `data-id="${n.astId}"` : ''}>`;
    html += `<rect class="box" x="${n.x}" y="${n.y}" width="${n.w}" height="${n.h}" rx="6" fill="${fill}" stroke="${stroke}"/>`;
    if (n.kind === 'loc') html += `<rect x="${n.x}" y="${n.y}" width="4" height="${n.h}" rx="2" fill="${prioColor[n.prio]}"/>`;
    html += `<text x="${n.x + 10}" y="${n.y + 17}" fill="#e2e8f0" font-size="12" font-family="ui-monospace,monospace" font-weight="600">${esc(fit(n.title, n.w))}</text>`;
    if (n.sub && n.kind !== 'loc') html += `<text x="${n.x + 10}" y="${n.y + 31}" fill="#94a3b8" font-size="10.5" font-family="ui-monospace,monospace">${esc(fit(n.sub, n.w))}</text>`;
    if (n.kind === 'loc') html += `<text x="${n.x + n.w - 8}" y="${n.y + 19}" fill="${prioColor[n.prio]}" font-size="9.5" text-anchor="end">${esc(n.sub.split(' ')[0])}</text>`;
    if (n.lines && n.lines.length) n.lines.forEach((ln, i) => { const base = n.linesFrom || 32; html += `<text x="${n.x + 10}" y="${n.y + base + i * 14}" fill="${n.kind === 'srv' ? '#7dd3fc' : i === 0 ? '#c4b5fd' : '#cbd5e1'}" font-size="10.5" font-family="ui-monospace,monospace" ${n.kind === 'srv' ? 'opacity=".8"' : ''}>${esc(fit(ln, n.w))}</text>`; });
    html += `<title>${esc(n.title + (n.sub ? '\n' + n.sub : '') + (n.names && n.names.length > 1 ? '\nserver_name ' + n.names.join(' ') : ''))}</title></g>`;
  }
  svg.innerHTML = html;
  state.topo = { nodes, edges, nodeByKey };
  applyTopoHighlight();
  if (state.topoSel) $$('.topo-node').forEach(g => g.classList.toggle('sel', g.dataset.key === state.topoSel));
  renderTopoInspector();
}
function applyTopoHighlight() {
  const sim = state.sim;
  const hlKeys = new Set();
  if (sim && sim.hl) {
    const req = sim.req;
    for (const n of state.topo.nodes) {
      if (n.astId != null && (sim.hl.servers.has(n.astId) || sim.hl.locations.has(n.astId))) hlKeys.add(n.key);
      if (n.kind === 'lis' && n.port === req.port && !n.key.startsWith('slis') && sim.server) hlKeys.add(n.key);
      if (n.kind !== 'loc' && n.kind !== 'srv' && n.kind !== 'lis' && sim.hl.targets.has(n.key)) hlKeys.add(n.key);
      if (n.kind === 'up' && n.astId != null && sim.hl.nodes.has(n.astId)) hlKeys.add(n.key);
      if ((n.kind === 'ret' || n.kind === 'pseudo') && n.astId != null && sim.hl.nodes.has(n.astId)) hlKeys.add(n.key);
    }
    // a matched fs target: only if location's target is fs
    if (sim.result && sim.result.file && sim.location) for (const e of state.topo.edges) if (e.a === 'loc:' + sim.location.node.id && e.b.startsWith('fs:')) hlKeys.add(e.b);
    if (sim.result && sim.result.status && sim.location) for (const e of state.topo.edges) if (e.a === 'loc:' + sim.location.node.id && e.b.startsWith('ret:') && sim.steps.some(s => /^return/.test(s.title))) hlKeys.add(e.b);
  }
  // only keep listener whose edge goes to a hl server
  $$('.topo-node').forEach(g => g.classList.toggle('hl', hlKeys.has(g.dataset.key)));
  $$('.topo-edge').forEach(p => p.classList.toggle('hl', hlKeys.has(p.dataset.a) && hlKeys.has(p.dataset.b)));
  // search dimming
  const hits = state.searchHits;
  if (hits && state.search) {
    const ids = new Set();
    hits.forEach(h => ancestors(h).forEach(a => ids.add(a.id)));
    $$('.topo-node').forEach(g => { const id = g.dataset.id != null ? +g.dataset.id : null; g.classList.toggle('dim', id == null ? true : !ids.has(id)); });
  } else $$('.topo-node').forEach(g => g.classList.remove('dim'));
}
function renderTopoInspector() {
  const box = $('#topoInspector');
  const k = state.topoSel;
  if (!k) {
    const m = state.model;
    box.innerHTML = `<div class="text-xs uppercase tracking-wider text-slate-400 font-semibold mb-2">Overview</div>
      <div class="grid grid-cols-2 gap-2 text-center">${[['HTTP servers', m.httpServers.length], ['Stream servers', m.streamServers.length], ['Locations', m.allNodes.filter(n => n.name === 'location').length], ['Upstreams', m.upstreams.size + m.streamUpstreams.size], ['Files', Object.keys(m.files).length], ['Lint findings', state.lint.length]].map(([a, b]) => `<div class="rounded bg-slate-900 border border-slate-800 p-2"><div class="text-xl font-semibold text-slate-100">${b}</div><div class="text-[11px] text-slate-400">${a}</div></div>`).join('')}</div>
      <p class="text-xs text-slate-400 mt-3 leading-relaxed">Click any node in the map to inspect it. Location bars are colored by match priority: <span class="text-cyan-400">= exact</span>, <span class="text-lime-400">^~ preferential</span>, <span class="text-pink-400">~ / ~* regex</span>, <span class="text-slate-400">prefix</span>. Dashed edges show upstreams chosen dynamically through a <span class="mono">map</span>.</p>
      ${state.sim && state.sim.result ? `<div class="mt-3 text-xs rounded border border-emerald-800 bg-emerald-950/40 p-2">Green path = last simulated request: <span class="mono">${esc(state.sim.req.method + ' ' + $('#simUrl').value)}</span></div>` : ''}`;
    return;
  }
  const n = state.topo.nodeByKey.get(k);
  if (n && n.astId != null) { renderInspector(box, n.astId); return; }
  if (n) box.innerHTML = `<div class="font-semibold mono">${esc(n.title)}</div><div class="text-slate-400 mono text-xs mt-1">${esc(n.sub || '')}</div>
     <div class="text-xs text-slate-400 mt-3">Connected:</div><ul class="text-xs mono mt-1 space-y-0.5">${state.topo.edges.filter(e => e.a === k || e.b === k).map(e => { const o = state.topo.nodeByKey.get(e.a === k ? e.b : e.a); return `<li>${e.a === k ? '→' : '←'} ${esc(o ? o.title : '')}</li>`; }).join('')}</ul>`;
}

/* ============================================================
 * EXPLORER: TREE
 * ============================================================ */
function renderTree() {
  const m = state.model;
  const showDirs = $('#treeShowDirs').checked;
  const hitIds = new Set((state.searchHits || []).map(n => n.id));
  const openIds = new Set();
  (state.searchHits || []).forEach(h => ancestors(h).forEach(a => openIds.add(a.id)));
  if (state.sel != null) { const s = m.nodeById.get(state.sel); if (s) ancestors(s).forEach(a => openIds.add(a.id)); let p = s && s.srcParent; while (p) { openIds.add(p.id); p = p.srcParent; } }
  const blockColor = { http: 'text-pink-400', stream: 'text-pink-400', events: 'text-pink-400', server: 'text-sky-300', location: 'text-emerald-300', upstream: 'text-violet-300', if: 'text-amber-300', limit_except: 'text-amber-300', map: 'text-orange-300' };
  const lintAt = new Map();
  state.lint.forEach(l => { if (l.node) { const k = l.node.id; const cur = lintAt.get(k); if (!cur || cur === 'info' || (cur === 'warning' && l.sev === 'error')) lintAt.set(k, l.sev); } });
  const dot = (id) => { const s = lintAt.get(id); return s ? `<span class="inline-block w-1.5 h-1.5 rounded-full ml-1 ${s === 'error' ? 'bg-red-500' : s === 'warning' ? 'bg-amber-400' : 'bg-sky-400'}" title="${s}"></span>` : ''; };
  const rec = (list, depth) => list.map(n => {
    const cls = `tnode ${state.sel === n.id ? 'sel' : ''} ${hitIds.has(n.id) ? 'match' : ''}`;
    const loc = `<span class="text-slate-600 text-[10px] ml-1">${n.file !== state.main ? esc(n.file.split('/').pop()) + ':' : ''}${n.line}</span>`;
    if (n.name === 'include' && n.included) {
      const open = depth < 2 || openIds.has(n.id) || [...openIds].some(id => { const x = m.nodeById.get(id); let p = x && x.srcParent; while (p) { if (p.id === n.id) return true; p = p.srcParent; } return false; });
      return `<details ${open ? 'open' : ''}><summary class="py-0.5"><span class="caret">▶</span><span class="${cls} text-violet-300" data-id="${n.id}" data-d="include">⇲ include ${esc(n.raw.join(' '))}</span><span class="text-[10px] text-slate-500 ml-1">${n.included.length ? n.included.length + ' file(s)' : '<span class=text-amber-400>unresolved</span>'}</span>${dot(n.id)}</summary>
        <div class="pl-3 border-l border-violet-900 ml-1.5">${n.included.map(inc => `<div class="text-[10px] text-violet-400 mt-0.5">📄 ${esc(inc.file)}</div>${rec(inc.nodes, depth + 1)}`).join('')}</div></details>`;
    }
    if (n.block) {
      const open = depth < 3 || openIds.has(n.id);
      const label = n.name === 'server' && !(n.parent && n.parent.name === 'upstream') ? nodeLabel(n) : (n.name + ' ' + n.raw.join(' ')).trim();
      return `<details ${open ? 'open' : ''}><summary class="py-0.5"><span class="caret">▶</span><span class="${cls} ${blockColor[n.name] || 'text-slate-200'}" data-id="${n.id}" data-d="${esc(n.name)}">${esc(label)}</span>${dot(n.id)}${loc}</summary>
        <div class="pl-3 border-l border-slate-800 ml-1.5">${rec(n.block, depth + 1)}</div></details>`;
    }
    if (!showDirs && !hitIds.has(n.id)) return '';
    return `<div class="py-px pl-3"><span class="${cls} text-slate-400" data-id="${n.id}" data-d="${esc(n.name)}"><span class="text-sky-300/80">${esc(n.name)}</span> ${esc(n.raw.join(' ').slice(0, 60))}${n.raw.join(' ').length > 60 ? '…' : ''}</span>${dot(n.id)}</div>`;
  }).join('');
  $('#tree').innerHTML = `<div class="text-[10px] text-emerald-400 mb-1">📄 ${esc(m.mainName)} (main)</div>` + rec(m.root.block, 0);
  const selEl = $('#tree .tnode.sel');
  const tree = $('#tree');
  if (selEl) {
    const tr = tree.getBoundingClientRect(), er = selEl.getBoundingClientRect();
    if (er.top < tr.top || er.bottom > tr.bottom) tree.scrollTop += er.top - tr.top - tr.height / 3;
  }
  tree.scrollLeft = 0;
}

/* ============================================================
 * EXPLORER: CODE VIEW with syntax highlight + inline includes
 * ============================================================ */
function hlArgs(s) { return esc(s).replace(/\$\{?[A-Za-z_]\w*\}?|\$\d/g, v => `<span class="t-var">${v}</span>`); }
function highlightLine(line, st) {
  let out = '', i = 0;
  const n = line.length;
  while (i < n) {
    const c = line[i];
    if (c === ' ' || c === '\t') { out += c; i++; continue; }
    if (st.inStr) {
      let j = i; while (j < n && line[j] !== st.inStr) { if (line[j] === '\\') j++; j++; }
      out += `<span class="t-str">${hlArgs(line.slice(i, Math.min(j + 1, n)))}</span>`;
      if (j < n) st.inStr = null; i = j + 1; continue;
    }
    if (c === '#') { out += `<span class="t-com">${esc(line.slice(i))}</span>`; break; }
    if (c === '{' || c === '}' || c === ';') { out += `<span class="t-brc">${c}</span>`; st.expectDir = true; st.cur = null; st.argN = 0; i++; continue; }
    if (c === '"' || c === "'") {
      let j = i + 1; while (j < n && line[j] !== c) { if (line[j] === '\\') j++; j++; }
      if (j >= n) st.inStr = c;
      out += `<span class="t-str">${hlArgs(line.slice(i, Math.min(j + 1, n)))}</span>`;
      i = j + 1; st.argN++; continue;
    }
    let j = i; while (j < n && !/[\s;{}]/.test(line[j]) || (j < n && line[j] === '{' && line[j - 1] === '$')) { if (line[j] === '{' && line[j - 1] === '$') { const k = line.indexOf('}', j); j = k > 0 ? k + 1 : n; continue; } j++; }
    const w = line.slice(i, j);
    if (st.expectDir) {
      const cls = BLOCK_NAMES.has(w) ? 't-blk' : 't-dir';
      out += `<span class="${cls}" data-d="${esc(w)}">${esc(w)}</span>`;
      st.expectDir = false; st.cur = w; st.argN = 0;
    } else {
      st.argN++;
      if (st.cur === 'location' && st.argN === 1 && ['=', '~', '~*', '^~'].includes(w)) out += `<span class="t-op">${esc(w)}</span>`;
      else if (st.cur === 'include') out += `<span class="t-inc">${esc(w)}</span>`;
      else if (/^(on|off)$/.test(w)) out += `<span class="t-op">${w}</span>`;
      else if (/^\d+(\.\d+)?[kKmMgGsdhywr]?[s]?(\/[sm])?$/.test(w) || /^\d{3}$/.test(w)) out += `<span class="t-num">${esc(w)}</span>`;
      else out += hlArgs(w);
    }
    i = j;
  }
  return out;
}
function renderFileRows(file, keyPrefix, depth, stack) {
  const src = state.files[file];
  if (src == null) return '';
  const lines = src.split('\n');
  if (lines.length && lines[lines.length - 1] === '') lines.pop();
  const st = { expectDir: true, cur: null, argN: 0, inStr: null };
  const sel = state.sel != null ? state.model.nodeById.get(state.sel) : null;
  const lintBy = new Map();
  state.lint.forEach(l => { const k = l.file + ':' + l.line; const c = lintBy.get(k); if (!c || (c.sev !== 'error' && l.sev === 'error') || (c.sev === 'info' && l.sev === 'warning')) lintBy.set(k, l); });
  const simLines = new Set();
  if (state.sim && state.sim.hl) for (const id of [...state.sim.hl.servers, ...state.sim.hl.locations]) { const nd = state.model.nodeById.get(id); if (nd) simLines.add(nd.file + ':' + nd.line); }
  let html = '';
  lines.forEach((ln, idx) => {
    const lno = idx + 1;
    const isSel = sel && sel.file === file && lno >= sel.line && lno <= sel.endLine;
    const lint = lintBy.get(file + ':' + lno);
    const incM = ln.match(/^\s*include\s+("[^"]+"|'[^']+'|[^\s;]+)\s*;/);
    let extra = '';
    let incBlock = '';
    if (incM) {
      const pat = incM[1].replace(/^["']|["']$/g, '');
      const matched = matchIncludeFiles(pat, Object.keys(state.files), new Set([...stack, state.main]));
      const key = keyPrefix + '>' + file + ':' + lno;
      const open = state.expanded.has(key);
      if (matched.length) {
        extra = `<button class="inc-tog" data-inc="${esc(key)}">${open ? '▾ collapse' : '▸ inline'} ${matched.length} file${matched.length > 1 ? 's' : ''}</button>`;
        if (open) incBlock = matched.map(f => `<div class="incl"><div class="incl-h">⇲ ${esc(f)} <span class="text-violet-400/60">included from ${esc(file)}:${lno}</span></div>${renderFileRows(f, key, depth + 1, [...stack, f])}</div>`).join('');
      } else extra = `<span class="inc-tog" style="border-color:#92400e;color:#fbbf24">unresolved</span>`;
    }
    html += `<div class="crow ${isSel ? 'sel' : ''} ${simLines.has(file + ':' + lno) ? 'hit' : ''} ${lint ? 'lint-' + lint.sev : ''}" data-file="${esc(file)}" data-line="${lno}"><span class="ln" ${lint ? `title="${esc(lint.sev.toUpperCase() + ': ' + lint.title)}"` : ''}>${lint ? (lint.sev === 'error' ? '●' : lint.sev === 'warning' ? '▲' : '') + ' ' : ''}${lno}</span><span class="cd">${highlightLine(ln, st)}${extra}</span></div>` + incBlock;
  });
  return html;
}
function renderCodeFileSel() {
  const sel = $('#codeFileSel');
  const names = Object.keys(state.files).sort((a, b) => (a === state.main ? -1 : b === state.main ? 1 : a.localeCompare(b)));
  sel.innerHTML = names.map(n => `<option value="${esc(n)}" ${n === state.codeFile ? 'selected' : ''}>${esc(n)}${n === state.main ? ' (main)' : ''}</option>`).join('');
}
function renderCode() {
  const f = state.codeFile || state.main;
  $('#code').innerHTML = renderFileRows(f, '', 0, [f]);
  const s = $('#code .crow.sel');
  if (s) s.scrollIntoView({ block: 'center' });
}
function expandAll(on) {
  if (!on) { state.expanded.clear(); renderCode(); return; }
  // expand recursively by rendering repeatedly until stable
  for (let i = 0; i < 6; i++) {
    const before = state.expanded.size;
    renderCode();
    $$('#code [data-inc]').forEach(b => state.expanded.add(b.dataset.inc));
    if (state.expanded.size === before) break;
  }
  renderCode();
}

/* ============================================================
 * INSPECTOR
 * ============================================================ */
function levelLabel(n) { return n.id === 0 ? 'main' : n.name === 'location' || n.name === 'server' || n.name === 'if' ? nodeLabel(n) : n.name; }
function renderInspector(box, id) {
  const m = state.model;
  const n = id != null ? m.nodeById.get(id) : null;
  if (!n) { box.innerHTML = '<div class="text-slate-500 text-sm">Select a block in the tree, a line in the source, or a node in the topology map to inspect its local and inherited directives.</div>'; return; }
  const docs = DOCS[n.name];
  const lints = state.lint.filter(l => l.node && (l.node.id === n.id || (n.block && l.node.parent === n)));
  let h = `<div class="text-[11px] text-slate-500 mb-1">${esc(pathLabel(n) || 'main context')}</div>
    <div class="flex items-start gap-2"><div class="font-semibold mono text-slate-100 break-all">${esc(nodeLabel(n))}</div>
    <button class="ml-auto shrink-0 text-[11px] px-2 py-0.5 rounded bg-slate-800 border border-slate-700 hover:bg-slate-700" data-goto="${esc(n.file)}:${n.line}">${esc(n.file)}:${n.line}</button></div>`;
  if (docs) h += `<div class="text-xs text-slate-400 mt-1 leading-relaxed">${esc(docs)}</div>`;
  if (n.name === 'location') {
    const li = locInfo(n);
    h += `<div class="mt-2 text-xs"><span class="px-1.5 py-0.5 rounded bg-slate-800 border border-slate-700">Priority ${KIND_PRIO[li.kind]} · ${esc(KIND_LABEL[li.kind])}</span>
      <button class="ml-2 px-2 py-0.5 rounded bg-emerald-700 hover:bg-emerald-600 text-white" data-simloc="${n.id}">Test in simulator</button></div>`;
  }
  if (n.name === 'server' && n.block && !(n.parent && n.parent.name === 'upstream')) {
    h += `<div class="mt-2 text-xs space-y-0.5">${serverListens(n).map(l => `<div class="mono">listen ${esc(l.raw)} ${l.ssl ? '<span class="text-emerald-400">TLS</span>' : ''} ${l.def ? '<span class="text-amber-300">default_server</span>' : ''}</div>`).join('')}
      <div class="mono">server_name ${esc(serverNames(n).join(' ') || '""')}</div></div>`;
  }
  if (n.name === 'upstream') {
    h += `<table class="w-full text-xs mt-2 mono"><tr class="text-slate-400"><td>server</td><td>params</td></tr>${dirs(n, 'server').map(s => `<tr class="border-t border-slate-800"><td class="py-0.5">${esc(s.args[0])}</td><td class="text-slate-400">${esc(s.args.slice(1).join(' '))}</td></tr>`).join('')}</table>`;
    const refs = m.allNodes.filter(x => /_pass$/.test(x.name) && (x.args[0] || '').replace(/^[a-z]+:\/\//i, '').split(/[/:]/)[0] === n.args[0]);
    h += `<div class="text-xs text-slate-400 mt-2">Referenced by:</div>${refs.map(r => `<div class="text-xs mono cursor-pointer hover:underline text-sky-300" data-sel="${r.parent.id}">${esc(nodeLabel(r.parent))}</div>`).join('') || '<div class="text-xs text-slate-500">none (or via map variable)</div>'}`;
  }
  if (n.block) {
    // local directives
    const local = (n.children || []).filter(c => !c.block);
    const kids = (n.children || []).filter(c => c.block);
    h += `<div class="text-xs uppercase tracking-wider text-slate-400 font-semibold mt-4 mb-1">Local directives (${local.length})</div>`;
    h += local.length ? `<div class="mono text-[12px] space-y-0.5">${local.map(c => `<div class="cursor-pointer hover:bg-slate-800 rounded px-1" data-sel="${c.id}"><span class="t-dir" data-d="${esc(c.name)}">${esc(c.name)}</span> ${hlArgs(c.raw.join(' '))}${c.srcParent && c.srcParent.name === 'include' ? ` <span class="text-[10px] text-violet-400">⇲ ${esc(c.file)}</span>` : ''}</div>`).join('')}</div>` : '<div class="text-xs text-slate-500">none</div>';
    if (kids.length) h += `<div class="text-xs uppercase tracking-wider text-slate-400 font-semibold mt-3 mb-1">Child blocks</div>${kids.map(c => `<div class="mono text-[12px] cursor-pointer hover:underline text-sky-300" data-sel="${c.id}">${esc(nodeLabel(c))}</div>`).join('')}`;
    // effective
    if (n.id !== 0 && n.name !== 'upstream' && n.name !== 'map' && n.name !== 'events') {
      const eff = effectiveDirectives(n);
      const rows = [...eff.entries()].sort((a, b) => a[0].localeCompare(b[0]));
      h += `<div class="text-xs uppercase tracking-wider text-slate-400 font-semibold mt-4 mb-1">Effective configuration (${rows.length})</div>
        <div class="text-[11px] text-slate-500 mb-1">What nginx actually applies here after inheritance from ${ancestors(n).filter(a => a.block && a !== n && a.id !== 0).map(levelLabel).map(esc).join(' → ') || 'main'}.</div>
        <div class="space-y-1">`;
      for (const [k, e] of rows) {
        const status = e.level === n ? (e.prev ? 'override' : 'local') : 'inherited';
        const badge = { local: '<span class="text-[10px] px-1 rounded bg-sky-900 text-sky-200">LOCAL</span>', override: '<span class="text-[10px] px-1 rounded bg-amber-700 text-amber-100">OVERRIDES</span>', inherited: `<span class="text-[10px] px-1 rounded bg-slate-700 text-slate-300">from ${esc(levelLabel(e.level))}</span>` }[status];
        const vals = e.entries.map(x => `<div class="mono text-[12px] cursor-pointer" data-sel="${x.id}"><span class="t-dir" data-d="${esc(x.name)}">${esc(x.name)}</span> ${hlArgs(x.raw.join(' '))}</div>`).join('');
        let prev = '';
        if (status === 'override' && e.prev) {
          if (e.array) {
            const lost = e.prev.entries.filter(p => !e.entries.some(x => x.name === p.name && (x.args[0] || '').toLowerCase() === (p.args[0] || '').toLowerCase()));
            if (lost.length) prev = `<div class="mt-1 text-[11px] text-red-300">⚠ Inheritance trap: defining ${esc(k)} here drops ${lost.length} parent value(s):</div>` + lost.map(p => `<div class="mono text-[11px] text-red-300/80 line-through cursor-pointer" data-sel="${p.id}">${esc(p.name)} ${esc(p.raw.join(' '))} <span class="no-underline text-slate-500">(${esc(levelLabel(e.prev.level))})</span></div>`).join('');
            else prev = `<div class="text-[11px] text-slate-500 mt-0.5">replaces the parent set from ${esc(levelLabel(e.prev.level))} (all parent values repeated here)</div>`;
          } else prev = `<div class="mono text-[11px] text-slate-500 mt-0.5">was: <span class="line-through">${esc(e.prev.entries.map(x => x.raw.join(' ')).join(' | '))}</span> (${esc(levelLabel(e.prev.level))})</div>`;
        } else if (status === 'inherited' && e.prev) {
          prev = `<div class="mono text-[11px] text-slate-500 mt-0.5">(${esc(levelLabel(e.level))} overrides ${esc(levelLabel(e.prev.level))}: <span class="line-through">${esc(e.prev.entries.map(x => x.raw.join(' ')).join(' | '))}</span>)</div>`;
        }
        const tone = status === 'override' ? 'border-amber-700/60 bg-amber-950/20' : status === 'local' ? 'border-sky-900 bg-sky-950/20' : 'border-slate-800';
        h += `<div class="rounded border ${tone} px-2 py-1"><div class="flex items-center gap-2 mb-0.5"><span class="text-[11px] text-slate-400">${esc(k)}</span><span class="ml-auto">${badge}</span></div>${vals}${prev}</div>`;
      }
      h += '</div>';
    }
  } else {
    // leaf directive
    const ctx = n.parent;
    h += `<div class="mt-3 mono text-[12.5px] rounded bg-slate-900 border border-slate-800 p-2"><span class="t-dir">${esc(n.name)}</span> ${hlArgs(n.raw.join(' '))};</div>`;
    if (n.srcParent && n.srcParent.name === 'include') h += `<div class="text-xs text-violet-300 mt-1">Pulled in by <span class="mono">include ${esc(n.srcParent.raw.join(' '))}</span> (${esc(n.srcParent.file)}:${n.srcParent.line})</div>`;
    if (ctx) h += `<div class="text-xs text-slate-400 mt-2">Context: <span class="mono text-sky-300 cursor-pointer hover:underline" data-sel="${ctx.id}">${esc(levelLabel(ctx))}</span></div>`;
    if (!NON_INHERITED.has(n.name) && ctx) {
      const children = m.allNodes.filter(x => x.block && ancestors(x).includes(ctx) && x !== ctx);
      const overriders = children.filter(c => dirs(c, n.name).length || (ARRAY_DIRECTIVES.has(n.name) && dirs(c, n.name).length));
      h += `<div class="text-xs text-slate-400 mt-2">Inherited by ${children.length} nested block(s)${overriders.length ? `, overridden in ${overriders.length}:` : '.'}</div>` + overriders.map(o => `<div class="mono text-xs text-amber-300 cursor-pointer hover:underline" data-sel="${o.id}">↳ ${esc(levelLabel(o))}: ${esc(dirs(o, n.name).map(d => d.raw.join(' ')).join(' | '))}</div>`).join('');
      if (ARRAY_DIRECTIVES.has(n.name)) h += `<div class="text-[11px] text-amber-200/80 mt-1">${esc(n.name)} uses all-or-nothing inheritance: a nested block that defines any ${esc(n.name)} loses all of these.</div>`;
    } else if (NON_INHERITED.has(n.name)) h += `<div class="text-[11px] text-slate-500 mt-2">This directive is not inherited by nested blocks.</div>`;
  }
  if (lints.length) h += `<div class="text-xs uppercase tracking-wider text-slate-400 font-semibold mt-4 mb-1">Lint findings</div>` + lints.map(l => `<div class="text-xs rounded border border-slate-800 p-2 mb-1"><span class="px-1 rounded sev-${l.sev} text-[10px] uppercase">${l.sev}</span> <b>${esc(l.title)}</b><div class="text-slate-400 mt-0.5">${esc(l.msg)}</div></div>`).join('');
  box.innerHTML = h;
}
function selectNode(id, opts = {}) {
  const n = state.model.nodeById.get(id);
  if (!n) return;
  state.sel = id;
  state.selRef = { file: n.file, line: n.line, name: n.name };
  if (n.file && n.file !== state.codeFile) {
    // if the node lives in an included file, inline it in the main view when reachable, else switch file
    state.codeFile = n.file;
  }
  if (opts.tab !== false && state.tab !== 'explorer') setTab('explorer');
  else renderTab();
  renderCodeFileSel();
}
function gotoFileLine(file, line) {
  const n = state.model.allNodes.find(x => x.file === file && x.line === line) || state.model.allNodes.find(x => x.file === file && x.line <= line && x.endLine >= line);
  if (n) selectNode(n.id);
  else { state.codeFile = file; state.sel = null; setTab('explorer'); renderCodeFileSel(); const row = $(`#code .crow[data-file="${CSS.escape(file)}"][data-line="${line}"]`); if (row) { row.classList.add('sel'); row.scrollIntoView({ block: 'center' }); } }
}

/* ============================================================
 * SIMULATOR UI
 * ============================================================ */
function renderSamples() {
  const p = PRESETS.find(x => x.id === state.presetId);
  const list = p ? p.samples : [];
  $('#simSamples').innerHTML = list.map(([mth, u], i) => `<button class="text-[11px] mono px-2 py-0.5 rounded bg-slate-800 border border-slate-700 hover:border-sky-500 text-left" data-sample="${i}"><span class="text-emerald-400">${mth}</span> ${esc(u.replace(/^https?:\/\//, ''))}</button>`).join('') || '<span class="text-xs text-slate-500">No samples for custom configs — type any URL.</span>';
}
function runSim() {
  let req;
  try { req = buildRequest($('#simMethod').value, $('#simUrl').value, $('#simHeaders').value, $('#simIp').value, $('#simPort').value.trim(), $('#simFs').value); }
  catch (e) { $('#simOut').innerHTML = `<div class="text-red-400">Invalid URL: ${esc(e.message)}</div>`; return; }
  const sim = new Sim(state.model, req);
  try { sim.run(); } catch (e) { console.error(e); sim.step('err', 'Simulator error', String(e && e.stack || e)); sim.result = sim.result || { status: 'error' }; }
  state.sim = sim;
  renderSimResult(sim);
  save();
}
function renderSimResult(sim) {
  const r = sim.result || {};
  let statusText = r.status, tone = 'bg-emerald-700';
  if (r.status === 'proxied') { statusText = 'PROXIED'; tone = 'bg-violet-700'; }
  else if (r.status === 'refused') { statusText = 'REFUSED'; tone = 'bg-red-800'; }
  else if (typeof r.status === 'number') tone = r.status >= 500 ? 'bg-red-800' : r.status >= 400 ? 'bg-amber-700' : r.status >= 300 ? 'bg-sky-700' : 'bg-emerald-700';
  let finalLine = '';
  if (r.status === 'proxied') finalLine = `<div class="text-xs text-slate-400">Final upstream URL</div><div class="mono text-lg text-violet-200 break-all">${esc(r.proxyUrl)}</div>${r.upInfo && r.upInfo.pick ? `<div class="text-xs text-slate-400 mt-1">Peer chosen: <span class="mono text-slate-200">${esc(r.upInfo.pick.addr)}</span> (${esc(r.upInfo.method)})</div>` : ''}`;
  else if (r.location) finalLine = `<div class="text-xs text-slate-400">Redirect</div><div class="mono text-lg text-sky-200 break-all">Location: ${esc(r.location)}</div>`;
  else if (r.file) finalLine = `<div class="text-xs text-slate-400">Filesystem path</div><div class="mono text-lg ${r.traversal ? 'text-red-300' : 'text-amber-200'} break-all">${esc(r.file)}</div>${r.traversal ? '<div class="text-red-400 text-xs mt-1">⚠ Path escapes the intended directory (alias traversal).</div>' : ''}`;
  else if (r.body) finalLine = `<div class="text-xs text-slate-400">Response body</div><div class="mono text-slate-200 break-all">${esc(r.body)}</div>`;
  const srvL = sim.server ? nodeLabel(sim.server) : '—';
  const locL = sim.location ? nodeLabel(sim.location.node) : '—';
  let h = `<div class="rounded-lg border border-slate-800 bg-slate-900 p-4 flex gap-4 items-start">
    <div class="${tone} text-white rounded px-3 py-2 text-xl font-bold mono shrink-0">${esc(statusText)}</div>
    <div class="min-w-0 flex-1 space-y-1">
      <div class="text-xs text-slate-400">Server <span class="mono text-sky-300 cursor-pointer hover:underline" ${sim.server ? `data-sel="${sim.server.id}"` : ''}>${esc(srvL)}</span> · Location <span class="mono text-emerald-300 cursor-pointer hover:underline" ${sim.location ? `data-sel="${sim.location.node.id}"` : ''}>${esc(locL)}</span></div>
      ${finalLine}
    </div>
    <button id="simToTopo" class="shrink-0 text-xs px-2 py-1 rounded bg-slate-800 border border-slate-700 hover:bg-slate-700">Show path in topology</button>
  </div>`;
  // location table
  if (sim.locTable && sim.locTable.length) {
    const winner = sim.location && sim.location.node.id;
    const phaseLabel = { exact: '1 · exact (=)', prefix: '2 · prefix scan', longest: '→ longest prefix', regex: '3 · regex in order' };
    h += `<div class="mt-4"><div class="text-xs uppercase tracking-wider text-slate-400 font-semibold mb-1">Location evaluation for <span class="mono normal-case text-slate-200">${esc(sim.uri)}</span></div>
      <table class="w-full text-xs"><thead><tr class="text-slate-500 text-left"><th class="py-1 pr-2">Step</th><th class="pr-2">Location</th><th class="pr-2">Type</th><th>Result</th></tr></thead><tbody>`;
    for (const row of sim.locTable) {
      const isW = row.l.node.id === winner && (row.phase !== 'prefix' || row.l.kind !== 'prefix' || !sim.locTable.some(x => x.phase === 'regex' && x.matched && x.l.node.id === winner));
      h += `<tr class="border-t border-slate-800 ${row.l.node.id === winner && row.matched && row.phase !== 'prefix' ? 'bg-emerald-950/50' : ''}">
        <td class="py-1 pr-2 text-slate-400 whitespace-nowrap">${'&nbsp;&nbsp;'.repeat(row.depth)}${phaseLabel[row.phase]}</td>
        <td class="pr-2 mono cursor-pointer hover:underline" data-sel="${row.l.node.id}">${esc((row.l.mod ? row.l.mod + ' ' : '') + row.l.pattern)}</td>
        <td class="pr-2 text-slate-400">${esc(KIND_LABEL[row.l.kind])}</td>
        <td>${row.note ? `<span class="text-slate-500">${esc(row.note)}</span>` : row.matched ? `<span class="text-emerald-400">✓ match</span>${row.m && row.m.length > 1 ? ` <span class="mono text-amber-300">${esc(row.m.slice(1).map((c, i) => `$${i + 1}=${c ?? ''}`).join(' '))}</span>` : ''}` : '<span class="text-slate-500">✗</span>'}${isW && row.matched && row.phase !== 'prefix' ? ' <span class="text-emerald-300 font-semibold">★ winner</span>' : ''}</td></tr>`;
    }
    h += '</tbody></table></div>';
  }
  // captures
  const caps = (sim.captures || []).slice(1);
  const named = Object.entries(sim.named || {});
  if (caps.length || named.length || Object.keys(sim.userVars).length) {
    h += `<div class="mt-4"><div class="text-xs uppercase tracking-wider text-slate-400 font-semibold mb-1">Variables</div><div class="flex flex-wrap gap-1 mono text-[11px]">
      ${caps.map((c, i) => `<span class="px-1.5 py-0.5 rounded bg-amber-950 border border-amber-800">$${i + 1} = "${esc(c ?? '')}"</span>`).join('')}
      ${named.map(([k, v]) => `<span class="px-1.5 py-0.5 rounded bg-amber-950 border border-amber-800">$${esc(k)} = "${esc(v ?? '')}"</span>`).join('')}
      ${Object.entries(sim.userVars).map(([k, v]) => `<span class="px-1.5 py-0.5 rounded bg-sky-950 border border-sky-800">$${esc(k)} = "${esc(v)}"</span>`).join('')}
      <span class="px-1.5 py-0.5 rounded bg-slate-800 border border-slate-700">$uri = "${esc(sim.uri)}"</span><span class="px-1.5 py-0.5 rounded bg-slate-800 border border-slate-700">$args = "${esc(sim.args)}"</span></div></div>`;
  }
  // steps
  const icon = { ok: '✓', info: 'ℹ', warn: '⚠', err: '✖', jump: '↪' };
  const stepCls = { ok: 'step-ok', info: 'step-info', warn: 'step-warn', err: 'step-err', jump: 'step-jump' };
  h += `<div class="mt-4"><div class="text-xs uppercase tracking-wider text-slate-400 font-semibold mb-1">Step-by-step trace</div><ol class="space-y-1">`;
  sim.steps.forEach((s, i) => {
    h += `<li class="border-l-4 ${stepCls[s.kind]} bg-slate-900/70 rounded-r px-3 py-1.5"><div class="flex gap-2 items-baseline"><span class="text-slate-500 text-[11px] w-5">${i + 1}</span><span class="w-4">${icon[s.kind]}</span><span class="font-medium text-slate-100 break-all">${esc(s.title)}</span>${s.node ? `<button class="ml-auto shrink-0 text-[10px] mono text-slate-400 hover:text-sky-300" data-sel="${s.node.id}">${esc(s.node.file)}:${s.node.line}</button>` : ''}</div>${s.detail ? `<pre class="mono text-[11.5px] text-slate-400 whitespace-pre-wrap mt-0.5 ml-11">${esc(s.detail)}</pre>` : ''}</li>`;
  });
  h += '</ol></div>';
  if (r.hdrs && r.hdrs.length) h += `<div class="mt-4"><div class="text-xs uppercase tracking-wider text-slate-400 font-semibold mb-1">${r.kind === 'fastcgi' ? 'FastCGI params' : 'Headers sent upstream'}</div><table class="w-full text-xs mono">${r.hdrs.map(x => `<tr class="border-t border-slate-800"><td class="py-0.5 pr-3 text-sky-300 whitespace-nowrap">${esc(x.k)}</td><td class="pr-3 break-all">${esc(x.v)}</td><td class="text-slate-500 text-right whitespace-nowrap">${esc(x.src)}</td></tr>`).join('')}</table></div>`;
  if (sim.respHeaders && sim.respHeaders.length) h += `<div class="mt-4"><div class="text-xs uppercase tracking-wider text-slate-400 font-semibold mb-1">Response headers added by nginx</div><table class="w-full text-xs mono">${sim.respHeaders.map(x => `<tr class="border-t border-slate-800"><td class="py-0.5 pr-3 text-emerald-300 whitespace-nowrap">${esc(x.k)}</td><td class="pr-3 break-all">${esc(x.v)}</td><td class="text-slate-500 text-right whitespace-nowrap">${esc(x.src)}</td></tr>`).join('')}</table></div>`;
  $('#simOut').innerHTML = h;
}
function simFromLocation(id) {
  const n = state.model.nodeById.get(id);
  if (!n) return;
  const srv = ancestors(n).find(a => a.name === 'server');
  const li = locInfo(n);
  const host = (srv && serverNames(srv).find(x => !x.startsWith('~') && !x.includes('*') && x !== '_')) || 'localhost';
  const ls = srv ? serverListens(srv) : [];
  const ssl = ls.some(l => l.ssl);
  const port = ls[0] && ls[0].port && ![80, 443].includes(ls[0].port) ? ':' + ls[0].port : '';
  let path = li.pattern;
  if (li.isRegex) {
    path = li.pattern.replace(/^\^/, '').replace(/\$$/, '').replace(/\(\?<\w+>\\d\+\)|\\d\+|\(\\d\+\)/g, '42').replace(/\(\?:([^|)]+)[^)]*\)/g, '$1').replace(/\(([^|)]+)\|[^)]*\)/g, '$1').replace(/\(\.\+\)|\(\.\*\)|\.\+|\.\*/g, 'demo').replace(/\\\./g, '.').replace(/[\\()?+*[\]{}^$|]/g, '');
    if (!path.startsWith('/')) path = '/x/file' + path;
  } else if (li.pattern.endsWith('/')) path = li.pattern + (li.kind === 'exact' ? '' : 'example');
  $('#simUrl').value = (ssl ? 'https://' : 'http://') + host + port + path;
  $('#simMethod').value = 'GET';
  setTab('simulator');
  runSim();
}

/* ============================================================
 * LINTER UI
 * ============================================================ */
function renderLint() {
  const show = new Set($$('.lintFilter').filter(c => c.checked).map(c => c.value));
  const list = state.lint.filter(l => show.has(l.sev));
  const counts = { error: 0, warning: 0, info: 0 }; state.lint.forEach(l => counts[l.sev]++);
  $('#lintSummary').textContent = `${counts.error} errors · ${counts.warning} warnings · ${counts.info} info`;
  if (!list.length) { $('#lintList').innerHTML = '<div class="text-emerald-400">No findings for the selected severities. 🎉</div>'; return; }
  $('#lintList').innerHTML = list.map(l => `<div class="rounded-lg border border-slate-800 bg-slate-900/70 p-3">
    <div class="flex items-center gap-2"><span class="px-1.5 py-0.5 rounded text-[10px] uppercase font-semibold sev-${l.sev}">${l.sev}</span><span class="font-semibold text-slate-100">${esc(l.title)}</span><span class="text-[10px] mono text-slate-500">${esc(l.rule)}</span>
    <button class="ml-auto text-[11px] mono px-2 py-0.5 rounded bg-slate-800 border border-slate-700 hover:bg-slate-700" ${l.node ? `data-sel="${l.node.id}"` : `data-goto="${esc(l.file)}:${l.line}"`}>${esc(l.file)}:${l.line}</button></div>
    <div class="text-slate-300 mt-1 text-[13px] leading-relaxed">${esc(l.msg)}</div>
    ${l.node ? `<div class="mono text-[11.5px] text-slate-400 mt-1">${esc(pathLabel(l.node))}${pathLabel(l.node) ? ' › ' : ''}<span class="text-slate-200">${esc(shortRaw(l.node, 90))}</span></div>` : ''}
    ${l.fix ? `<div class="mt-2 text-[11px] text-slate-400">Suggested fix:</div><pre class="mono text-[11.5px] bg-slate-950 border border-slate-800 rounded p-2 mt-0.5 text-emerald-200 whitespace-pre-wrap">${esc(l.fix)}</pre>` : ''}
  </div>`).join('');
}

/* ============================================================
 * SEARCH
 * ============================================================ */
function runSearch(q, show = true) {
  q = q.trim();
  state.search = q;
  const box = $('#searchResults');
  if (!q) { state.searchHits = null; box.classList.add('hidden'); applySearchViews(); return; }
  const m = state.model;
  const ql = q.toLowerCase();
  let hits = [];
  const mm = q.match(/^(port|server|host|upstream|dir|directive|var):(.*)$/i);
  if (mm) {
    const kind = mm[1].toLowerCase(), v = mm[2].trim().toLowerCase();
    if (kind === 'port') hits = m.allNodes.filter(n => n.name === 'listen' && String(parseListen(n.args, inStream(n)).port) === v).map(n => n.parent);
    else if (kind === 'server' || kind === 'host') hits = m.allNodes.filter(n => n.name === 'server_name' && n.args.some(a => a.toLowerCase().includes(v))).map(n => n.parent);
    else if (kind === 'upstream') hits = m.allNodes.filter(n => (n.name === 'upstream' && (n.args[0] || '').toLowerCase().includes(v)) || (n.name === 'server' && n.parent && n.parent.name === 'upstream' && (n.args[0] || '').toLowerCase().includes(v)) || (/_pass$/.test(n.name) && (n.args[0] || '').toLowerCase().includes(v)));
    else if (kind === 'dir' || kind === 'directive') hits = m.allNodes.filter(n => n.name.toLowerCase() === v || (v.endsWith('*') && n.name.toLowerCase().startsWith(v.slice(0, -1))));
    else if (kind === 'var') hits = m.allNodes.filter(n => n.raw.join(' ').toLowerCase().includes('$' + v.replace(/^\$/, '')));
  } else if (q.startsWith('$')) {
    const v = ql.slice(1);
    const re = new RegExp('\\$\\{?' + v.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '(?![\\w])', 'i');
    hits = m.allNodes.filter(n => re.test(n.raw.join(' ')) || re.test(n.name) || (n.name === 'map' && (n.args[1] || '').toLowerCase() === '$' + v));
  } else {
    hits = m.allNodes.filter(n => n.name.toLowerCase().includes(ql) || n.raw.join(' ').toLowerCase().includes(ql));
  }
  hits = [...new Set(hits.filter(Boolean))];
  state.searchHits = hits;
  if (show) {
    box.innerHTML = `<div class="px-3 py-1.5 text-[11px] text-slate-400 border-b border-slate-800">${hits.length} match(es) · prefixes: port: server: upstream: dir: var: or $name</div>` +
      hits.slice(0, 200).map(n => `<div class="px-3 py-1.5 hover:bg-slate-800 cursor-pointer border-b border-slate-800/60" data-sel="${n.id}">
        <div class="mono text-[12px] text-slate-100 truncate">${esc(shortRaw(n, 100))}</div>
        <div class="text-[10.5px] text-slate-500 truncate">${esc(n.file)}:${n.line} · ${esc(pathLabel(n) || 'main')}</div></div>`).join('');
    box.classList.remove('hidden');
  }
  applySearchViews();
}
function applySearchViews() {
  if (state.tab === 'explorer') renderTree();
  if (state.tab === 'topology' && state.topo) applyTopoHighlight();
}

/* ============================================================
 * EXPORT
 * ============================================================ */
function formatConf(nodes, opts, depth = 0, endComments = []) {
  const pad = '    '.repeat(depth);
  let out = '';
  let prevBlock = false;
  nodes.forEach((n, i) => {
    if ((n.block && i > 0) || (prevBlock && !n.block)) out += '\n';
    if (opts.comments) for (const c of n.comments || []) out += pad + '#' + c + '\n';
    if (n.name === 'include' && opts.inline && n.included && n.included.length) {
      out += `${pad}# >>> include ${n.raw.join(' ')}\n`;
      for (const inc of n.included) { out += `${pad}# --- ${inc.file} ---\n` + formatConf(inc.nodes, opts, depth, inc.endComments || []); }
      out += `${pad}# <<< end include ${n.raw.join(' ')}\n`;
      prevBlock = false; return;
    }
    let head = pad + n.name;
    if (n.raw.length) {
      const one = n.raw.join(' ');
      if (pad.length + n.name.length + one.length > 110 && n.raw.length > 2) head += ' ' + n.raw[0] + '\n' + n.raw.slice(1).map(a => pad + ' '.repeat(n.name.length + 1) + a).join('\n');
      else head += ' ' + one;
    }
    if (n.block) {
      out += head + ' {\n' + formatConf(n.block, opts, depth + 1, n.endComments || []) + pad + '}\n';
      prevBlock = true;
    } else {
      out += head + ';' + (opts.comments && n.trailing != null ? '  #' + n.trailing : '') + '\n';
      prevBlock = false;
    }
  });
  if (opts.comments) for (const c of endComments) out += pad + '#' + c + '\n';
  return out;
}
function exportConf(inline, comments) {
  const m = state.model;
  if (inline) return `# Formatted by Nginx Config Viewer — includes inlined\n# Entry point: ${m.mainName}\n\n` + formatConf(m.root.block, { inline: true, comments }, 0, m.root.endComments || []);
  // all files, separately formatted
  const names = [m.mainName, ...Object.keys(m.files).filter(f => f !== m.mainName).sort()];
  return names.map(f => {
    const pr = parseConfig(m.files[f], f);
    return `# ==================== ${f} ====================\n` + formatConf(pr.nodes, { inline: false, comments }, 0, pr.endComments);
  }).join('\n');
}
function exportJSON() {
  const m = state.model;
  const conv = (n) => {
    const o = { type: n.block ? 'block' : 'directive', name: n.name, args: n.args, file: n.file, line: n.line };
    if (n.block) o.endLine = n.endLine;
    if (n.comments && n.comments.length) o.comments = n.comments;
    if (n.name === 'include') o.include = { pattern: n.args[0], resolved: (n.included || []).map(inc => ({ file: inc.file, children: inc.nodes.map(conv) })) };
    if (n.block) o.children = n.block.map(conv);
    if (n.name === 'location') { const li = locInfo(n); o.match = { modifier: li.mod || null, pattern: li.pattern, kind: li.kind, priority: KIND_PRIO[li.kind] }; }
    return o;
  };
  return JSON.stringify({
    generator: 'nginx-config-viewer', generatedAt: new Date().toISOString(), main: m.mainName, files: Object.keys(m.files),
    errors: m.errors, config: m.root.block.map(conv),
    lint: state.lint.map(l => ({ severity: l.sev, rule: l.rule, title: l.title, message: l.msg, file: l.file, line: l.line })),
  }, null, 2);
}
function mdEsc(s) { return String(s).replace(/\|/g, '\\|').replace(/\n/g, ' '); }
function exportMarkdown() {
  const m = state.model;
  const lc = { error: 0, warning: 0, info: 0 }; state.lint.forEach(l => lc[l.sev]++);
  let md = `# Nginx configuration documentation\n\n_Generated ${new Date().toISOString().slice(0, 16).replace('T', ' ')} UTC from \`${m.mainName}\`${Object.keys(m.files).length > 1 ? ` and ${Object.keys(m.files).length - 1} included file(s)` : ''}._\n\n`;
  md += `## Overview\n\n| Item | Count |\n|---|---|\n| Files | ${Object.keys(m.files).length} |\n| HTTP servers | ${m.httpServers.length} |\n| Stream servers | ${m.streamServers.length} |\n| Locations | ${m.allNodes.filter(n => n.name === 'location').length} |\n| Upstreams | ${m.upstreams.size + m.streamUpstreams.size} |\n| Lint findings | ${lc.error} errors, ${lc.warning} warnings, ${lc.info} info |\n\n`;
  md += `## Files\n\n${Object.keys(m.files).map(f => `- \`${f}\`${f === m.mainName ? ' (main)' : ''} — ${m.files[f].split('\n').length} lines`).join('\n')}\n\n`;
  const ports = new Map();
  for (const s of m.httpServers) for (const l of serverListens(s)) { const k = l.port + (l.ssl ? ' (TLS)' : ''); if (!ports.has(k)) ports.set(k, []); const lbl = (serverNames(s)[0] || '(no name)') + (l.def ? ' *default*' : ''); if (!ports.get(k).includes(lbl)) ports.get(k).push(lbl); }
  for (const s of m.streamServers) for (const l of serverListens(s)) { const k = l.port + (l.udp ? '/udp' : '/tcp') + ' (stream)'; if (!ports.has(k)) ports.set(k, []); const pp = dir1(s, 'proxy_pass'); ports.get(k).push('→ ' + (pp ? pp.args[0] : '?')); }
  md += `## Listeners\n\n| Port | Servers |\n|---|---|\n${[...ports].map(([p, s]) => `| ${p} | ${mdEsc(s.join(', '))} |`).join('\n')}\n\n`;
  md += `## HTTP servers\n\n`;
  for (const s of m.httpServers) {
    const eff = effectiveDirectives(s);
    const names = serverNames(s);
    md += `### ${names[0] || '(no server_name)'}\n\n`;
    md += `- **Source:** \`${s.file}:${s.line}\`\n- **server_name:** ${names.map(n => '`' + n + '`').join(' ') || '—'}\n- **listen:** ${serverListens(s).map(l => '`' + l.raw + '`').join(', ')}\n`;
    const proto = effValues(eff, 'ssl_protocols')[0];
    if (serverListens(s).some(l => l.ssl)) md += `- **TLS:** ${proto ? proto.args.join(' ') : 'build default'}; certificate \`${(effValues(eff, 'ssl_certificate')[0] || { args: ['—'] }).args[0]}\`\n`;
    const root = effValues(eff, 'root')[0];
    if (root) md += `- **root:** \`${root.args[0]}\`\n`;
    const hdrs = effHeaders(eff, 'add_header');
    if (hdrs.length) md += `- **Response headers:** ${hdrs.map(h => '`' + h.key + '`').join(', ')}\n`;
    const sret = dirs(s, 'return')[0];
    if (sret) md += `- **Server-level:** \`return ${sret.args.join(' ')}\`\n`;
    for (const rw of dirs(s, 'rewrite')) md += `- **Rewrite:** \`${rw.args.join(' ')}\`\n`;
    const rows = [];
    const walk = (blk, depth) => dirs(blk, 'location').forEach(l => { rows.push({ l, depth }); walk(l, depth + 1); });
    walk(s, 0);
    if (rows.length) {
      md += `\n| Priority | Location | Match type | Handler / target | Notes |\n|---|---|---|---|---|\n`;
      for (const { l, depth } of rows) {
        const li = locInfo(l);
        const t = locTargets(l).map(t => t.kind === 'up' ? `upstream \`${t.label.replace('upstream ', '')}\`${t.via ? ' ' + t.via : ''}` : t.kind === 'fs' ? `${t.label} \`${t.sub}\`` : `${t.label} ${t.sub ? '`' + t.sub + '`' : ''}`).join('<br>');
        const pp = (l.children || []).find(c => /_pass$/.test(c.name));
        const notes = [];
        if (pp) notes.push('`' + pp.name + ' ' + pp.args.join(' ') + '`');
        const tf = dir1(l, 'try_files'); if (tf) notes.push('`try_files ' + tf.args.join(' ') + '`');
        const le = dir1(l, 'limit_except'); if (le) notes.push('methods: ' + le.args.join(' '));
        for (const k of ['client_max_body_size', 'proxy_read_timeout', 'expires']) { const d = dir1(l, k); if (d) notes.push(`\`${k} ${d.args.join(' ')}\``); }
        md += `| ${KIND_PRIO[li.kind]} | ${'↳ '.repeat(depth)}\`${mdEsc((li.mod ? li.mod + ' ' : '') + li.pattern)}\` | ${KIND_LABEL[li.kind]} | ${mdEsc(t)} | ${mdEsc(notes.join('; '))} |\n`;
      }
    }
    md += '\n';
  }
  const ups = [...m.upstreams, ...m.streamUpstreams];
  if (ups.length) {
    md += `## Upstreams\n\n`;
    for (const [name, up] of ups) {
      const meth = ['least_conn', 'ip_hash', 'hash', 'random'].map(n => dir1(up, n)).find(Boolean);
      const ka = dir1(up, 'keepalive');
      md += `### ${name}${inStream(up) ? ' (stream)' : ''}\n\n- **Balancing:** ${meth ? '`' + (meth.name + ' ' + meth.args.join(' ')).trim() + '`' : 'weighted round-robin'}${ka ? `\n- **keepalive:** ${ka.args[0]}` : ''}\n- **Source:** \`${up.file}:${up.line}\`\n\n| Server | Weight | Flags |\n|---|---|---|\n`;
      for (const s of dirs(up, 'server')) {
        const w = (s.args.find(a => a.startsWith('weight=')) || 'weight=1').slice(7);
        md += `| \`${s.args[0]}\` | ${w} | ${mdEsc(s.args.slice(1).filter(a => !a.startsWith('weight=')).join(' ') || '—')} |\n`;
      }
      md += '\n';
    }
  }
  if (m.streamServers.length) {
    md += `## Stream (TCP/UDP) servers\n\n| Listen | proxy_pass | Timeouts |\n|---|---|---|\n`;
    for (const s of m.streamServers) md += `| ${serverListens(s).map(l => '`' + l.raw + '`').join(', ')} | \`${(dir1(s, 'proxy_pass') || { args: ['—'] }).args[0]}\` | ${['proxy_connect_timeout', 'proxy_timeout'].map(k => dir1(s, k)).filter(Boolean).map(d => '`' + d.name + ' ' + d.args[0] + '`').join(', ') || '—'} |\n`;
    md += '\n';
  }
  if (m.maps.size) {
    md += `## Maps\n\n`;
    for (const [v, mp] of m.maps) md += `- \`$${v}\` from \`${mp.args[0]}\`: ${mp.children.map(c => '`' + c.name + '` → `' + (c.args[0] ?? '') + '`').join(', ')}\n`;
    md += '\n';
  }
  md += `## Lint findings\n\n`;
  md += state.lint.length ? `| Severity | Rule | Where | Finding |\n|---|---|---|---|\n${state.lint.map(l => `| ${l.sev.toUpperCase()} | ${l.rule} | \`${l.file}:${l.line}\` | ${mdEsc(l.title + ': ' + l.msg)} |`).join('\n')}\n` : 'No findings.\n';
  return md;
}
function currentExport() {
  const fmt = ($$('input[name=expFmt]').find(r => r.checked) || {}).value || 'conf';
  if (fmt === 'json') return { text: exportJSON(), name: 'nginx-ast.json', type: 'application/json' };
  if (fmt === 'md') return { text: exportMarkdown(), name: 'nginx-routes.md', type: 'text/markdown' };
  return { text: exportConf($('#expInline').checked, $('#expComments').checked), name: $('#expInline').checked ? 'nginx.conf' : 'nginx-formatted.conf', type: 'text/plain' };
}
function renderExport() { $('#expOut').value = currentExport().text; }

/* ============================================================
 * EVENTS
 * ============================================================ */
function bind() {
  $('#presetSel').innerHTML = PRESETS.map(p => `<option value="${p.id}">${esc(p.name)}</option>`).join('') + '<option value="__custom" disabled>Custom (edited)</option>';
  $('#presetSel').addEventListener('change', e => loadPreset(e.target.value));
  $('#editor').addEventListener('input', e => { state.files[state.active] = e.target.value; analyzeSoon(); });
  $('#editor').addEventListener('keydown', e => {
    if (e.key === 'Tab') { e.preventDefault(); const t = e.target, s = t.selectionStart; t.setRangeText('    ', s, t.selectionEnd, 'end'); state.files[state.active] = t.value; analyzeSoon(); }
  });
  $('#editor').addEventListener('dragover', e => e.preventDefault());
  $('#editor').addEventListener('drop', e => { e.preventDefault(); if (e.dataTransfer.files.length) addFiles(e.dataTransfer.files); });
  $('#fileList').addEventListener('click', e => { const d = e.target.closest('[data-file]'); if (!d) return; state.active = d.dataset.file; refreshEditor(); renderFileList(); });
  $('#fileUpload').addEventListener('change', e => { if (e.target.files.length) addFiles(e.target.files); e.target.value = ''; });
  $('#btnNewFile').addEventListener('click', () => {
    const name = prompt('File name (match the include path, e.g. "snippets/ssl.conf", "proxy_params", "sites-enabled/app.conf"):', 'snippets/new.conf');
    if (!name) return;
    if (state.files[name] != null && !confirm(`"${name}" exists. Replace it?`)) return;
    state.files[name] = `# ${name}\n`; state.active = name; refreshEditor(); analyze();
  });
  $('#btnRename').addEventListener('click', () => {
    const old = state.active; const name = prompt('Rename file to:', old);
    if (!name || name === old) return;
    if (state.files[name] != null) { toast('A file with that name exists.'); return; }
    state.files[name] = state.files[old]; delete state.files[old];
    if (state.main === old) state.main = name;
    if (state.codeFile === old) state.codeFile = name;
    state.active = name; refreshEditor(); analyze();
  });
  $('#btnMain').addEventListener('click', () => { state.main = state.active; state.codeFile = state.active; analyze(); toast(`"${state.active}" is now the entry point.`); });
  $('#btnDelete').addEventListener('click', () => {
    const f = state.active;
    if (Object.keys(state.files).length <= 1) { toast('Cannot delete the last file.'); return; }
    if (!confirm(`Delete "${f}"?`)) return;
    delete state.files[f];
    const rest = Object.keys(state.files);
    if (state.main === f) state.main = rest[0];
    state.active = state.main; refreshEditor(); analyze();
  });
  $$('.tabbtn').forEach(b => b.addEventListener('click', () => setTab(b.dataset.tab)));
  // delegated selection
  document.addEventListener('click', e => {
    const tog = e.target.closest('[data-inc]');
    if (tog) { e.stopPropagation(); const k = tog.dataset.inc; state.expanded.has(k) ? state.expanded.delete(k) : state.expanded.add(k); renderCode(); return; }
    const sl = e.target.closest('[data-simloc]');
    if (sl) { simFromLocation(+sl.dataset.simloc); return; }
    const s = e.target.closest('[data-sel]');
    if (s) { e.preventDefault(); $('#searchResults').classList.add('hidden'); selectNode(+s.dataset.sel); return; }
    const g = e.target.closest('[data-goto]');
    if (g) { const [f, l] = [g.dataset.goto.slice(0, g.dataset.goto.lastIndexOf(':')), +g.dataset.goto.slice(g.dataset.goto.lastIndexOf(':') + 1)]; gotoFileLine(f, l); return; }
    const sm = e.target.closest('[data-sample]');
    if (sm) { const p = PRESETS.find(x => x.id === state.presetId); const [mt, u] = p.samples[+sm.dataset.sample]; $('#simMethod').value = mt; $('#simUrl').value = u; runSim(); return; }
    if (!e.target.closest('#searchResults') && e.target.id !== 'search') $('#searchResults').classList.add('hidden');
  });
  $('#tree').addEventListener('click', e => { const t = e.target.closest('.tnode'); if (t) { e.preventDefault(); selectNode(+t.dataset.id); } });
  $('#code').addEventListener('click', e => {
    if (e.target.closest('[data-inc]')) return;
    const row = e.target.closest('.crow'); if (!row) return;
    const f = row.dataset.file, l = +row.dataset.line;
    const n = state.model.allNodes.find(x => x.file === f && x.line === l) || state.model.allNodes.filter(x => x.block && x.file === f && x.line <= l && x.endLine >= l).pop();
    if (n) { state.sel = n.id; state.selRef = { file: n.file, line: n.line, name: n.name }; renderTree(); renderInspector($('#inspector'), n.id); $$('#code .crow').forEach(r => r.classList.toggle('sel', r.dataset.file === n.file && +r.dataset.line >= n.line && +r.dataset.line <= n.endLine)); }
  });
  $('#codeFileSel').addEventListener('change', e => { state.codeFile = e.target.value; renderCode(); });
  $('#btnExpandAll').addEventListener('click', () => expandAll(true));
  $('#btnCollapseAll').addEventListener('click', () => expandAll(false));
  $('#treeShowDirs').addEventListener('change', renderTree);
  // topology
  const topo = $('#topo');
  topo.addEventListener('click', e => {
    const g = e.target.closest('.topo-node');
    state.topoSel = g ? g.dataset.key : null;
    $$('.topo-node').forEach(x => x.classList.toggle('sel', x === g));
    renderTopoInspector();
  });
  topo.addEventListener('mouseover', e => {
    const g = e.target.closest('.topo-node'); if (!g) return;
    const k = g.dataset.key;
    const conn = new Set([k]);
    // walk both directions
    let changed = true;
    const edges = state.topo.edges;
    const fwd = (key) => edges.filter(x => x.a === key).map(x => x.b), back = (key) => edges.filter(x => x.b === key).map(x => x.a);
    const walk = (key, f, seen) => { for (const n of f(key)) if (!seen.has(n)) { seen.add(n); walk(n, f, seen); } };
    walk(k, fwd, conn); walk(k, back, conn); void changed;
    $$('.topo-edge').forEach(p => p.classList.toggle('hov', conn.has(p.dataset.a) && conn.has(p.dataset.b)));
  });
  topo.addEventListener('mouseout', e => { if (!e.relatedTarget || !e.relatedTarget.closest || !e.relatedTarget.closest('.topo-node')) $$('.topo-edge.hov').forEach(p => p.classList.remove('hov')); });
  $('#topoFit').addEventListener('change', renderTopology);
  $('#btnToggleSide').addEventListener('click', () => { $('#sidePanel').classList.toggle('hidden'); renderTab(); });
  $('#btnFit').addEventListener('click', () => { state.sim = null; state.topoSel = null; renderTopology(); });
  // simulator
  $('#simRun').addEventListener('click', runSim);
  $('#simUrl').addEventListener('keydown', e => { if (e.key === 'Enter') runSim(); });
  $('#simOut').addEventListener('click', e => { if (e.target.id === 'simToTopo') setTab('topology'); });
  $('#simFs').addEventListener('input', save);
  // lint
  $$('.lintFilter').forEach(c => c.addEventListener('change', renderLint));
  // export
  $$('input[name=expFmt]').forEach(r => r.addEventListener('change', renderExport));
  $('#expInline').addEventListener('change', renderExport);
  $('#expComments').addEventListener('change', renderExport);
  $('#expCopy').addEventListener('click', async () => {
    const t = currentExport().text;
    try { await navigator.clipboard.writeText(t); toast('Copied to clipboard'); }
    catch (e) { $('#expOut').select(); document.execCommand('copy'); toast('Copied'); }
  });
  $('#expDownload').addEventListener('click', () => {
    const x = currentExport();
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([x.text], { type: x.type }));
    a.download = x.name; document.body.appendChild(a); a.click();
    setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 500);
  });
  // search
  const si = $('#search');
  let st;
  si.addEventListener('input', () => { clearTimeout(st); st = setTimeout(() => runSearch(si.value), 150); });
  si.addEventListener('focus', () => { if (si.value.trim()) runSearch(si.value); });
  si.addEventListener('keydown', e => { if (e.key === 'Escape') { si.value = ''; runSearch(''); si.blur(); } if (e.key === 'Enter') { const f = $('#searchResults [data-sel]'); if (f) f.click(); } });
  // tooltips
  const tip = $('#tip');
  document.addEventListener('mouseover', e => {
    const d = e.target.closest('[data-d]');
    if (!d) { tip.style.display = 'none'; return; }
    const name = d.dataset.d, doc = DOCS[name];
    if (!doc) { tip.style.display = 'none'; return; }
    const extra = ARRAY_DIRECTIVES.has(name) ? '<div class="mt-1 text-amber-300">All-or-nothing inheritance</div>' : NON_INHERITED.has(name) ? '<div class="mt-1 text-slate-400">Not inherited</div>' : '<div class="mt-1 text-slate-400">Inherited by nested blocks unless redefined</div>';
    tip.innerHTML = `<div class="mono font-semibold text-sky-300">${esc(name)}</div><div class="mt-0.5 leading-relaxed">${esc(doc)}</div>${extra}<div class="mt-1 text-[10px] text-slate-500">nginx.org/r/${esc(name)}</div>`;
    tip.style.display = 'block';
  });
  document.addEventListener('mousemove', e => {
    if (tip.style.display !== 'block') return;
    const x = Math.min(e.clientX + 14, window.innerWidth - tip.offsetWidth - 8), y = Math.min(e.clientY + 16, window.innerHeight - tip.offsetHeight - 8);
    tip.style.left = x + 'px'; tip.style.top = y + 'px';
  });
  document.addEventListener('keydown', e => { if (e.key === '/' && document.activeElement.tagName !== 'TEXTAREA' && document.activeElement.tagName !== 'INPUT') { e.preventDefault(); si.focus(); } });
}

function init() {
  bind();
  let saved = null;
  try { saved = JSON.parse(localStorage.getItem(STORE_KEY) || 'null'); } catch (e) { saved = null; }
  if (saved && saved.files && Object.keys(saved.files).length) {
    state.files = saved.files; state.main = saved.main; state.active = saved.active && saved.files[saved.active] != null ? saved.active : saved.main;
    state.presetId = saved.presetId; state.codeFile = state.main;
    $('#simFs').value = saved.fs || '';
    const p = PRESETS.find(x => x.id === saved.presetId);
    $('#presetSel').value = p ? p.id : PRESETS[0].id;
    if (p && p.samples[0]) { $('#simMethod').value = p.samples[0][0]; $('#simUrl').value = p.samples[0][1]; }
    renderSamples(); refreshEditor(); analyze();
  } else loadPreset('api-gateway');
}
init();

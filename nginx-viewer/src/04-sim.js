/* ============================================================
 * ROUTE SIMULATOR
 * ============================================================ */
function pcreToJs(pattern, ci) {
  let p = pattern, flags = ci ? 'i' : '';
  const m = p.match(/^\(\?([imsx]+)\)/);
  if (m) { if (m[1].includes('i')) flags += flags.includes('i') ? '' : 'i'; if (m[1].includes('s')) flags += 's'; p = p.slice(m[0].length); }
  p = p.replace(/\(\?P<([A-Za-z_]\w*)>/g, '(?<$1>').replace(/\(\?'([A-Za-z_]\w*)'/g, '(?<$1>').replace(/\\Z/g, '$').replace(/\\A/g, '^').replace(/\\z/g, '$');
  try { return new RegExp(p, flags); } catch (e) { return { error: e.message }; }
}
function ipToInt(ip) { const p = ip.split('.').map(Number); if (p.length !== 4 || p.some(x => isNaN(x) || x < 0 || x > 255)) return null; return ((p[0] << 24) >>> 0) + (p[1] << 16) + (p[2] << 8) + p[3]; }
function ipMatch(ip, rule) {
  if (rule === 'all') return true;
  if (rule.includes(':') || ip.includes(':')) return rule === ip;
  const [net, bitsS] = rule.split('/');
  const bits = bitsS == null ? 32 : +bitsS;
  const a = ipToInt(ip), b = ipToInt(net);
  if (a == null || b == null) return false;
  if (bits === 0) return true;
  const mask = bits >= 32 ? 0xffffffff : (~((1 << (32 - bits)) - 1)) >>> 0;
  return ((a & mask) >>> 0) === ((b & mask) >>> 0);
}
function strHash(s) { let h = 2166136261; for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 16777619); } return h >>> 0; }

function serverNameMatch(names, host) {
  host = (host || '').toLowerCase();
  let best = null;
  const rank = { exact: 1, lead: 2, trail: 3, regex: 4 };
  const consider = (r) => { if (!best || rank[r.type] < rank[best.type] || (rank[r.type] === rank[best.type] && r.type !== 'regex' && r.len > best.len)) best = r; };
  for (const nm of names) {
    const n = nm.toLowerCase();
    if (n.startsWith('~')) {
      const re = pcreToJs(nm.slice(1), true);
      if (re.error) continue;
      const m = re.exec(host);
      if (m) consider({ type: 'regex', name: nm, m, len: 0 });
    } else if (n === host) consider({ type: 'exact', name: nm, len: n.length });
    else if (n.startsWith('*.') && host.endsWith(n.slice(1))) consider({ type: 'lead', name: nm, len: n.length });
    else if (n.startsWith('.') && (host === n.slice(1) || host.endsWith(n))) consider({ type: 'lead', name: nm, len: n.length });
    else if (n.endsWith('.*') && host.startsWith(n.slice(0, -1))) consider({ type: 'trail', name: nm, len: n.length });
  }
  return best;
}

class Sim {
  constructor(model, req) {
    this.model = model; this.req = req;
    this.steps = [];
    this.captures = []; this.named = {};
    this.userVars = {};
    this.mapCache = {};
    this.fs = new Set(req.fs.map(normPath));
    this.fsList = [...this.fs];
    this.hl = { servers: new Set(), locations: new Set(), nodes: new Set(), targets: new Set() };
  }
  exists(p) { return this.fs.has(normPath(p)); }
  dirExists(p) { const d = normPath(p).replace(/\/?$/, '/'); return this.fs.has(d) || this.fsList.some(x => x.startsWith(d)); }
  step(kind, title, detail, node) { this.steps.push({ kind, title, detail: detail || '', node: node || null }); if (node) this.hl.nodes.add(node.id); }

  /* ---------- variables ---------- */
  getVar(name) {
    const r = this.req;
    if (/^\d$/.test(name)) return this.captures[+name] ?? '';
    if (Object.prototype.hasOwnProperty.call(this.userVars, name)) return this.userVars[name];
    if (Object.prototype.hasOwnProperty.call(this.named, name)) return this.named[name] ?? '';
    const low = name.toLowerCase();
    if (low.startsWith('http_')) return r.headers[low.slice(5).replace(/_/g, '-')] ?? '';
    if (low.startsWith('arg_')) { const v = new URLSearchParams(this.args).get(name.slice(4)); return v ?? ''; }
    if (low.startsWith('cookie_')) {
      const c = r.headers['cookie'] || ''; const want = name.slice(7);
      for (const part of c.split(/;\s*/)) { const i = part.indexOf('='); if (i > 0 && part.slice(0, i) === want) return part.slice(i + 1); }
      return '';
    }
    switch (low) {
      case 'uri': case 'document_uri': return this.uri;
      case 'request_uri': return r.requestUri;
      case 'args': case 'query_string': return this.args;
      case 'is_args': return this.args ? '?' : '';
      case 'host': return r.hostHeader ? r.hostHeader.replace(/:\d+$/, '').toLowerCase() : (this.serverNameVar || '');
      case 'hostname': return 'nginx-host';
      case 'scheme': return r.scheme;
      case 'https': return r.scheme === 'https' ? 'on' : '';
      case 'request_method': return r.method;
      case 'remote_addr': case 'realip_remote_addr': return r.ip;
      case 'binary_remote_addr': return '<4-byte ' + r.ip + '>';
      case 'remote_port': return '52344';
      case 'server_port': return String(r.port);
      case 'server_addr': return '10.0.0.1';
      case 'server_name': return this.serverNameVar || '';
      case 'server_protocol': return 'HTTP/1.1';
      case 'request': return `${r.method} ${r.requestUri} HTTP/1.1`;
      case 'request_id': return '7f3c9a1be2d84c05a6f1e0d2c3b4a597';
      case 'proxy_add_x_forwarded_for': return r.headers['x-forwarded-for'] ? r.headers['x-forwarded-for'] + ', ' + r.ip : r.ip;
      case 'proxy_host': return this.proxyHost || '';
      case 'document_root': return this.docRoot || '/etc/nginx/html';
      case 'realpath_root': return this.docRoot || '/etc/nginx/html';
      case 'request_filename': return this.requestFilename || '';
      case 'fastcgi_script_name': return this.uri.endsWith('/') ? this.uri + (this.fastcgiIndex || '') : this.uri;
      case 'content_type': return r.headers['content-type'] || '';
      case 'content_length': return r.headers['content-length'] || '';
      case 'time_local': return '14/Dec/2026:13:50:42 +0000';
      case 'msec': return '1797256242.000';
      case 'status': return '';
      case 'ssl_protocol': return r.scheme === 'https' ? 'TLSv1.3' : '';
    }
    if (this.model.maps.has(name)) return this.evalMap(name);
    return null; // unknown
  }
  evalMap(name) {
    if (name in this.mapCache) return this.mapCache[name];
    this.mapCache[name] = '';
    const m = this.model.maps.get(name);
    const src = this.interp(m.args[0] || '');
    let def = '', result = null, how = 'default';
    const hostnames = m.children.some(c => c.name === 'hostnames');
    const entries = m.children.filter(c => !['default', 'hostnames', 'volatile', 'include'].includes(c.name));
    for (const c of entries) { if (!c.name.startsWith('~') && c.name === src) { result = c.args[0] ?? ''; how = `exact "${c.name}"`; break; } }
    if (result == null && hostnames) for (const c of entries) {
      const k = c.name.toLowerCase();
      if ((k.startsWith('*.') && src.endsWith(k.slice(1))) || (k.startsWith('.') && (src === k.slice(1) || src.endsWith(k)))) { result = c.args[0] ?? ''; how = `wildcard "${c.name}"`; break; }
    }
    if (result == null) for (const c of entries) {
      if (!c.name.startsWith('~')) continue;
      const ci = c.name.startsWith('~*');
      const re = pcreToJs(c.name.slice(ci ? 2 : 1), ci);
      if (re.error) continue;
      const mm = re.exec(src);
      if (mm) { const saveC = this.captures; this.captures = mm; result = this.interp(c.args[0] ?? ''); this.captures = saveC; how = `regex "${c.name}"`; break; }
    }
    const d = dir1(m, 'default');
    if (result == null) result = d ? (d.args[0] ?? '') : def;
    else result = this.interp(result);
    this.mapCache[name] = result;
    this.step('info', `map $${name} = "${result}"`, `source "${m.args[0]}" → "${src}" matched ${how}`, m);
    return result;
  }
  interp(str) {
    return String(str).replace(/\$\{(\w+)\}|\$(\w+)/g, (all, a, b) => {
      const v = this.getVar(a || b);
      return v == null ? all : v;
    });
  }

  /* ---------- server selection ---------- */
  selectServer() {
    const r = this.req;
    const servers = this.model.httpServers;
    const onPort = servers.filter(s => serverListens(s).some(l => l.port === r.port));
    const listenRows = servers.map(s => ({ s, ls: serverListens(s) }));
    if (!onPort.length) {
      this.step('err', `No server listens on port ${r.port}`, `Ports configured: ${[...new Set(listenRows.flatMap(x => x.ls.map(l => l.port)))].join(', ') || 'none'}. The connection would be refused.`);
      return null;
    }
    const hostName = (r.hostHeader || '').replace(/:\d+$/, '');
    const cands = onPort.map(s => ({ s, match: serverNameMatch(serverNames(s), hostName), def: serverListens(s).some(l => l.port === r.port && l.def) }));
    const rank = { exact: 1, lead: 2, trail: 3, regex: 4 };
    let chosen = null, why = '';
    const byType = (t) => cands.filter(c => c.match && c.match.type === t);
    for (const t of ['exact', 'lead', 'trail']) {
      const list = byType(t);
      if (list.length) { list.sort((a, b) => b.match.len - a.match.len); chosen = list[0]; why = { exact: 'exact name match', lead: 'longest wildcard name starting with *', trail: 'longest wildcard name ending with *' }[t] + ` "${chosen.match.name}"`; break; }
    }
    if (!chosen) {
      // regex names: first in config order
      for (const c of cands) {
        const names = serverNames(c.s).filter(n => n.startsWith('~'));
        for (const n of names) {
          const re = pcreToJs(n.slice(1), true);
          if (re.error) continue;
          const m = re.exec(hostName.toLowerCase());
          if (m) { chosen = Object.assign({}, c, { match: { type: 'regex', name: n, m } }); why = `first matching regular expression name "${n}"`; break; }
        }
        if (chosen) break;
      }
    }
    if (!chosen) {
      const d = cands.find(c => c.def);
      if (d) { chosen = d; why = `no server_name matched "${hostName}" → default_server for port ${r.port}`; }
      else { chosen = cands[0]; why = `no server_name matched "${hostName}" → first server defined for port ${r.port} (implicit default)`; }
    }
    if (chosen.match && chosen.match.type === 'regex' && chosen.match.m) {
      this.captures = Array.from(chosen.match.m);
      Object.assign(this.named, chosen.match.m.groups || {});
    }
    this.serverNameVar = serverNames(chosen.s)[0] || '';
    const tbl = cands.map(c => `${c === chosen || c.s === chosen.s ? '★' : ' '} ${serverNames(c.s).join(' ') || '(no server_name)'}${c.def ? ' [default_server]' : ''} — ${c.match ? c.match.type : 'no match'}`).join('\n');
    this.step('ok', `Server selected: ${nodeLabel(chosen.s)}`, `Host "${hostName}" on port ${r.port}: ${why}.\nCandidates on port ${r.port}:\n${tbl}`, chosen.s);
    const ls = serverListens(chosen.s).find(l => l.port === r.port);
    if (r.scheme === 'https' && ls && !ls.ssl) this.step('warn', 'TLS mismatch', `The URL uses https but "listen ${ls.raw}" has no ssl flag. The TLS handshake would fail (plain HTTP on this port).`, ls.node);
    if (r.scheme === 'http' && ls && ls.ssl) this.step('warn', 'Plain HTTP sent to an SSL port', `"listen ${ls.raw}" expects TLS; nginx answers 400 "The plain HTTP request was sent to HTTPS port".`, ls.node);
    if (Object.keys(this.named).length) this.step('info', 'Named captures from server_name', Object.entries(this.named).map(([k, v]) => `$${k} = "${v}"`).join('\n'));
    this.hl.servers.add(chosen.s.id);
    return chosen.s;
  }

  /* ---------- location search (nginx ngx_http_core_find_location) ---------- */
  findLocation(container, uri, rows, depth = 0) {
    const locs = (container.children || []).filter(c => c.name === 'location' && c.block).map(locInfo);
    let best = null;
    for (const l of locs) {
      if (l.named) continue;
      if (l.mod === '=') {
        const ok = l.pattern === uri;
        rows.push({ l, depth, phase: 'exact', matched: ok });
        if (ok) return { loc: l, final: true, how: 'exact match (=) — search stops immediately' };
      }
    }
    for (const l of locs) {
      if (l.named || l.mod === '=' || l.isRegex) continue;
      const ok = uri.startsWith(l.pattern);
      rows.push({ l, depth, phase: 'prefix', matched: ok });
      if (ok && (!best || l.pattern.length > best.pattern.length)) best = l;
    }
    let result = null, noregex = false;
    if (best) {
      noregex = best.mod === '^~';
      rows.push({ l: best, depth, phase: 'longest', matched: true });
      const inner = this.findLocation(best.node, uri, rows, depth + 1);
      if (inner && inner.final) return inner;
      result = inner || { loc: best, final: false, how: noregex ? 'longest prefix is ^~ — regex locations are NOT checked' : 'longest matching prefix (no regex matched)' };
    }
    if (!noregex) {
      for (const l of locs) {
        if (!l.isRegex) continue;
        const re = pcreToJs(l.pattern, l.mod === '~*');
        if (re.error) { rows.push({ l, depth, phase: 'regex', matched: false, note: 'invalid regex for JS engine: ' + re.error }); continue; }
        const m = re.exec(uri);
        rows.push({ l, depth, phase: 'regex', matched: !!m, m });
        if (m) {
          this.captures = Array.from(m);
          Object.assign(this.named, m.groups || {});
          const inner = this.findLocation(l.node, uri, rows, depth + 1);
          if (inner) return Object.assign(inner, { final: true });
          return { loc: l, final: true, how: `first matching regex (${l.mod}) in configuration order`, m };
        }
      }
    } else {
      for (const l of locs) if (l.isRegex) rows.push({ l, depth, phase: 'regex', matched: false, note: 'skipped (^~)' });
    }
    return result;
  }

  /* ---------- rewrite-module phase ---------- */
  evalIf(node) {
    let cond = node.args.join(' ').trim();
    if (cond.startsWith('(')) cond = cond.slice(1);
    if (cond.endsWith(')')) cond = cond.slice(0, -1);
    cond = cond.trim();
    let m;
    if ((m = cond.match(/^(!?)-([fdex])\s+(.+)$/))) {
      const path = this.interp(m[3].replace(/^["']|["']$/g, ''));
      let exists;
      if (m[2] === 'd') exists = this.dirExists(path);
      else if (m[2] === 'f' || m[2] === 'x') exists = this.exists(path);
      else exists = this.exists(path) || this.dirExists(path);
      return { result: m[1] ? !exists : exists, explain: `${m[1]}-${m[2]} "${path}" → ${exists ? 'exists' : 'not found'} (from simulated filesystem)` };
    }
    if ((m = cond.match(/^(\S+)\s*(!=|=|!~\*|~\*|!~|~)\s*(.*)$/))) {
      const left = this.interp(m[1]);
      let right = m[3].trim();
      const op = m[2];
      if (op === '=' || op === '!=') {
        right = this.interp(right.replace(/^["']|["']$/g, ''));
        const eq = left === right;
        return { result: op === '=' ? eq : !eq, explain: `"${left}" ${op} "${right}"` };
      }
      const re = pcreToJs(right.replace(/^["']|["']$/g, ''), op.includes('*'));
      if (re.error) return { result: false, explain: 'regex error: ' + re.error };
      const mm = re.exec(left);
      if (mm && !op.startsWith('!')) { this.captures = Array.from(mm); Object.assign(this.named, mm.groups || {}); }
      return { result: op.startsWith('!') ? !mm : !!mm, explain: `"${left}" ${op} /${right}/ → ${mm ? 'match' : 'no match'}` };
    }
    const v = this.interp(cond);
    const truthy = v !== '' && v !== '0' && !/^\$/.test(v);
    return { result: truthy, explain: `${cond} = "${/^\$/.test(v) ? '' : v}" → ${truthy ? 'non-empty, not "0"' : 'empty or "0"'}` };
  }

  /** Runs rewrite-module directives of a block. Returns {action:'return'|'last'|'break'|'redirect'|'continue', ...} */
  runRewritePhase(block, where) {
    const r = this.req;
    for (const d of block.children || []) {
      if (d.name === 'set') {
        const v = this.interp(d.args[1] ?? '');
        this.userVars[(d.args[0] || '').replace(/^\$/, '')] = v;
        this.step('info', `set ${d.args[0]} = "${v}"`, '', d);
      } else if (d.name === 'break') {
        this.step('info', 'break — stop rewrite-module processing', '', d);
        return { action: 'break' };
      } else if (d.name === 'return') {
        return this.doReturn(d);
      } else if (d.name === 'rewrite') {
        const [pat, repl = '', flag = ''] = d.args;
        const re = pcreToJs(pat, false);
        if (re.error) { this.step('warn', `rewrite regex invalid in JS engine`, re.error, d); continue; }
        const m = re.exec(this.uri);
        if (!m) { this.step('info', `rewrite ${pat} — no match on "${this.uri}"`, '', d); continue; }
        this.captures = Array.from(m); Object.assign(this.named, m.groups || {});
        let target = this.interp(repl);
        const caps = this.captures.slice(1).map((c, i) => `$${i + 1}="${c ?? ''}"`).join(' ');
        if (/^(https?:\/\/)/.test(target) || /^\$scheme/.test(repl) || flag === 'redirect' || flag === 'permanent') {
          const code = flag === 'permanent' ? 301 : 302;
          if (!/^https?:\/\//.test(target)) target = `${r.scheme}://${r.hostHeader || this.serverNameVar}${target}`;
          if (!repl.includes('?') && this.args) target += (target.includes('?') ? '&' : '?') + this.args;
          this.step('jump', `rewrite → ${code} redirect`, `${pat} matched "${this.uri}" ${caps}\nLocation: ${target}`, d);
          return { action: 'redirect', status: code, location: target };
        }
        let newArgs = this.args;
        if (target.includes('?')) {
          const qi = target.indexOf('?');
          const q = target.slice(qi + 1);
          target = target.slice(0, qi);
          if (repl.endsWith('?')) newArgs = q; else newArgs = q && this.args ? q + '&' + this.args : (q || this.args);
        }
        const old = this.uri;
        this.uri = target; this.args = newArgs; this.uriChanged = true; this.uriModified = true;
        this.step('jump', `rewrite "${old}" → "${target}${newArgs ? '?' + newArgs : ''}"${flag ? ' [' + flag + ']' : ''}`, `${pat} matched; captures ${caps || '(none)'}`, d);
        if (flag === 'last') return { action: 'last' };
        if (flag === 'break') { this.rewriteBreak = true; return { action: 'break' }; }
      } else if (d.name === 'if' && d.block) {
        const ev = this.evalIf(d);
        this.step(ev.result ? 'ok' : 'info', `if (${d.args.join(' ').replace(/^\(|\)$/g, '')}) → ${ev.result ? 'TRUE' : 'false'}`, ev.explain, d);
        if (ev.result) {
          this.activeIf = d;
          const res = this.runRewritePhase(d, 'if');
          if (res.action !== 'continue') return res;
        }
      }
    }
    return { action: 'continue' };
  }
  doReturn(d) {
    const a = d.args;
    let code, body = '';
    if (/^\d{3}$/.test(a[0])) { code = +a[0]; body = a[1] != null ? this.interp(a[1]) : ''; }
    else { code = 302; body = this.interp(a[0] || ''); }
    if ([301, 302, 303, 307, 308].includes(code)) {
      this.step('jump', `return ${code} → redirect`, `Location: ${body}`, d);
      return { action: 'return', status: code, location: body };
    }
    if (code === 444) { this.step('err', 'return 444 — connection closed without response', '', d); return { action: 'return', status: 444 }; }
    this.step(code < 400 ? 'ok' : 'warn', `return ${code}`, body ? `Body: ${body}` : '', d);
    return { action: 'return', status: code, body };
  }

  /* ---------- content phase ---------- */
  fsPath(locI, eff, uri) {
    const aliasN = locI && dir1(locI.node, 'alias');
    if (aliasN) {
      const al = this.interp(aliasN.args[0] || '');
      if (locI.isRegex) return { path: al, how: `alias (regex location: alias is the full path) "${aliasN.args[0]}"`, node: aliasN, root: al };
      const rest = uri.startsWith(locI.pattern) ? uri.slice(locI.pattern.length) : uri;
      return { path: al + rest, how: `alias "${al}" replaces prefix "${locI.pattern}"`, node: aliasN, root: al, aliasPrefix: locI.pattern };
    }
    const rootE = effValues(eff, 'root')[0];
    const root = rootE ? this.interp(rootE.args[0] || '') : '/etc/nginx/html';
    return { path: root.replace(/\/$/, '') + uri, how: `root "${root}" + URI`, node: rootE || null, root };
  }

  run() {
    const r = this.req;
    this.uri = r.uri; this.args = r.args;
    this.step('info', `Request: ${r.method} ${r.scheme}://${r.hostHeader}${r.requestUri}`,
      `Normalized $uri = "${r.uri}"${r.uriNote ? ' (' + r.uriNote + ')' : ''}\n$args = "${r.args}"\nPort ${r.port} · client ${r.ip}`);
    const srv = this.selectServer();
    if (!srv) return this.finish({ status: 'refused' });
    this.server = srv;
    // server-level rewrite phase
    const srvRw = (srv.children || []).some(c => ['rewrite', 'return', 'set', 'if', 'break'].includes(c.name));
    if (srvRw) {
      this.step('info', 'Server-level rewrite phase', 'rewrite/return/set/if directives directly inside server{} run before location search.');
      const res = this.runRewritePhase(srv, 'server');
      if (res.action === 'return' || res.action === 'redirect') return this.finish(res);
    }
    let named = null;
    for (let cycle = 0; cycle < 11; cycle++) {
      if (cycle === 10) { this.step('err', 'Rewrite or internal redirection cycle', 'nginx stops after 10 cycles and returns 500.'); return this.finish({ status: 500 }); }
      let locI, rows = [];
      if (named) {
        locI = named; named = null;
        this.step('jump', `Jump to named location ${locI.pattern}`, '', locI.node);
      } else {
        const res = this.findLocation(srv, this.uri, rows);
        this.lastRows = rows;
        if (!res) {
          this.step('err', `No location matches "${this.uri}"`, 'Without a matching location nginx serves from the server root, but typically returns 404.', null);
          this.locTable = rows;
          return this.finish({ status: 404 });
        }
        locI = res.loc;
        this.locTable = rows;
        const caps = this.captures.length > 1 && res.m ? '\nCaptures: ' + this.captures.slice(1).map((c, i) => `$${i + 1}="${c ?? ''}"`).join(' ') + (Object.keys(res.m.groups || {}).length ? '\nNamed: ' + Object.entries(res.m.groups).map(([k, v]) => `$${k}="${v ?? ''}"`).join(' ') : '') : '';
        this.step('ok', `Location matched: ${nodeLabel(locI.node)}`, `${KIND_LABEL[locI.kind]} — ${res.how}${caps}`, locI.node);
      }
      this.hl.locations.add(locI.node.id);
      this.location = locI;
      this.activeIf = null; this.uriChanged = false; this.rewriteBreak = false;
      // access phase: limit_except, allow/deny
      const le = dir1(locI.node, 'limit_except');
      if (le) {
        const allowed = le.args.map(x => x.toUpperCase());
        if (allowed.includes('GET') && !allowed.includes('HEAD')) allowed.push('HEAD');
        if (!allowed.includes(r.method)) {
          const leAccess = this.checkAccess(le);
          this.step(leAccess.allowed ? 'ok' : 'err', `limit_except ${le.args.join(' ')} — ${r.method} is restricted`, leAccess.explain, le);
          if (!leAccess.allowed) return this.finish({ status: 403 });
        } else this.step('ok', `limit_except ${le.args.join(' ')} — ${r.method} allowed`, '', le);
      }
      // rewrite phase in location
      const res = this.runRewritePhase(locI.node, 'location');
      if (res.action === 'return' || res.action === 'redirect') return this.finish(res);
      if (res.action === 'last' || (res.action === 'continue' && this.uriChanged)) {
        this.step('jump', 'Internal redirect — location search restarts', `New $uri "${this.uri}"`);
        continue;
      }
      const ctx = this.activeIf || locI.node;
      const eff = effectiveDirectives(ctx);
      // access check (allow/deny)
      const acc = this.checkAccess(ctx, eff);
      if (acc.has) {
        this.step(acc.allowed ? 'ok' : 'err', `Access rules (allow/deny): ${acc.allowed ? 'allowed' : 'denied'}`, acc.explain, acc.node);
        if (!acc.allowed) return this.finish({ status: 403 });
      }
      const lr = effValues(eff, 'limit_req');
      if (lr.length) this.step('info', 'Rate limiting applies', lr.map(n => 'limit_req ' + n.args.join(' ') + `   (${n.file}:${n.line})`).join('\n'));
      const cmbs = effValues(eff, 'client_max_body_size')[0];
      if (cmbs && ['POST', 'PUT', 'PATCH'].includes(r.method)) this.step('info', `client_max_body_size ${cmbs.args[0]}`, `Bodies larger than ${cmbs.args[0]} get 413 (set in ${pathLabel(cmbs) || 'main'}).`, cmbs);
      if (this.activeIf) {
        const handlers = (this.activeIf.children || []).filter(c => /_pass$/.test(c.name));
        this.step('warn', 'Request is handled inside an "if" block', `"if" creates a nested location context; directives outside it in the same location (e.g. try_files) are ignored when it matches.${handlers.length ? '' : ' Content handler is inherited from the enclosing location.'}`, this.activeIf);
      }
      // content phase
      const handlerCtx = [ctx, locI.node].find(b => (b.children || []).some(c => /^(proxy|fastcgi|grpc|uwsgi|scgi|memcached)_pass$/.test(c.name)));
      const handler = handlerCtx ? handlerCtx.children.find(c => /^(proxy|fastcgi|grpc|uwsgi|scgi|memcached)_pass$/.test(c.name)) : null;
      const tf = this.activeIf ? null : dir1(locI.node, 'try_files');
      if (tf) {
        const tr = this.tryFiles(tf, locI, eff);
        if (tr.action === 'serve') return this.finish({ status: 200, file: tr.path, eff });
        if (tr.action === 'return') return this.finish({ status: tr.status });
        if (tr.action === 'named') { named = tr.loc; continue; }
        if (tr.action === 'serve-dir') return this.finish({ status: tr.index ? 200 : 403, file: tr.index || tr.path, eff });
        if (tr.action === 'redirect') continue;
      }
      if (handler) return this.finish(this.proxy(handler, locI, eff, ctx));
      const ss = dir1(ctx, 'stub_status');
      if (ss) { this.step('ok', 'stub_status handler', 'Responds with basic connection statistics.', ss); return this.finish({ status: 200, body: 'Active connections: …', eff }); }
      // static
      return this.finish(this.serveStatic(locI, eff));
    }
  }
  checkAccess(ctx, eff) {
    eff = eff || effectiveDirectives(ctx);
    const e = effGet(eff, 'allow');
    if (!e) return { has: false, allowed: true, explain: 'no allow/deny rules' };
    for (const n of e.entries) {
      if (ipMatch(this.req.ip, n.args[0])) return { has: true, allowed: n.name === 'allow', explain: `${this.req.ip} matches "${n.name} ${n.args[0]}" (${n.file}:${n.line}) — first match wins`, node: n };
    }
    return { has: true, allowed: true, explain: `${this.req.ip} matched no rule → allowed`, node: e.entries[0] };
  }
  tryFiles(tf, locI, eff) {
    const items = tf.args;
    const lines = [];
    for (let i = 0; i < items.length - 1; i++) {
      const it = this.interp(items[i]);
      const fp = this.fsPath(locI, eff, it);
      const isDir = it.endsWith('/');
      const exists = isDir ? this.dirExists(fp.path) : this.exists(fp.path);
      lines.push(`${exists ? '✔' : '✘'} ${items[i]} → ${it} → ${fp.path}${isDir ? ' (directory)' : ''}`);
      if (exists) {
        this.step('ok', `try_files: found ${fp.path}`, lines.join('\n'), tf);
        this.docRoot = fp.root;
        if (isDir) { this.uri = it; return { action: 'serve-dir', path: fp.path, ...this.serveIndexDecision(fp.path, eff) }; }
        return { action: 'serve', path: fp.path };
      }
    }
    const last = items[items.length - 1] || '';
    if (/^=\d{3}$/.test(last)) {
      this.step('warn', `try_files: nothing found → ${last.slice(1)}`, lines.concat([`→ fallback ${last}`]).join('\n'), tf);
      return { action: 'return', status: +last.slice(1) };
    }
    if (last.startsWith('@')) {
      const loc = (this.server.children || []).filter(c => c.name === 'location').map(locInfo).find(l => l.pattern === last);
      this.step('jump', `try_files: nothing found → named location ${last}`, lines.join('\n'), tf);
      if (!loc) { this.step('err', `Named location ${last} not found`, ''); return { action: 'return', status: 500 }; }
      return { action: 'named', loc };
    }
    const tgt = this.interp(last);
    const qi = tgt.indexOf('?');
    this.uri = qi >= 0 ? tgt.slice(0, qi) : tgt;
    if (qi >= 0) this.args = tgt.slice(qi + 1);
    this.uriModified = true;
    this.step('jump', `try_files: nothing found → internal redirect to "${tgt}"`, lines.join('\n') + '\nLocation search restarts with the fallback URI.', tf);
    return { action: 'redirect' };
  }
  serveIndexDecision(dirPath, eff) {
    const idx = effValues(eff, 'index').flatMap(n => n.args);
    const list = idx.length ? idx : ['index.html'];
    for (const f of list) { const p = normPath(dirPath.replace(/\/?$/, '/') + this.interp(f)); if (this.exists(p)) return { index: p }; }
    return { index: null, tried: list };
  }
  serveStatic(locI, eff) {
    const fp = this.fsPath(locI, eff, this.uri);
    this.docRoot = fp.root; this.requestFilename = fp.path;
    const detail = [`${fp.how}`, `→ ${fp.path}`];
    if (fp.aliasPrefix && !fp.aliasPrefix.endsWith('/') && fp.root.endsWith('/')) detail.push(`⚠ location "${fp.aliasPrefix}" has no trailing slash but alias does: "${this.uri}" maps outside the alias directory.`);
    if (/(^|\/)\.\.(\/|$)/.test(fp.path)) detail.push('⚠ resolved path contains ".." — PATH TRAVERSAL');
    if (this.uri.endsWith('/')) {
      const d = this.serveIndexDecision(fp.path, eff);
      if (d.index) { this.step('ok', `Static: directory → index ${d.index}`, detail.join('\n'), fp.node); return { status: 200, file: d.index, eff }; }
      const ai = effValues(eff, 'autoindex')[0];
      if (ai && ai.args[0] === 'on') { this.step('warn', 'Static: directory listing (autoindex on)', detail.join('\n'), ai); return { status: 200, file: fp.path + ' (autoindex listing)', eff }; }
      this.step('warn', 'Static: directory without index file → 403', detail.concat([`index files tried: ${d.tried.join(', ')}`]).join('\n'), fp.node);
      return { status: 403, file: fp.path, eff };
    }
    const exists = this.exists(fp.path);
    if (exists && normPath(fp.path) !== fp.path) detail.push(`Filesystem resolves it to ${normPath(fp.path)}`);
    this.step(exists ? 'ok' : 'warn', `Static file ${exists ? 'served' : 'lookup'}: ${fp.path}`, detail.concat([exists ? 'File exists in the simulated filesystem → 200' : 'File is not in the simulated filesystem → 404 (add it in the left panel to simulate a hit)']).join('\n'), fp.node);
    this.hl.targets.add('fs:' + fp.root);
    return { status: exists ? 200 : 404, file: fp.path, eff, traversal: /(^|\/)\.\.(\/|$)/.test(fp.path) };
  }
  proxy(handler, locI, eff, ctx) {
    const kind = handler.name.replace(/_pass$/, '');
    const raw = handler.args[0] || '';
    const hasVars = /\$/.test(raw);
    const val = this.interp(raw);
    const m = val.match(/^([a-z]+):\/\/([^/]+)(\/.*)?$/i);
    let scheme = '', host = val, uriPart = null;
    if (m) { scheme = m[1]; host = m[2]; uriPart = m[3] ?? null; }
    let upstreamUri, why;
    const reqUriRaw = this.req.requestUri.split('?')[0];
    if (kind !== 'proxy' && kind !== 'grpc') { upstreamUri = null; }
    else if (hasVars) {
      upstreamUri = uriPart != null ? uriPart : (this.uriModified ? this.uri : reqUriRaw);
      why = uriPart != null ? 'proxy_pass contains variables: the URI part is used exactly as given (not prefix-replaced)' : 'proxy_pass with variables and no URI: the request URI is passed';
      if (uriPart != null) { this.step('info', 'Note', 'With variables in proxy_pass and a URI part, query args are not appended automatically.'); }
    } else if (uriPart == null) {
      upstreamUri = this.uriModified ? this.uri : reqUriRaw;
      why = this.uriModified ? 'proxy_pass has no URI part and the URI was changed (rewrite / internal redirect) → the current normalized $uri is passed' : 'proxy_pass has no URI part → the original request URI is passed unchanged';
    } else if (this.rewriteBreak) {
      upstreamUri = this.uri; why = 'URI rewritten with "break" → the URI part of proxy_pass is ignored and the rewritten URI is passed';
    } else if (locI.isRegex || locI.named || this.activeIf) {
      upstreamUri = uriPart; why = '⚠ proxy_pass with a URI part inside a regex location / named location / if block is invalid (nginx -t fails: "cannot have URI part")';
    } else {
      upstreamUri = uriPart + this.uri.slice(locI.pattern.length);
      why = `location prefix "${locI.pattern}" replaced by proxy_pass URI "${uriPart}"`;
    }
    const qs = hasVars && uriPart != null ? '' : (this.args ? '?' + this.args : '');
    const hostName = host.replace(/:\d+$/, '');
    const ups = this.model.upstreams.get(hostName);
    let finalUrl = upstreamUri != null ? `${scheme}://${host}${upstreamUri}${qs}` : val;
    const detail = [`${handler.name} ${raw}${hasVars ? '  →  ' + val : ''}`];
    if (why) detail.push(why);
    detail.push('Upstream request: ' + this.req.method + ' ' + finalUrl);
    this.step('ok', `${handler.name} → ${finalUrl}`, detail.join('\n'), handler);
    let upInfo = null;
    if (ups) {
      upInfo = this.pickUpstream(ups);
      this.hl.targets.add('up:' + hostName); this.hl.nodes.add(ups.id);
    } else if (hasVars) {
      const res = effValues(eff, 'resolver')[0];
      this.step(res ? 'info' : 'warn', 'Runtime DNS resolution', res ? `resolver ${res.args.join(' ')}` : `"${hostName}" is not an upstream and proxy_pass uses variables: a "resolver" directive is required or nginx returns 502 "no resolver defined".`);
      this.hl.targets.add('url:' + host);
    } else this.hl.targets.add('url:' + host);
    // headers sent upstream
    let hdrs = [];
    if (kind === 'proxy' || kind === 'grpc') {
      const hn = kind === 'proxy' ? 'proxy_set_header' : 'grpc_set_header';
      const set = effHeaders(eff, hn);
      const names = new Set(set.map(h => h.key.toLowerCase()));
      hdrs = set.map(h => ({ k: h.key, v: this.interp(h.value), src: `${h.node.file}:${h.node.line}` }));
      if (!names.has('host')) hdrs.unshift({ k: 'Host', v: '$proxy_host = ' + host, src: 'default' });
      if (!names.has('connection')) hdrs.push({ k: 'Connection', v: 'close', src: 'default' });
    }
    if (kind === 'fastcgi') {
      this.docRoot = this.fsPath(locI, eff, this.uri).root;
      const fi = effValues(eff, 'fastcgi_index')[0]; this.fastcgiIndex = fi ? fi.args[0] : '';
      hdrs = effValues(eff, 'fastcgi_param').map(n => ({ k: n.args[0], v: this.interp(n.args[1] ?? ''), src: `${n.file}:${n.line}` }));
      const sf = hdrs.find(h => h.k === 'SCRIPT_FILENAME');
      this.step(sf ? 'info' : 'warn', 'FastCGI SCRIPT_FILENAME', sf ? sf.v : 'SCRIPT_FILENAME is not set — PHP-FPM will answer "Primary script unknown" / 404.');
    }
    return { status: 'proxied', proxyUrl: finalUrl, handler, upInfo, hdrs, eff, kind };
  }
  pickUpstream(ups) {
    const members = (ups.children || []).filter(c => c.name === 'server').map(s => {
      const o = { node: s, addr: s.args[0], weight: 1, backup: false, down: false, raw: s.args.slice(1).join(' ') };
      for (const a of s.args.slice(1)) { if (a.startsWith('weight=')) o.weight = +a.slice(7); if (a === 'backup') o.backup = true; if (a === 'down') o.down = true; }
      return o;
    });
    const method = ['least_conn', 'ip_hash', 'hash', 'random'].map(n => dir1(ups, n)).find(Boolean);
    const methodLabel = method ? (method.name + ' ' + method.args.join(' ')).trim() : 'round-robin (weighted)';
    const active = members.filter(x => !x.backup && !x.down);
    let pick = active[0], how = '';
    if (!method) { how = `weighted round-robin; first request goes to the highest-weight peer in turn (weights ${active.map(x => x.weight).join('/')})`; pick = active.slice().sort((a, b) => b.weight - a.weight)[0]; }
    else if (method.name === 'least_conn') how = 'least active connections (all idle in simulation → first peer, weighted)';
    else if (method.name === 'ip_hash') { const p = this.req.ip.split('.').slice(0, 3).join('.'); pick = active[strHash(p) % active.length]; how = `hash of client /24 "${p}"`; }
    else if (method.name === 'hash') { const key = this.interp(method.args[0] || ''); pick = active[strHash(key) % active.length]; how = `hash of key "${method.args[0]}" = "${key}"${method.args.includes('consistent') ? ' (ketama consistent)' : ''} — simulated hash`; }
    else if (method.name === 'random') how = 'random selection — any active peer';
    const lines = members.map(x => `${x === pick ? '→' : ' '} ${x.addr}${x.weight !== 1 ? ' weight=' + x.weight : ''}${x.backup ? ' [backup]' : ''}${x.down ? ' [down]' : ''}`);
    this.step('ok', `upstream ${ups.args[0]}: ${methodLabel} → ${pick ? pick.addr : '(no active peers → 502)'}`, how + '\n' + lines.join('\n'), ups);
    return { ups, members, pick, method: methodLabel };
  }
  finish(res) {
    this.result = res;
    // response headers
    if (this.location || this.server) {
      const ctx = this.activeIf || (this.location && this.location.node) || this.server;
      const eff = res.eff || effectiveDirectives(ctx);
      const st = typeof res.status === 'number' ? res.status : 200;
      this.respHeaders = effHeaders(eff, 'add_header').filter(h => h.always || [200, 201, 204, 206, 301, 302, 303, 304, 307, 308].includes(st)).map(h => ({ k: h.key, v: this.interp(h.value), src: `${h.node.file}:${h.node.line}`, node: h.node }));
      const e = effGet(eff, 'add_header');
      if (e && e.prev && !e.inherited) {
        const lost = e.prev.entries.filter(p => !e.entries.some(x => x.args[0].toLowerCase() === (p.args[0] || '').toLowerCase()));
        if (lost.length) this.step('warn', 'add_header inheritance trap', `This block defines its own add_header, so these parent headers are NOT sent:\n${lost.map(n => `  ${n.args[0]}: ${n.args[1]}   (${n.file}:${n.line})`).join('\n')}`, e.entries[0]);
      }
      const st2 = effValues(eff, 'server_tokens')[0];
      this.respHeaders.unshift({ k: 'Server', v: st2 && st2.args[0] === 'off' ? 'nginx' : 'nginx/1.27.x', src: st2 ? `${st2.file}:${st2.line}` : 'server_tokens default on' });
      if (res.location) this.respHeaders.push({ k: 'Location', v: res.location, src: 'redirect' });
    }
    return this;
  }
}

function normPath(p) {
  const abs = p.startsWith('/');
  const dir = p.endsWith('/') && p.length > 1;
  const out = [];
  for (const s of p.split('/')) { if (!s || s === '.') continue; if (s === '..') { out.pop(); continue; } out.push(s); }
  return (abs ? '/' : '') + out.join('/') + (dir && out.length ? '/' : '');
}
function buildRequest(method, urlStr, headersText, ip, portOverride, fsText) {
  let input = urlStr.trim();
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(input)) input = 'http://' + input.replace(/^\/+/, '');
  const u = new URL(input);
  const scheme = u.protocol.replace(':', '');
  // raw path from the input (URL() resolves dot-segments; keep the raw version for $request_uri)
  const afterHost = input.replace(/^[a-z]+:\/\/[^/?#]*/i, '') || '/';
  const rawPath = afterHost.split('#')[0];
  const rawNoQuery = rawPath.split('?')[0] || '/';
  const args = rawPath.includes('?') ? rawPath.slice(rawPath.indexOf('?') + 1) : '';
  // nginx normalization: decode %XX, merge slashes, resolve . and ..
  let dec; try { dec = decodeURIComponent(rawNoQuery); } catch (e) { dec = rawNoQuery; }
  const notes = [];
  let merged = dec.replace(/\/{2,}/g, '/');
  if (merged !== dec) notes.push('merged slashes');
  const segs = [];
  for (const s of merged.split('/').slice(1)) {
    if (s === '.') { notes.push('removed "."'); continue; }
    if (s === '..') { notes.push('resolved ".."'); if (segs.length) segs.pop(); continue; }
    segs.push(s);
  }
  let uri = '/' + segs.join('/');
  if (dec !== rawNoQuery) notes.push('percent-decoded');
  const headers = {};
  for (const line of headersText.split('\n')) { const i = line.indexOf(':'); if (i > 0) headers[line.slice(0, i).trim().toLowerCase()] = line.slice(i + 1).trim(); }
  const port = portOverride ? +portOverride : (u.port ? +u.port : (scheme === 'https' ? 443 : 80));
  if (!headers.host) headers.host = u.host;
  const fs = fsText.split('\n').map(s => s.trim()).filter(Boolean);
  return { method: method.toUpperCase(), scheme, hostHeader: headers.host, port, uri, args, requestUri: rawPath, uriNote: notes.join(', '), headers, ip: ip.trim() || '127.0.0.1', fs };
}

/* ============================================================
 * LINTER
 * ============================================================ */
const SECURITY_HEADERS = ['strict-transport-security', 'content-security-policy', 'x-frame-options', 'x-content-type-options', 'referrer-policy', 'permissions-policy'];

function lintConfig(model) {
  const out = [];
  const add = (sev, rule, title, msg, node, fix) => out.push({ sev, rule, title, msg, node, file: node ? node.file : model.mainName, line: node ? node.line : 0, fix: fix || '' });

  for (const e of model.errors) out.push({ sev: 'error', rule: 'syntax', title: 'Syntax error', msg: e.msg, node: null, file: e.file, line: e.line, fix: 'Fix the syntax; nginx -t would refuse to load this configuration.' });

  for (const inc of model.includes) {
    if (inc.node.cycle && inc.node.cycle.length) add('error', 'include-cycle', 'Recursive include', `"include ${inc.pattern}" includes a file that is already being included (${inc.node.cycle.join(', ')}).`, inc.node, 'Remove the circular include.');
    else if (!inc.matched.length) {
      const known = /mime\.types$|fastcgi_params$|fastcgi\.conf$|uwsgi_params$|scgi_params$|koi-|win-/.test(inc.pattern);
      add('info', 'include-missing', 'Include not provided', `"include ${inc.pattern}" matches no file in this workspace${known ? ' (standard nginx distribution file — safe to ignore)' : ''}. Add or upload it to resolve the directives it contains.`, inc.node, 'Use "+ New" or "Upload" in the Files panel and name the file to match the include path.');
    }
  }

  const blocks = model.allNodes.filter(n => n.block);
  for (const b of blocks) if (!BLOCK_NAMES.has(b.name) && !['charset_map', 'perl_set', 'ssl_conf_command', 'location_group'].includes(b.name))
    add('error', 'syntax', 'Directive used as a block', `"${b.name}" does not take a {…} block. A ";" is probably missing at the end of "${shortRaw(b, 50)}" (line ${b.line}), so the following directives were swallowed into it.`, b, 'Terminate the directive with ";".');
  // directives used outside their valid context
  const CTX = { listen: ['server'], server_name: ['server'], location: ['server', 'location'], upstream: ['http', 'stream'], proxy_pass: ['location', 'if', 'limit_except', 'server'], try_files: ['server', 'location'], alias: ['location'] };
  for (const n of model.allNodes) {
    const allowed = CTX[n.name];
    if (!allowed || !n.parent) continue;
    const pn = n.parent.id === 0 ? 'main' : n.parent.name;
    if (n.name === 'proxy_pass' && pn === 'server' && !inStream(n)) { add('error', 'context', 'proxy_pass not allowed here', '"proxy_pass" is not allowed directly in an http server block; put it in a location.', n); continue; }
    if (!allowed.includes(pn)) add('error', 'context', `"${n.name}" not allowed here`, `"${n.name}" is not allowed in the ${pn} context (allowed: ${allowed.join(', ')}). nginx -t would fail.`, n);
  }
  const httpNodes = model.http;

  // ---------- add_header inheritance trap ----------
  for (const b of blocks) {
    if (!['server', 'location', 'if', 'http'].includes(b.name) || inStream(b)) continue;
    const local = dirs(b, 'add_header');
    if (!local.length) continue;
    const eff = effectiveDirectives(b);
    const e = effGet(eff, 'add_header');
    if (!e || !e.prev) continue;
    const lost = e.prev.entries.filter(p => !local.some(x => (x.args[0] || '').toLowerCase() === (p.args[0] || '').toLowerCase()));
    if (!lost.length) continue;
    const sec = lost.filter(n => SECURITY_HEADERS.includes((n.args[0] || '').toLowerCase()));
    add(sec.length ? 'error' : 'warning', 'add-header-inheritance', 'add_header inheritance trap',
      `${nodeLabel(b)} defines its own add_header, which silently drops ${lost.length} header(s) inherited from ${nodeLabel(e.prev.level)}: ${lost.map(n => n.args[0]).join(', ')}.${sec.length ? ' Security headers lost: ' + sec.map(n => n.args[0]).join(', ') + '.' : ''}`,
      local[0], `Repeat the parent headers in this block, move them to an include snippet used at every level, or use the headers-more module (more_set_headers) which inherits normally.`);
  }

  // ---------- proxy_set_header trap ----------
  for (const b of blocks) {
    if (!['server', 'location', 'if'].includes(b.name) || inStream(b)) continue;
    const local = dirs(b, 'proxy_set_header');
    if (!local.length) continue;
    const e = effGet(effectiveDirectives(b), 'proxy_set_header');
    if (!e || !e.prev) continue;
    const lost = e.prev.entries.filter(p => !local.some(x => (x.args[0] || '').toLowerCase() === (p.args[0] || '').toLowerCase()));
    if (lost.length) add('warning', 'proxy-set-header-inheritance', 'proxy_set_header inheritance trap',
      `${nodeLabel(b)} sets proxy_set_header locally, so ${lost.length} header(s) from ${nodeLabel(e.prev.level)} are no longer sent upstream: ${lost.map(n => n.args[0]).join(', ')}.`,
      local[0], 'Re-declare all needed proxy_set_header directives in this block (an include snippet keeps them in sync).');
  }

  // ---------- alias traversal ----------
  for (const al of model.allNodes.filter(n => n.name === 'alias')) {
    const loc = al.parent && al.parent.name === 'location' ? locInfo(al.parent) : null;
    if (!loc || loc.isRegex) continue;
    const ap = al.args[0] || '';
    if (!loc.pattern.endsWith('/') && ap.endsWith('/'))
      add('error', 'alias-traversal', 'alias path traversal (off-by-slash)',
        `location "${loc.pattern}" has no trailing slash but alias "${ap}" does. A request for "${loc.pattern}../secret" resolves to "${ap}../secret", escaping the alias directory.`,
        al, `Use matching slashes: "location ${loc.pattern}/ { alias ${ap}; }".`);
    else if (loc.pattern.endsWith('/') && !ap.endsWith('/') && !/\$/.test(ap))
      add('warning', 'alias-slash-mismatch', 'alias / location trailing slash mismatch',
        `location "${loc.pattern}" ends with "/" but alias "${ap}" does not; "${loc.pattern}file" maps to "${ap}file" (missing separator).`, al, `Add a trailing slash: "alias ${ap}/;"`);
    if (loc.pattern === '/' || (loc.pattern && ap && ap.replace(/\/$/, '').endsWith(loc.pattern.replace(/\/$/, '')) && loc.pattern.length > 1))
      add('info', 'alias-as-root', 'alias could be root', `alias "${ap}" ends with the location prefix "${loc.pattern}"; "root ${ap.slice(0, ap.length - loc.pattern.replace(/\/$/, '').length - (ap.endsWith('/') ? 1 : 0)) || '/'};" is simpler and safer.`, al);
  }

  // ---------- proxy headers ----------
  for (const pp of model.allNodes.filter(n => n.name === 'proxy_pass' && !inStream(n))) {
    const ctx = pp.parent;
    const eff = effectiveDirectives(ctx);
    const names = new Set(effHeaders(eff, 'proxy_set_header').map(h => h.key.toLowerCase()));
    const missing = [];
    if (!names.has('host')) missing.push('Host');
    if (!names.has('x-real-ip') && !names.has('x-forwarded-for')) missing.push('X-Real-IP / X-Forwarded-For');
    if (!names.has('x-forwarded-proto')) missing.push('X-Forwarded-Proto');
    if (missing.length) add(missing.includes('Host') ? 'warning' : 'info', 'proxy-headers', 'Missing proxy headers',
      `${nodeLabel(ctx)} proxies to "${pp.args[0]}" without ${missing.join(', ')}. ${missing.includes('Host') ? 'The upstream receives Host = the upstream name ($proxy_host), breaking virtual hosting and redirects. ' : ''}The backend cannot see the real client${missing.includes('X-Forwarded-Proto') ? ' or the original scheme' : ''}.`,
      pp, 'proxy_set_header Host $host;\nproxy_set_header X-Real-IP $remote_addr;\nproxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\nproxy_set_header X-Forwarded-Proto $scheme;');
    const hostH = effHeaders(eff, 'proxy_set_header').find(h => h.key.toLowerCase() === 'host');
    if (hostH && hostH.value === '$http_host') add('info', 'proxy-host-http-host', 'Host passed as $http_host', `${nodeLabel(ctx)} forwards the raw client Host header ($http_host). It may be empty or contain an unexpected port; $host is normalized.`, hostH.node, 'proxy_set_header Host $host;');
    if (/\$/.test(pp.args[0] || '')) {
      const hostPart = (pp.args[0].match(/^[a-z]+:\/\/([^/]+)/i) || [])[1] || '';
      const isUp = model.upstreams.has(hostPart.replace(/:\d+$/, '')) || /^\$/.test(hostPart);
      if (!effValues(eff, 'resolver').length && !isUp) add('error', 'proxy-pass-no-resolver', 'proxy_pass with variables but no resolver', `"proxy_pass ${pp.args[0]}" uses variables, so the host is resolved at runtime; without "resolver" nginx returns 502.`, pp, 'resolver 1.1.1.1 valid=30s;');
      if (/^\$/.test(hostPart)) add('info', 'proxy-pass-variable-upstream', 'Upstream chosen by variable', `"proxy_pass ${pp.args[0]}" selects the upstream dynamically; make sure every possible value names an upstream block (otherwise a resolver is required).`, pp);
    }
    // keepalive
    const m = (pp.args[0] || '').match(/^https?:\/\/([^/:]+)/);
    const up = m && model.upstreams.get(m[1]);
    if (up && dir1(up, 'keepalive')) {
      const ver = effValues(eff, 'proxy_http_version')[0];
      const conn = effHeaders(eff, 'proxy_set_header').find(h => h.key.toLowerCase() === 'connection');
      if (!ver || ver.args[0] !== '1.1' || !conn) add('warning', 'upstream-keepalive', 'Upstream keepalive is not effective', `upstream "${m[1]}" has keepalive, but ${nodeLabel(ctx)} ${!ver || ver.args[0] !== '1.1' ? 'does not set proxy_http_version 1.1' : 'does not clear the Connection header'}; connections are closed after every request.`, pp, 'proxy_http_version 1.1;\nproxy_set_header Connection "";');
    }
  }

  // ---------- TLS ----------
  for (const sp of model.allNodes.filter(n => n.name === 'ssl_protocols')) {
    const weak = sp.args.filter(a => ['SSLv2', 'SSLv3', 'TLSv1', 'TLSv1.1'].includes(a));
    if (weak.length) add('error', 'weak-tls', 'Weak TLS protocol versions', `ssl_protocols enables ${weak.join(', ')}, deprecated by RFC 8996 and vulnerable to downgrade attacks (BEAST, POODLE).`, sp, 'ssl_protocols TLSv1.2 TLSv1.3;');
  }
  for (const sc of model.allNodes.filter(n => n.name === 'ssl_ciphers')) {
    const c = (sc.args[0] || '');
    const bad = ['RC4', 'DES', '3DES', 'MD5', 'NULL', 'EXPORT', 'aNULL', 'eNULL'].filter(w => new RegExp('(^|:)\\+?' + w + '(:|$|-)', 'i').test(c) && !new RegExp('!' + w, 'i').test(c));
    if (bad.length) add('error', 'weak-ciphers', 'Weak ciphers enabled', `ssl_ciphers allows ${bad.join(', ')}.`, sc, 'Use the Mozilla "intermediate" cipher list.');
  }
  for (const srv of model.httpServers) {
    const ls = serverListens(srv);
    const ssl = ls.some(l => l.ssl);
    if (!ssl) continue;
    const eff = effectiveDirectives(srv);
    if (!effValues(eff, 'ssl_certificate').length) add('error', 'ssl-no-cert', 'SSL listener without certificate', `${nodeLabel(srv)} listens with ssl but no ssl_certificate is in effect; handshakes fail.`, srv, 'ssl_certificate /path/fullchain.pem;\nssl_certificate_key /path/privkey.pem;');
    if (!effValues(eff, 'ssl_protocols').length) add('info', 'ssl-protocols-default', 'ssl_protocols not set', `${nodeLabel(srv)} relies on the build default protocols (TLSv1 and TLSv1.1 are enabled by default before nginx 1.23.4).`, srv, 'ssl_protocols TLSv1.2 TLSv1.3;');
    const hsts = effHeaders(eff, 'add_header').some(h => h.key.toLowerCase() === 'strict-transport-security');
    if (!hsts) add('warning', 'missing-hsts', 'HTTPS server without HSTS', `${nodeLabel(srv)} serves TLS but sends no Strict-Transport-Security header.`, srv, 'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;');
    else {
      const h = effHeaders(eff, 'add_header').find(x => x.key.toLowerCase() === 'strict-transport-security');
      if (!h.always) add('info', 'hsts-not-always', 'HSTS header without "always"', 'Without "always", HSTS is not sent on 4xx/5xx responses.', h.node, 'Append "always" to the add_header directive.');
    }
  }
  // HTTP servers that don't redirect while an HTTPS server with the same name exists
  const sslNames = new Set(model.httpServers.filter(s => serverListens(s).some(l => l.ssl)).flatMap(serverNames));
  for (const srv of model.httpServers) {
    if (serverListens(srv).some(l => l.ssl)) continue;
    const names = serverNames(srv).filter(n => sslNames.has(n));
    if (!names.length) continue;
    const redirects = (srv.children || []).some(c => c.name === 'return' && /^30[178]$/.test(c.args[0]) && /https/.test(c.args[1] || '')) || (srv.children || []).some(c => c.name === 'rewrite' && /https/.test(c.args[1] || ''));
    if (!redirects) add('warning', 'no-https-redirect', 'Plain HTTP server does not redirect to HTTPS', `${nodeLabel(srv)} serves ${names.join(', ')} over plain HTTP while an HTTPS server exists for the same name.`, srv, 'return 301 https://$host$request_uri;');
  }

  // ---------- server_tokens ----------
  for (const h of httpNodes) {
    const st = dir1(h, 'server_tokens');
    if (!st) add('warning', 'server-tokens', 'server_tokens not disabled', 'server_tokens defaults to "on": the nginx version is exposed in the Server header and error pages.', h, 'server_tokens off;');
    else if (st.args[0] === 'on' || st.args[0] === 'build') add('warning', 'server-tokens', 'server_tokens exposes nginx version', `server_tokens ${st.args[0]}; reveals the exact nginx version to attackers.`, st, 'server_tokens off;');
  }
  for (const st of model.allNodes.filter(n => n.name === 'server_tokens' && n.args[0] === 'on' && n.parent && n.parent.name !== 'http'))
    add('warning', 'server-tokens', 'server_tokens exposes nginx version', `server_tokens on; in ${nodeLabel(st.parent)}.`, st, 'server_tokens off;');

  // ---------- rate limiting ----------
  const zones = model.allNodes.filter(n => n.name === 'limit_req_zone');
  const reqs = model.allNodes.filter(n => n.name === 'limit_req');
  if (httpNodes.length && model.httpServers.length) {
    if (!zones.length) add('info', 'no-rate-limit', 'No rate limiting configured', 'No limit_req_zone is defined; clients can send unlimited requests (brute force, scraping, layer-7 DoS).', httpNodes[0], 'limit_req_zone $binary_remote_addr zone=per_ip:10m rate=10r/s;\n# then in server/location:\nlimit_req zone=per_ip burst=20 nodelay;');
    for (const z of zones) {
      const zn = (z.args.find(a => a.startsWith('zone=')) || '').slice(5).split(':')[0];
      if (zn && !reqs.some(r => r.args.some(a => a === 'zone=' + zn))) add('info', 'unused-rate-zone', 'Rate limit zone is never applied', `limit_req_zone "${zn}" is defined but no limit_req uses it.`, z, `limit_req zone=${zn} burst=20;`);
    }
    for (const r of reqs) {
      const zn = (r.args.find(a => a.startsWith('zone=')) || '').slice(5);
      if (zn && !zones.some(z => z.args.some(a => a.startsWith('zone=' + zn + ':')))) add('error', 'unknown-rate-zone', 'limit_req references unknown zone', `zone "${zn}" is not defined by any limit_req_zone.`, r);
    }
  }

  // ---------- if is evil ----------
  for (const ifn of model.allNodes.filter(n => n.name === 'if' && n.block && n.parent && n.parent.name === 'location')) {
    const kids = ifn.children || [];
    const safe = kids.length > 0 && kids.every(k => k.name === 'return' || (k.name === 'rewrite' && k.args[2] === 'last'));
    if (safe) continue;
    const bad = kids.filter(k => !(k.name === 'return' || (k.name === 'rewrite' && k.args[2] === 'last'))).map(k => k.name);
    add('warning', 'if-is-evil', '"if" is evil inside location', `${nodeLabel(ifn)} in ${nodeLabel(ifn.parent)} contains ${[...new Set(bad)].join(', ')}. Only "return" and "rewrite … last" are 100% safe inside if-in-location; other directives create an implicit nested location with surprising results (e.g. try_files ignored, headers lost).`, ifn, 'Use map + variables, a separate location, or limit_except instead of if.');
  }

  // ---------- misc ----------
  for (const ai of model.allNodes.filter(n => n.name === 'autoindex' && n.args[0] === 'on'))
    add('warning', 'autoindex', 'Directory listing enabled', `autoindex on in ${nodeLabel(ai.parent)} exposes every file name in served directories.`, ai, 'autoindex off;');
  for (const u of model.allNodes.filter(n => n.name === 'user' && n.parent && n.parent.id === 0 && n.args[0] === 'root'))
    add('error', 'user-root', 'Workers run as root', 'Worker processes running as root turn any bug into full system compromise.', u, 'user www-data;');
  for (const c of model.allNodes.filter(n => n.name === 'client_max_body_size')) {
    const v = c.args[0] || '';
    const bytes = parseSize(v);
    if (v === '0') add('warning', 'body-size-unlimited', 'Unlimited request body size', `client_max_body_size 0 in ${nodeLabel(c.parent)} disables the body size check.`, c);
    else if (bytes > 1024 * 1024 * 1024) add('info', 'body-size-large', 'Very large request bodies allowed', `client_max_body_size ${v} in ${nodeLabel(c.parent)}.`, c);
  }
  // duplicate locations
  for (const b of blocks.filter(b => b.name === 'server' || b.name === 'location')) {
    const seen = new Map();
    for (const l of dirs(b, 'location').map(locInfo)) {
      const key = l.mod + ' ' + l.pattern;
      if (seen.has(key)) add('error', 'duplicate-location', 'Duplicate location', `location ${key.trim()} is defined twice in ${nodeLabel(b)} (nginx -t: duplicate location).`, l.node);
      seen.set(key, l);
    }
  }
  // regex locations that can never match due to ^~ / overshadowing
  for (const srv of model.httpServers) {
    const locs = dirs(srv, 'location').map(locInfo);
    for (const l of locs) if (l.isRegex) {
      const re = pcreToJs(l.pattern, l.mod === '~*');
      if (re.error) add('info', 'regex-compat', 'Regex not checked by the simulator', `"${l.pattern}" uses PCRE syntax the browser cannot evaluate (${re.error}).`, l.node);
    }
    if (!locs.some(l => l.kind === 'prefix' && l.pattern === '/') && !locs.some(l => l.kind === 'prefix-noregex' && l.pattern === '/') && locs.length && !dirs(srv, 'return').length)
      add('info', 'no-root-location', 'No "location /" fallback', `${nodeLabel(srv)} has no catch-all "location /"; unmatched URIs are served from the server-level root.`, srv);
    // hidden files
    const servesStatic = dirs(srv, 'root').length || locs.some(l => dir1(l.node, 'root') || dir1(l.node, 'try_files'));
    if (servesStatic && !locs.some(l => l.isRegex && /\/\\\./.test(l.pattern))) add('info', 'hidden-files', 'Hidden files are not blocked', `${nodeLabel(srv)} serves files from disk but has no rule denying dot-files (.git, .env).`, srv, 'location ~ /\\.(?!well-known) { deny all; }');
    // missing default server per port
    const st = dirs(srv, 'ssl_protocols');
    void st;
  }
  const ports = new Map();
  for (const s of model.httpServers) for (const l of serverListens(s)) { if (!ports.has(l.port)) ports.set(l.port, []); ports.get(l.port).push({ s, l }); }
  for (const [port, list] of ports) {
    const defs = list.filter(x => x.l.def);
    const uniqServers = new Set(defs.map(x => x.s.id));
    if (uniqServers.size > 1) add('error', 'duplicate-default', 'Duplicate default_server', `Port ${port} has default_server on more than one server.`, defs[1].l.node || defs[1].s);
    const named = new Set(list.map(x => x.s.id));
    if (named.size > 1 && !defs.length) add('info', 'implicit-default', 'Implicit default server', `Port ${port} has ${named.size} servers and no default_server; requests with an unknown Host go to the first one (${nodeLabel(list[0].s)}).`, list[0].l.node || list[0].s, 'Add a catch-all: server { listen ' + port + ' default_server; server_name _; return 444; }');
  }
  // php
  for (const fp of model.allNodes.filter(n => n.name === 'fastcgi_pass')) {
    const loc = fp.parent;
    if (loc && loc.name === 'location' && /php/.test(loc.args.join(' ')) && !dir1(loc, 'try_files'))
      add('warning', 'php-try-files', 'PHP location without try_files', `${nodeLabel(loc)} passes every *.php URI to FastCGI without checking the file exists (classic cgi.fix_pathinfo exploit: /upload/img.jpg/x.php).`, fp, 'try_files $uri =404;');
  }
  // stream
  for (const s of model.streamServers) {
    if (!dir1(s, 'proxy_timeout')) add('info', 'stream-timeout', 'stream server without proxy_timeout', `${nodeLabel(s)} uses the default 10m idle timeout.`, s);
  }
  // upstream with all servers down/backup
  for (const [name, up] of [...model.upstreams, ...model.streamUpstreams]) {
    const sv = dirs(up, 'server');
    if (!sv.length) add('error', 'upstream-empty', 'Empty upstream', `upstream "${name}" has no servers.`, up);
    else if (sv.every(s => s.args.includes('backup') || s.args.includes('down'))) add('error', 'upstream-no-active', 'Upstream has no active servers', `All servers in upstream "${name}" are backup/down.`, up);
    const used = model.allNodes.some(n => /_pass$/.test(n.name) && (n.args[0] || '').replace(/^[a-z]+:\/\//i, '').split(/[/:]/)[0] === name);
    const viaMap = [...model.maps.values()].some(m => (m.children || []).some(c => c.args[0] === name || c.name === name));
    if (!used && !viaMap) add('info', 'upstream-unused', 'Unused upstream', `upstream "${name}" is not referenced by any *_pass directive.`, up);
  }

  // de-duplicate findings on the same source line (e.g. a snippet included in several blocks)
  const seen = new Map(); const dedup = [];
  for (const f of out) {
    const k = f.rule + '|' + f.file + '|' + f.line;
    if (seen.has(k)) { seen.get(k).dupes++; continue; }
    f.dupes = 0; seen.set(k, f); dedup.push(f);
  }
  dedup.forEach(f => { if (f.dupes) f.msg += ` (Same source line also affects ${f.dupes} other context${f.dupes > 1 ? 's' : ''} where it is included.)`; });
  out.length = 0; out.push(...dedup);
  const order = { error: 0, warning: 1, info: 2 };
  out.sort((a, b) => order[a.sev] - order[b.sev] || a.file.localeCompare(b.file) || a.line - b.line);
  return out;
}
function parseSize(v) {
  const m = String(v).match(/^(\d+)([kKmMgG]?)$/);
  if (!m) return 0;
  return +m[1] * ({ '': 1, k: 1024, m: 1048576, g: 1073741824 }[m[2].toLowerCase()]);
}

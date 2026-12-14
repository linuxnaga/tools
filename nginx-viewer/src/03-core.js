/* ============================================================
 * DIRECTIVE DOCUMENTATION (tooltips)
 * ============================================================ */
const DOCS = {
  // core / main
  user: 'Defines the user and group credentials used by worker processes.',
  worker_processes: 'Number of worker processes. "auto" = one per CPU core.',
  worker_rlimit_nofile: 'Max open files (RLIMIT_NOFILE) for worker processes.',
  worker_connections: 'Max simultaneous connections per worker (includes upstream connections).',
  multi_accept: 'If on, a worker accepts all new connections at once.',
  use: 'Connection processing method (epoll, kqueue, ...).',
  pid: 'File that stores the master process ID.',
  error_log: 'Log file and minimum severity level for error logging.',
  load_module: 'Loads a dynamic module.',
  include: 'Includes another file, or files matching a glob mask, in place.',
  events: 'Context for connection processing settings.',
  http: 'Context for HTTP server directives.',
  stream: 'Context for TCP/UDP proxying (ngx_stream_core_module).',
  server: 'Defines a virtual server (in http/stream) or an upstream member (in upstream).',
  location: 'Sets configuration depending on the request URI. Modifiers: "=" exact, "^~" prefix that stops regex search, "~" case-sensitive regex, "~*" case-insensitive regex, none = prefix.',
  upstream: 'Defines a group of backend servers referenced by proxy_pass / fastcgi_pass / grpc_pass etc.',
  if: 'Conditionally evaluates rewrite-module directives. Inside location, "if is evil": only return and rewrite ... last are fully safe.',
  limit_except: 'Limits allowed HTTP methods inside a location. Methods not listed get the access rules in the block.',
  map: 'Creates a new variable whose value depends on another variable or string.',
  geo: 'Creates a variable whose value depends on the client IP address.',
  split_clients: 'Creates a variable for A/B testing by hashing a string into percentage buckets.',
  types: 'Maps file name extensions to MIME types.',
  // http core
  listen: 'Address/port the server accepts requests on. Flags: ssl, http2, default_server, reuseport, proxy_protocol, udp (stream).',
  server_name: 'Virtual host names. Matched as exact → longest leading *. wildcard → longest trailing .* wildcard → first regex (~) in order.',
  root: 'Document root. The full path is root + URI (location prefix included).',
  alias: 'Replaces the matched location prefix with this path. Trailing slashes on location and alias must match, otherwise path traversal is possible.',
  index: 'Files used as an index when the URI ends with "/". Causes an internal redirect.',
  try_files: 'Checks files in order (relative to root/alias) and serves the first found; the last parameter is a fallback URI, @named location or =code.',
  error_page: 'URI shown for given error codes. Array-like: defining it in a block drops parent definitions.',
  return: 'Stops processing and returns a status code, a redirect URL, or a body text.',
  rewrite: 'Rewrites the URI if it matches the regex. Flags: last (re-search locations), break (stop, stay in location), redirect (302), permanent (301).',
  set: 'Sets a variable value (rewrite module).',
  break: 'Stops processing the current set of rewrite-module directives.',
  internal: 'Location can only be reached by internal redirects (error_page, try_files, rewrite, X-Accel-Redirect).',
  default_type: 'Default MIME type of a response.',
  sendfile: 'Enables use of sendfile() for serving static files.',
  tcp_nopush: 'Sends headers and the beginning of a file in one packet (with sendfile).',
  tcp_nodelay: 'Enables TCP_NODELAY on keep-alive connections.',
  keepalive_timeout: 'Timeout during which a keep-alive client connection stays open.',
  keepalive_requests: 'Max requests per keep-alive connection.',
  client_max_body_size: 'Max allowed size of the client request body (413 if exceeded). 0 disables the check.',
  client_body_buffer_size: 'Buffer size for reading the client request body.',
  client_body_timeout: 'Timeout for reading the client request body.',
  client_header_timeout: 'Timeout for reading the client request header.',
  large_client_header_buffers: 'Number and size of buffers for large client request headers.',
  server_tokens: 'Shows nginx version in error pages and the Server header. Default "on" — set "off" in production.',
  autoindex: 'Enables directory listings. Exposes file names when on.',
  open_file_cache: 'Caches open file descriptors, sizes and modification times.',
  merge_slashes: 'Merges adjacent slashes in the URI (default on).',
  resolver: 'DNS servers used to resolve upstream names at runtime (required when proxy_pass uses variables).',
  satisfy: 'Allows access if all (all) or at least one (any) of the access modules allow it.',
  stub_status: 'Exposes basic status information (active connections, requests).',
  absolute_redirect: 'If off, redirects issued by nginx are relative.',
  // logging
  access_log: 'Path, format and buffering of the access log. "off" disables logging.',
  log_format: 'Defines a named log format.',
  // headers
  add_header: 'Adds a response header (2xx/3xx only unless "always"). Inherited ONLY if the current level defines no add_header at all.',
  add_trailer: 'Adds a response trailer field.',
  expires: 'Sets Expires and Cache-Control max-age response headers.',
  more_set_headers: 'headers-more module: sets/replaces response headers (inherits normally).',
  // proxy
  proxy_pass: 'Proxies the request to a URL or upstream. With a URI part (e.g. http://up/x/), the matched location prefix is replaced by it.',
  proxy_set_header: 'Sets a header sent to the upstream. Inherited ONLY if the current level defines no proxy_set_header at all.',
  proxy_hide_header: 'Hides an upstream response header from the client.',
  proxy_pass_header: 'Passes an otherwise-hidden upstream header to the client.',
  proxy_http_version: 'HTTP version for upstream requests. Use 1.1 for keepalive and WebSockets.',
  proxy_read_timeout: 'Timeout between two successive reads from the upstream (default 60s).',
  proxy_send_timeout: 'Timeout between two successive writes to the upstream.',
  proxy_connect_timeout: 'Timeout for establishing an upstream connection (stream: also applies).',
  proxy_timeout: 'stream: timeout between two successive read/write operations.',
  proxy_responses: 'stream (UDP): number of datagrams expected from the upstream per request.',
  proxy_buffering: 'Enables buffering of upstream responses.',
  proxy_buffers: 'Number and size of buffers for an upstream response.',
  proxy_buffer_size: 'Buffer size for the first part of the upstream response (headers).',
  proxy_cache: 'Cache zone used for this location.',
  proxy_cache_path: 'Defines a cache path and shared memory zone.',
  proxy_cache_valid: 'Caching time per response code.',
  proxy_cache_key: 'Key used for caching.',
  proxy_next_upstream: 'Conditions under which the request is passed to the next upstream server.',
  proxy_redirect: 'Rewrites Location / Refresh headers in upstream responses.',
  proxy_intercept_errors: 'Lets error_page handle upstream responses with code >= 300.',
  proxy_ssl_verify: 'Verifies the upstream HTTPS certificate.',
  proxy_ssl_server_name: 'Sends SNI to the upstream HTTPS server.',
  // fastcgi / grpc / uwsgi
  fastcgi_pass: 'Passes the request to a FastCGI server (e.g. PHP-FPM).',
  fastcgi_param: 'Sets a parameter for the FastCGI server. Array-like inheritance.',
  fastcgi_index: 'File name appended to URIs ending with "/" in $fastcgi_script_name.',
  fastcgi_split_path_info: 'Regex capturing $fastcgi_script_name and $fastcgi_path_info.',
  grpc_pass: 'Passes the request to a gRPC server.',
  grpc_set_header: 'Sets a header sent to the gRPC server. Array-like inheritance.',
  uwsgi_pass: 'Passes the request to a uwsgi server.',
  uwsgi_param: 'Sets a uwsgi parameter. Array-like inheritance.',
  scgi_pass: 'Passes the request to an SCGI server.',
  // upstream
  least_conn: 'Upstream balancing: server with the least active connections.',
  ip_hash: 'Upstream balancing: client IPv4 /24 (or full IPv6) hash for stickiness.',
  hash: 'Upstream balancing by a hashed key. "consistent" uses ketama consistent hashing.',
  random: 'Upstream balancing: random server, or the better of two ("two least_conn").',
  keepalive: 'Idle keepalive connections kept per worker to upstream servers.',
  keepalive_timeout_upstream: '',
  zone: 'Shared memory zone for upstream group state.',
  // ssl
  ssl_certificate: 'PEM certificate (chain) for the virtual server.',
  ssl_certificate_key: 'Secret key for the certificate.',
  ssl_protocols: 'Enabled TLS protocol versions. Only TLSv1.2 and TLSv1.3 are considered secure.',
  ssl_ciphers: 'Enabled ciphers (OpenSSL format).',
  ssl_prefer_server_ciphers: 'Prefer server cipher order over the client\'s.',
  ssl_session_cache: 'Type and size of the TLS session cache.',
  ssl_session_timeout: 'Time during which a client may reuse session parameters.',
  ssl_session_tickets: 'Enables session resumption through TLS session tickets.',
  ssl_stapling: 'Enables OCSP stapling.',
  ssl_stapling_verify: 'Verifies OCSP responses.',
  ssl_dhparam: 'DH parameters file for DHE ciphers.',
  ssl_trusted_certificate: 'Trusted CA certificates for OCSP stapling / client verification.',
  ssl_client_certificate: 'CA certificates used to verify client certificates.',
  ssl_verify_client: 'Enables client certificate verification (mTLS).',
  http2: 'Enables HTTP/2 (nginx >= 1.25.1 directive form).',
  // limiting / access
  limit_req_zone: 'Defines a shared zone and rate for request rate limiting.',
  limit_req: 'Applies a limit_req_zone to this context. Array-like inheritance.',
  limit_req_status: 'Status code returned for rejected (rate-limited) requests.',
  limit_conn_zone: 'Defines a shared zone for connection limiting.',
  limit_conn: 'Max simultaneous connections per key for this context.',
  limit_rate: 'Limits response transmission rate per connection.',
  allow: 'Allows access for an address/CIDR. allow/deny are evaluated in order; first match wins.',
  deny: 'Denies access for an address/CIDR or "all".',
  auth_basic: 'Enables HTTP Basic authentication with the given realm.',
  auth_basic_user_file: 'htpasswd file for Basic authentication.',
  auth_request: 'Authorizes the request via a subrequest to the given URI.',
  real_ip_header: 'Header used to replace the client address (realip module).',
  set_real_ip_from: 'Trusted addresses that may send the real IP header.',
  // gzip
  gzip: 'Enables gzip compression of responses.',
  gzip_types: 'MIME types to compress (text/html is always compressed).',
  gzip_comp_level: 'gzip compression level 1-9.',
  gzip_min_length: 'Minimum response length to compress.',
  gzip_vary: 'Adds "Vary: Accept-Encoding".',
  gzip_proxied: 'Enables gzip for proxied requests based on the request/response.',
  // misc
  sub_filter: 'Replaces a string in the response body.',
  ssi: 'Enables Server Side Includes processing.',
  charset: 'Adds the charset to Content-Type.',
  reuseport: '',
  proxy_protocol: '',
  default: '',
};

const BLOCK_NAMES = new Set(['events','http','stream','mail','server','location','upstream','if','limit_except','map','geo','split_clients','types','match']);

/* ============================================================
 * TOKENIZER & PARSER
 * ============================================================ */
let NODE_SEQ = 1;

function tokenize(src) {
  const toks = [];
  const n = src.length;
  let i = 0, line = 1;
  const isWs = (c) => c === ' ' || c === '\t' || c === '\r' || c === '\n' || c === '\f' || c === '\v';
  while (i < n) {
    const c = src[i];
    if (c === '\n') { line++; i++; continue; }
    if (isWs(c)) { i++; continue; }
    if (c === '#') {
      let j = src.indexOf('\n', i); if (j < 0) j = n;
      toks.push({ t: 'comment', v: src.slice(i + 1, j).replace(/\s+$/, ''), line });
      i = j; continue;
    }
    if (c === '{' || c === '}' || c === ';') { toks.push({ t: c, line }); i++; continue; }
    if (c === '"' || c === "'") {
      const startLine = line; let j = i + 1, v = '';
      while (j < n && src[j] !== c) {
        if (src[j] === '\\' && j + 1 < n) {
          if (src[j + 1] === c) { v += c; j += 2; continue; }
          v += src[j] + src[j + 1]; if (src[j + 1] === '\n') line++; j += 2; continue;
        }
        if (src[j] === '\n') line++;
        v += src[j]; j++;
      }
      if (j >= n) { toks.push({ t: 'error', v: 'Unterminated quoted string', line: startLine }); break; }
      toks.push({ t: 'word', v, q: c, line: startLine });
      i = j + 1; continue;
    }
    let j = i, v = '';
    while (j < n) {
      const d = src[j];
      if (d === '{' && src[j - 1] === '$') { // ${var}
        const k = src.indexOf('}', j);
        if (k > 0) { v += src.slice(j, k + 1); j = k + 1; continue; }
      }
      if (isWs(d) || d === ';' || d === '{' || d === '}') break;
      if (d === '\\' && j + 1 < n) { v += d + src[j + 1]; j += 2; continue; }
      v += d; j++;
    }
    toks.push({ t: 'word', v, line });
    i = j;
  }
  return toks;
}

function quoteArg(v, q) {
  if (q) return q + v.split(q).join('\\' + q) + q;
  return v;
}

function parseConfig(src, file) {
  const toks = tokenize(src);
  const errors = [];
  let p = 0;
  for (const t of toks) if (t.t === 'error') errors.push({ file, line: t.line, msg: t.v });

  function parseBlock(depth, openLine) {
    const out = [];
    let pending = [];
    while (p < toks.length) {
      const t = toks[p];
      if (t.t === 'error') { p++; continue; }
      if (t.t === 'comment') {
        const last = out[out.length - 1];
        if (last && last.endLine === t.line && last.trailing == null && !last.block) last.trailing = t.v;
        else pending.push(t.v);
        p++; continue;
      }
      if (t.t === '}') {
        p++;
        if (depth === 0) { errors.push({ file, line: t.line, msg: 'Unexpected "}"' }); continue; }
        return { nodes: out, end: t.line, closed: true, endComments: pending };
      }
      if (t.t === ';' || t.t === '{') { errors.push({ file, line: t.line, msg: `Unexpected "${t.t}"` }); p++; continue; }
      const node = { id: NODE_SEQ++, name: t.v, args: [], raw: [], line: t.line, endLine: t.line, file, comments: pending, block: null };
      pending = [];
      p++;
      while (p < toks.length && (toks[p].t === 'word' || toks[p].t === 'comment')) {
        if (toks[p].t === 'comment') { p++; continue; }
        node.args.push(toks[p].v); node.raw.push(quoteArg(toks[p].v, toks[p].q)); p++;
      }
      const nt = toks[p];
      if (!nt || nt.t === 'error') {
        errors.push({ file, line: node.line, msg: `Unexpected end of file, expecting ";" or "{" after "${node.name}"` });
        out.push(node); p++; continue;
      }
      if (nt.t === ';') { node.endLine = nt.line; p++; out.push(node); continue; }
      if (nt.t === '{') {
        p++;
        const r = parseBlock(depth + 1, node.line);
        node.block = r.nodes; node.endLine = r.end; node.endComments = r.endComments || [];
        out.push(node); continue;
      }
      if (nt.t === '}') {
        errors.push({ file, line: node.line, msg: `Directive "${node.name}" is not terminated by ";"` });
        out.push(node); continue;
      }
    }
    if (depth > 0) errors.push({ file, line: openLine, msg: 'Unexpected end of file, expecting "}" (block opened here is never closed)' });
    return { nodes: out, end: toks.length ? toks[toks.length - 1].line : 1, closed: false, endComments: pending };
  }
  const r = parseBlock(0, 1);
  return { nodes: r.nodes, errors, endComments: r.endComments || [] };
}

/* ============================================================
 * VIRTUAL INCLUDE RESOLVER
 * ============================================================ */
function globToRe(seg) {
  let s = '';
  for (const ch of seg) {
    if (ch === '*') s += '[^/]*';
    else if (ch === '?') s += '[^/]';
    else s += ch.replace(/[.+^${}()|[\]\\]/g, '\\$&');
  }
  return new RegExp('^' + s + '$');
}

function normIncludePattern(pattern) {
  let p = pattern.replace(/^\.\//, '');
  for (const pre of ['/etc/nginx/', '/usr/local/nginx/conf/', '/usr/local/etc/nginx/', '/opt/nginx/conf/', 'conf/']) if (p.startsWith(pre)) { p = p.slice(pre.length); break; }
  return p;
}
function matchIncludeFiles(pattern, fileNames, exclude) {
  const norm = normIncludePattern(pattern);
  const abs = norm.startsWith('/');
  const pSegs = norm.split('/').filter(Boolean);
  const res = [];
  for (const f of fileNames) {
    if (exclude.has(f)) continue;
    const fSegs = f.split('/').filter(Boolean);
    if (!fSegs.length || !pSegs.length) continue;
    const segMatch = (k) => { const ps = pSegs.slice(pSegs.length - k), fs = fSegs.slice(fSegs.length - k); return ps.every((x, i) => globToRe(x).test(fs[i])); };
    let ok = false;
    if (fSegs.length === pSegs.length) ok = segMatch(pSegs.length);                       // same relative path
    else if (abs && fSegs.length >= 2 && fSegs.length < pSegs.length) ok = segMatch(fSegs.length); // /opt/x/sites/*.conf vs sites/a.conf
    else if (fSegs.length === 1 && !/[*?[]/.test(pSegs[pSegs.length - 1])) ok = pSegs[pSegs.length - 1] === fSegs[0]; // /any/dir/proxy_params vs proxy_params
    if (ok) res.push(f);
  }
  return res.sort();
}

function buildModel(files, mainName) {
  NODE_SEQ = 1;
  const errors = [];
  const includes = []; // {node, pattern, matched:[...] }
  const nodeById = new Map();
  const allNodes = [];
  const fileNames = Object.keys(files);

  function resolve(nodes, stack, parent, ctxParent) {
    for (const n of nodes) {
      n.parent = ctxParent;          // logical parent (block), includes are transparent
      n.srcParent = parent;
      nodeById.set(n.id, n);
      allNodes.push(n);
      if (n.name === 'include' && !n.block) {
        const pattern = n.args[0] || '';
        const matched = matchIncludeFiles(pattern, fileNames, new Set([...stack, mainName]));
        const cyc = matchIncludeFiles(pattern, fileNames, new Set()).filter(f => stack.includes(f));
        n.included = [];
        n.cycle = cyc;
        for (const f of matched) {
          const pr = parseConfig(files[f], f);
          pr.errors.forEach(e => errors.push(e));
          n.included.push({ file: f, nodes: pr.nodes, endComments: pr.endComments });
          resolve(pr.nodes, [...stack, f], n, ctxParent);
        }
        includes.push({ node: n, pattern, matched });
      } else if (n.block) {
        resolve(n.block, stack, n, n);
      }
    }
  }

  const root = { id: 0, name: '#main', args: [], raw: [], file: mainName, line: 0, block: [], parent: null };
  if (files[mainName] != null) {
    const pr = parseConfig(files[mainName], mainName);
    pr.errors.forEach(e => errors.push(e));
    root.block = pr.nodes; root.endComments = pr.endComments;
    resolve(root.block, [mainName], root, root);
  }
  nodeById.set(0, root);

  // flattened logical children (includes expanded)
  function flat(list) {
    const out = [];
    for (const n of list) {
      if (n.name === 'include' && n.included) {
        for (const inc of n.included) out.push(...flat(inc.nodes));
      } else out.push(n);
    }
    return out;
  }
  for (const n of [root, ...allNodes]) if (n.block) n.children = flat(n.block);

  const model = { files, mainName, root, errors, includes, nodeById, allNodes };
  model.http = root.children.filter(n => n.name === 'http');
  model.streams = root.children.filter(n => n.name === 'stream');
  model.events = root.children.find(n => n.name === 'events');
  model.httpServers = [];
  model.streamServers = [];
  model.upstreams = new Map();
  model.streamUpstreams = new Map();
  model.maps = new Map();
  for (const h of model.http) for (const c of h.children) {
    if (c.name === 'server' && c.block) model.httpServers.push(c);
    if (c.name === 'upstream' && c.block) model.upstreams.set(c.args[0], c);
    if (c.name === 'map' && c.block && c.args[1]) model.maps.set(c.args[1].replace(/^\$/, ''), c);
  }
  for (const s of model.streams) for (const c of s.children) {
    if (c.name === 'server' && c.block) model.streamServers.push(c);
    if (c.name === 'upstream' && c.block) model.streamUpstreams.set(c.args[0], c);
    if (c.name === 'map' && c.block && c.args[1]) model.maps.set(c.args[1].replace(/^\$/, ''), c);
  }
  return model;
}

/* ============================================================
 * HELPERS: context, labels, listen parsing, locations
 * ============================================================ */
function ancestors(node) { const out = []; let n = node; while (n) { out.unshift(n); n = n.parent; } return out; }
function ctxOf(node) { let n = node.parent; while (n && !n.block) n = n.parent; return n; }
function isIn(node, name) { let n = node.parent; while (n) { if (n.name === name) return true; n = n.parent; } return false; }
function inStream(node) { return isIn(node, 'stream'); }
function dirs(block, name) { return (block.children || []).filter(c => c.name === name); }
function dir1(block, name) { return (block.children || []).find(c => c.name === name); }

function serverNames(srv) {
  const out = [];
  for (const d of dirs(srv, 'server_name')) out.push(...d.args);
  return out;
}
function parseListen(args, stream) {
  const a = args[0] || '';
  let addr = '*', port = stream ? null : 80;
  if (/^unix:/.test(a)) { addr = a; port = null; }
  else if (/^\[.*\](:\d+)?$/.test(a)) { const m = a.match(/^(\[.*\])(?::(\d+))?$/); addr = m[1]; port = m[2] ? +m[2] : 80; }
  else if (/^\d+$/.test(a)) port = +a;
  else if (/:(\d+)$/.test(a)) { const m = a.match(/^(.*):(\d+)$/); addr = m[1]; port = +m[2]; }
  else if (a) { addr = a; port = 80; }
  const flags = args.slice(1);
  return {
    addr, port, raw: args.join(' '),
    ssl: flags.includes('ssl'), http2: flags.includes('http2'), quic: flags.includes('quic'),
    udp: flags.includes('udp'), def: flags.includes('default_server') || flags.includes('default'),
    proxyProtocol: flags.includes('proxy_protocol'),
  };
}
function serverListens(srv) {
  const ls = dirs(srv, 'listen');
  const stream = inStream(srv);
  if (!ls.length) return stream ? [] : [{ addr: '*', port: 80, raw: '(implicit) *:80', ssl: false, def: false, implicit: true }];
  return ls.map(l => Object.assign(parseListen(l.args, stream), { node: l }));
}
function locInfo(node) {
  let mod = '', pattern = node.args[0] || '';
  if (['=', '~', '~*', '^~'].includes(node.args[0])) { mod = node.args[0]; pattern = node.args[1] || ''; }
  else if (/^=/.test(pattern) && pattern.length > 1) { mod = '='; pattern = pattern.slice(1); }
  else if (/^~\*/.test(pattern) && pattern.length > 2) { mod = '~*'; pattern = pattern.slice(2); }
  else if (/^\^~/.test(pattern) && pattern.length > 2) { mod = '^~'; pattern = pattern.slice(2); }
  else if (/^~/.test(pattern) && pattern.length > 1) { mod = '~'; pattern = pattern.slice(1); }
  const named = pattern.startsWith('@') && !mod;
  const kind = named ? 'named' : mod === '=' ? 'exact' : mod === '^~' ? 'prefix-noregex' : mod === '~' ? 'regex' : mod === '~*' ? 'regex-ci' : 'prefix';
  return { node, mod, pattern, named, kind, isRegex: mod === '~' || mod === '~*' };
}
const KIND_LABEL = { exact: '= exact', 'prefix-noregex': '^~ preferential prefix', regex: '~ regex', 'regex-ci': '~* regex (case-insensitive)', prefix: 'prefix', named: '@named' };
const KIND_PRIO = { exact: 1, 'prefix-noregex': 2, regex: 3, 'regex-ci': 3, prefix: 4, named: 5 };

function nodeLabel(n) {
  if (!n) return '';
  if (n.id === 0) return 'main';
  if (n.name === 'location') return 'location ' + n.raw.join(' ');
  if (n.name === 'server') {
    if (ctxOf(n) && ctxOf(n).name === 'upstream') return 'server ' + n.raw.join(' ');
    const names = serverNames(n);
    const ls = serverListens(n).map(l => l.port || l.addr);
    return 'server ' + (names.length ? names[0] + (names.length > 1 ? ` (+${names.length - 1})` : '') : '(no name)') + (ls.length ? ' :' + [...new Set(ls)].join(',') : '');
  }
  return (n.name + ' ' + n.raw.join(' ')).trim();
}
function pathLabel(n) {
  return ancestors(n).filter(a => a.id !== 0 && a !== n).map(nodeLabel).join(' › ');
}
function esc(s) { return String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])); }
function shortRaw(n, max = 70) { const s = (n.name + ' ' + n.raw.join(' ')).trim(); return s.length > max ? s.slice(0, max - 1) + '…' : s; }

/* ============================================================
 * INHERITANCE (effective directives)
 * ============================================================ */
const NON_INHERITED = new Set(['listen', 'server_name', 'location', 'proxy_pass', 'fastcgi_pass', 'grpc_pass', 'uwsgi_pass', 'scgi_pass', 'memcached_pass',
  'return', 'rewrite', 'try_files', 'set', 'break', 'if', 'alias', 'internal', 'limit_except', 'upstream', 'server', 'include', 'map', 'geo', 'split_clients',
  'limit_req_zone', 'limit_conn_zone', 'proxy_cache_path', 'fastcgi_cache_path', 'events', 'http', 'stream', 'mail', 'worker_processes', 'worker_connections',
  'user', 'pid', 'load_module', 'worker_rlimit_nofile', 'log_format', 'types', 'stub_status', 'multi_accept', 'use', 'least_conn', 'ip_hash', 'hash', 'random', 'keepalive', 'zone',
  'auth_request_set', 'proxy_responses']);
const ARRAY_DIRECTIVES = new Set(['add_header', 'add_trailer', 'proxy_set_header', 'proxy_hide_header', 'proxy_pass_header', 'fastcgi_param', 'uwsgi_param', 'scgi_param',
  'grpc_set_header', 'error_page', 'allow', 'deny', 'limit_req', 'limit_conn', 'ssl_certificate', 'ssl_certificate_key', 'access_log', 'proxy_cache_valid',
  'sub_filter', 'proxy_set_body', 'proxy_ignore_headers', 'set_real_ip_from']);
function groupKey(name) { return (name === 'allow' || name === 'deny') ? 'allow/deny' : name; }

/** Returns Map(groupKey -> {entries:[nodes], level:node, prev:{entries,level}|null, inherited:bool, array:bool}) */
function effectiveDirectives(node) {
  const levels = ancestors(node).filter(n => n.block);
  let eff = new Map();
  for (const lvl of levels) {
    const local = new Map();
    for (const ch of lvl.children || []) {
      if (ch.block || ch.name === 'include') continue;
      if (NON_INHERITED.has(ch.name) && lvl !== node) continue;
      const k = groupKey(ch.name);
      if (!local.has(k)) local.set(k, []);
      local.get(k).push(ch);
    }
    const next = new Map();
    for (const [k, v] of eff) {
      if (NON_INHERITED.has(k)) continue;
      next.set(k, Object.assign({}, v, { inherited: true }));
    }
    for (const [k, entries] of local) {
      const prev = eff.get(k) && !NON_INHERITED.has(k) ? eff.get(k) : null;
      const array = ARRAY_DIRECTIVES.has(entries[0].name);
      next.set(k, { entries: array ? entries : [entries[entries.length - 1]], all: entries, level: lvl, prev, inherited: false, array });
    }
    eff = next;
  }
  return eff;
}
/** Returns entry of the given directive name (handles allow/deny grouping) */
function effGet(eff, name) { return eff.get(groupKey(name)); }
function effValues(eff, name) { const e = effGet(eff, name); return e ? e.entries.filter(x => x.name === name) : []; }
function effHeaders(eff, name) { // add_header / proxy_set_header -> [{key,value,node}]
  return effValues(eff, name).map(n => ({ key: n.args[0] || '', value: n.args[1] || '', node: n, always: n.args.includes('always') }));
}

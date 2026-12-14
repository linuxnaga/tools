# Nginx Config Viewer, Visualizer & Route Simulator

A single self-contained HTML file (`nginx-viewer.html`) that parses `nginx.conf`
and its included snippets entirely in the browser. Nothing is uploaded anywhere,
and it works offline: Tailwind CSS is compiled and inlined, so there is no CDN.

Open `nginx-viewer.html` in any modern browser.

## Features

**Config input and multi-file management**
- Paste or type into the editor, upload one or more `.conf` files, or drop files on the editor.
- Four built-in presets: Reverse Proxy + SSL, Microservices API Gateway, Static SPA + Caching,
  and Load Balancer (HTTP + TCP/UDP `stream`). Each comes with sample requests.
- Virtual `include` resolver: add snippet files named like their include path
  (`proxy_params`, `snippets/ssl.conf`, `sites-enabled/app.conf`). Globs (`conf.d/*.conf`)
  and common prefixes (`/etc/nginx/...`) are handled, and cycles are detected.
  In the source view, any `include` line can be expanded inline (or "Inline all includes").
- Your workspace is saved in `localStorage`.

**Topology and explorer**
- Topology map: listeners (ports, TLS) → `server` blocks → `location` blocks (colored by
  match priority) → upstream pools, filesystem roots and aliases, or `return` responses.
  `stream` servers are shown too. Upstreams picked through a `map` variable are drawn as dashed edges.
- Collapsible block tree (`events`, `http`, `server`, `location`, `upstream`, `if`,
  `limit_except`, `map`, includes) next to a syntax-highlighted source view with line numbers,
  lint markers and tooltips for about 130 directives.
- Inheritance inspector: for any block it shows local directives and the *effective*
  configuration after inheritance from `server`/`http`, marking OVERRIDES (with the old value)
  and the all-or-nothing traps of `add_header`, `proxy_set_header`, `allow`/`deny` and others
  (dropped parent values are listed in red).

**Route simulator**
- Enter a URL, method, headers, client IP, and the files that exist on disk.
- Server selection: listen port, then `server_name` exact → `*.` wildcard → `.*` wildcard →
  first matching regex (with named captures) → `default_server`.
- Location selection follows nginx's `ngx_http_core_find_location`: `=` exact, longest prefix,
  `^~` stops the regex search, nested locations, regexes (`~`, `~*`) in config order, then fallback
  to the longest prefix. A table shows every candidate that was tested.
- Runs `rewrite` (`last`/`break`/`redirect`/`permanent`, args handling), `return`, `set`, `if`
  (`=`, `!=`, `~`, `~*`, `-f`, `-d`, `-e`), `limit_except`, `allow`/`deny` (CIDR), `try_files`
  (files, `$uri/`, `=code`, `@named`), `map` variables and internal redirects (up to 10 cycles).
- Resolves the final `proxy_pass` URL (prefix replacement, URI-less pass-through, variables),
  the upstream peer (round-robin weights, `least_conn`, `ip_hash`, `hash`), upstream request headers,
  FastCGI `SCRIPT_FILENAME`, and static `root`/`alias`/`index` paths, flagging path traversal.
- Response headers show exactly which `add_header` values are sent.

**Linter** (Error / Warning / Info, each with a suggested fix and a link to the line)
- `add_header` and `proxy_set_header` inheritance traps (security headers dropped is an Error).
- `alias` off-by-slash path traversal, and alias/location slash mismatches.
- Missing `Host`, `X-Real-IP`/`X-Forwarded-For`, `X-Forwarded-Proto`; `$http_host` usage.
- Weak `ssl_protocols` (`TLSv1`, `TLSv1.1`, `SSLv3`), weak ciphers, missing certificate or HSTS,
  plain-HTTP servers without an HTTPS redirect.
- `server_tokens on` (or unset), missing or unused `limit_req_zone`, unknown zones.
- `if` is evil inside `location`.
- Plus: syntax errors and missing `;`, directives in the wrong context, unresolved and recursive
  includes, upstream keepalive without HTTP/1.1, `proxy_pass` with variables and no `resolver`,
  `autoindex on`, unblocked dot-files, duplicate locations and `default_server`, PHP without
  `try_files`, empty or unused upstreams, and `user root`.

**Search and export**
- Search box (press `/`): free text, `port:443`, `server:api.example.com`,
  `upstream:10.0.1.5`, `dir:add_header`, `$variable`. Matches are highlighted in the tree and topology.
- Export a normalized `nginx.conf` (per file, or with includes inlined), a Markdown summary of
  listeners, servers, routes, upstreams, maps and findings, or a JSON AST.

## Limits

The simulator models nginx's documented behavior, but it is not nginx: regexes run on the
browser's engine (PCRE-only syntax is reported), `$request_id` and similar are placeholders,
and modules beyond the core, rewrite, proxy, fastcgi, upstream, access, and map modules are
treated as plain directives. Run `nginx -t` before deploying.

## Development

The HTML file is built from `src/` (vanilla JavaScript, no framework):

| File | Contents |
|---|---|
| `src/01-head.html` | Layout and styles |
| `src/02-presets.js` | Built-in example configurations |
| `src/03-core.js` | Directive docs, tokenizer, parser, include resolver, inheritance |
| `src/04-sim.js` | Route simulator |
| `src/05-lint.js` | Linter rules |
| `src/06-ui.js` | Rendering, events, search, exports |

```bash
./build.sh                               # rebuild nginx-viewer.html (needs Node and Python 3)
node tests/location-priority.test.js     # regression tests (needs playwright + Chromium)
```

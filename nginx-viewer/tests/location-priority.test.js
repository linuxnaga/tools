// Regression test for server/location selection, rewrites and proxy_pass URI mapping.
// Run: node tests/location-priority.test.js  (needs the playwright package + Chromium)
const { chromium } = require('playwright');
(async () => {
  const b = await chromium.launch(); const p = await b.newPage();
  const errs=[]; p.on('pageerror', e => errs.push(e.message));
  await p.goto('file://' + require('path').resolve(__dirname, '../nginx-viewer.html'));
  const out = await p.evaluate(() => {
    const conf = `http {
 server { listen 80; server_name example.org www.example.org;
  location = / { return 200 A; }
  location / { return 200 B; }
  location /documents/ { return 200 C; }
  location ^~ /images/ { return 200 D; }
  location ~* \\.(gif|jpg|jpeg)$ { return 200 E; }
  location /deep/ { location ~ \\.pdf$ { return 200 NESTED_PDF; } return 200 DEEP; }
  location /rw/ { rewrite ^/rw/(\\w+)/(\\d+)$ /documents/$1?id=$2 last; }
  location /brk/ { rewrite ^/brk/(.*)$ /internal/$1 break; proxy_pass http://127.0.0.1:9000/ignored/; }
  location /p { proxy_pass http://up/q; }
 }
 server { listen 80; server_name *.example.org; return 200 WILD_LEAD; }
 server { listen 80; server_name mail.*; return 200 WILD_TRAIL; }
 server { listen 80; server_name ~^(?<user>\\w+)\\.dev\\.io$; return 200 "REGEX $user"; }
 server { listen 80 default_server; server_name _; return 200 DEFAULT; }
}`;
    const m = buildModel({ 'nginx.conf': conf }, 'nginx.conf');
    const cases = [['http://example.org/','A'],['http://example.org/index.html','B'],['http://example.org/documents/document.html','C'],
      ['http://example.org/images/1.gif','D'],['http://example.org/documents/1.jpg','E'],['http://example.org/deep/a.pdf','NESTED_PDF'],
      ['http://example.org/deep/a.jpg','E'],['http://example.org/deep/x','DEEP'],['http://example.org/rw/report/7','C'],
      ['http://foo.example.org/','WILD_LEAD'],['http://mail.example.com/','WILD_TRAIL'],['http://alice.dev.io/','REGEX alice'],['http://nope.net/','DEFAULT'],
      ['http://example.org/brk/a/b?x=1', 'http://127.0.0.1:9000/internal/a/b?x=1'], ['http://example.org/path/x?y=1','http://up/qath/x?y=1'], ['http://example.org//documents/./a/../b.html','C']];
    return cases.map(([u, exp]) => {
      const s = new Sim(m, buildRequest('GET', u, '', '1.2.3.4', '', '')).run();
      const got = s.result.body || s.result.proxyUrl || s.result.status;
      return (String(got) === exp ? 'PASS ' : 'FAIL ') + u + ' => ' + got + (s.result.status==='proxied'?'':'') + ' (exp ' + exp + ')' + (u.includes('rw')? ' args='+s.args : '');
    }).join('\n');
  });
  console.log(out); console.log('errs', errs);
  if (out.includes('FAIL') || errs.length) process.exitCode = 1;
  await b.close();
})();

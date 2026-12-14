/* ============================================================
 * PRESETS
 * ============================================================ */
const PRESETS = [
{
  id: 'reverse-proxy-ssl',
  name: 'Reverse Proxy + SSL',
  main: 'nginx.conf',
  files: {
'nginx.conf': `# Main configuration: reverse proxy with TLS termination
user  www-data;
worker_processes  auto;
pid /run/nginx.pid;

events {
    worker_connections  4096;
    multi_accept on;
}

http {
    include       mime.types;
    default_type  application/octet-stream;

    sendfile        on;
    tcp_nopush      on;
    keepalive_timeout  65;
    server_tokens   on;
    client_max_body_size 10m;
    proxy_read_timeout 60s;

    log_format main '$remote_addr - $remote_user [$time_local] "$request" '
                    '$status $body_bytes_sent "$http_referer" "$http_user_agent"';
    access_log /var/log/nginx/access.log main;

    upstream app_backend {
        server 10.0.1.10:8080 weight=3 max_fails=3 fail_timeout=30s;
        server 10.0.1.11:8080 weight=1;
        server 10.0.1.12:8080 backup;
        keepalive 32;
    }

    include sites-enabled/*;
}
`,
'sites-enabled/example.com.conf': `# Redirect all plain HTTP to HTTPS
server {
    listen 80;
    listen [::]:80;
    server_name example.com www.example.com;
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl http2 default_server;
    listen [::]:443 ssl http2;
    server_name example.com www.example.com;

    include snippets/ssl.conf;

    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
    add_header X-Frame-Options DENY;
    add_header Content-Security-Policy "default-src 'self'";

    root /var/www/example;
    index index.html;

    location / {
        proxy_pass http://app_backend;
        include proxy_params;
    }

    location /uploads/ {
        client_max_body_size 200m;
        proxy_read_timeout 300s;
        proxy_pass http://app_backend/files/;
        include proxy_params;
    }

    location /static {
        alias /var/www/example/static/;
        expires 7d;
        add_header Cache-Control "public, immutable";
    }

    location = /healthz {
        access_log off;
        return 200 "ok\\n";
    }

    location ~* \\.(jpg|jpeg|png|gif|ico|svg|webp)$ {
        expires 30d;
        try_files $uri =404;
    }

    location /admin/ {
        allow 10.0.0.0/8;
        deny all;
        if ($http_x_debug) {
            add_header X-Debug "on";
        }
        proxy_pass http://app_backend;
    }
}
`,
'snippets/ssl.conf': `ssl_certificate     /etc/letsencrypt/live/example.com/fullchain.pem;
ssl_certificate_key /etc/letsencrypt/live/example.com/privkey.pem;
ssl_protocols TLSv1 TLSv1.1 TLSv1.2 TLSv1.3;
ssl_ciphers HIGH:!aNULL:!MD5;
ssl_prefer_server_ciphers on;
ssl_session_cache shared:SSL:10m;
ssl_session_timeout 1d;
ssl_stapling on;
`,
'proxy_params': `proxy_set_header Host $http_host;
proxy_set_header X-Real-IP $remote_addr;
proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
proxy_set_header X-Forwarded-Proto $scheme;
proxy_http_version 1.1;
proxy_set_header Connection "";
`,
  },
  samples: [
    ['GET', 'http://example.com/login?next=/dashboard'],
    ['GET', 'https://www.example.com/uploads/avatars/me.png'],
    ['POST', 'https://example.com/uploads/report.pdf'],
    ['GET', 'https://example.com/static../ssl/private.key'],
    ['GET', 'https://example.com/staticfiles/app.js'],
    ['GET', 'https://example.com/healthz'],
    ['GET', 'https://example.com/admin/users'],
    ['GET', 'https://example.com/images/logo.PNG'],
  ],
  fs: `/var/www/example/static/app.css
/var/www/example/ssl/private.key
/var/www/example/images/logo.PNG
/var/www/example/index.html`,
},
{
  id: 'api-gateway',
  name: 'Microservices API Gateway',
  main: 'nginx.conf',
  files: {
'nginx.conf': `worker_processes auto;

events { worker_connections 8192; }

http {
    server_tokens off;
    client_max_body_size 1m;
    proxy_read_timeout 15s;
    proxy_connect_timeout 2s;

    # Rate limiting zones
    limit_req_zone $binary_remote_addr zone=per_ip:10m rate=20r/s;
    limit_req_zone $http_x_api_key zone=per_key:10m rate=100r/s;
    limit_conn_zone $binary_remote_addr zone=conns:10m;

    map $http_upgrade $connection_upgrade {
        default upgrade;
        ''      close;
    }

    map $http_x_api_version $api_upstream {
        default   users_v1;
        "2"       users_v2;
        ~^3\\.    users_v2;
    }

    upstream users_v1 { least_conn; server users-v1-a:9000; server users-v1-b:9000; keepalive 16; }
    upstream users_v2 { least_conn; server users-v2-a:9000; server users-v2-b:9000; keepalive 16; }
    upstream orders   { hash $http_x_customer_id consistent; server orders-1:7000; server orders-2:7000; server orders-3:7000; }
    upstream auth     { server auth-svc:8443; }
    upstream realtime { ip_hash; server ws-1:3001; server ws-2:3001; }

    include conf.d/*.conf;
}
`,
'conf.d/gateway.conf': `server {
    listen 443 ssl http2;
    server_name api.example.com ~^api-(?<region>[a-z]+)\\.example\\.com$;

    ssl_certificate     /etc/ssl/api.crt;
    ssl_certificate_key /etc/ssl/api.key;
    ssl_protocols TLSv1.2 TLSv1.3;

    add_header Strict-Transport-Security "max-age=63072000" always;
    add_header X-Content-Type-Options nosniff always;

    limit_req zone=per_ip burst=40 nodelay;
    limit_conn conns 50;

    include snippets/proxy-headers.conf;

    # Legacy clients: /api/... -> /v1/...
    rewrite ^/api/(.*)$ /v1/$1 last;

    location = /healthz {
        return 200 '{"status":"up"}';
    }

    location ^~ /v1/auth/ {
        limit_req zone=per_key burst=10;
        proxy_pass https://auth/;
    }

    location ~ ^/v1/users/(?<uid>\\d+)/profile$ {
        add_header X-User-Id $uid;
        proxy_pass http://$api_upstream;
    }

    location /v1/users/ {
        limit_except GET HEAD {
            deny all;
        }
        proxy_pass http://users_v1/users/;
    }

    location /v1/orders/ {
        if ($request_method = OPTIONS) {
            add_header Access-Control-Allow-Origin "*";
            add_header Access-Control-Allow-Methods "GET, POST, OPTIONS";
            return 204;
        }
        client_max_body_size 5m;
        proxy_pass http://orders;
    }

    location ~* ^/v1/(?:ws|realtime)/(.+)$ {
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
        proxy_read_timeout 1h;
        proxy_pass http://realtime/socket/$1;
    }

    location /v1/ {
        return 404 '{"error":"unknown endpoint"}';
    }

    location / {
        return 301 https://developer.example.com$request_uri;
    }
}

server {
    listen 80 default_server;
    server_name _;
    return 444;
}
`,
'snippets/proxy-headers.conf': `proxy_set_header Host $host;
proxy_set_header X-Real-IP $remote_addr;
proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
proxy_set_header X-Forwarded-Proto $scheme;
proxy_set_header X-Request-Id $request_id;
`,
  },
  samples: [
    ['GET', 'https://api.example.com/v1/users/42/profile?debug=1'],
    ['GET', 'https://api.example.com/api/users/42/profile'],
    ['POST', 'https://api.example.com/v1/users/42'],
    ['OPTIONS', 'https://api.example.com/v1/orders/1001'],
    ['POST', 'https://api-eu.example.com/v1/orders/'],
    ['GET', 'https://api.example.com/v1/auth/token?grant=refresh'],
    ['GET', 'https://api.example.com/V1/WS/chat/room1'],
    ['GET', 'https://api.example.com/docs'],
  ],
  fs: ``,
},
{
  id: 'static-spa',
  name: 'Static SPA + Caching',
  main: 'nginx.conf',
  files: {
'nginx.conf': `user nginx;
worker_processes 2;

events {
    worker_connections 1024;
}

http {
    include mime.types;
    sendfile on;

    gzip on;
    gzip_comp_level 5;
    gzip_types text/css application/javascript application/json image/svg+xml;

    open_file_cache max=1000 inactive=20s;

    server {
        listen 80;
        server_name www.myapp.io myapp.io *.preview.myapp.io;
        root /srv/myapp/dist;
        index index.html;
        autoindex on;

        add_header X-Frame-Options SAMEORIGIN;
        add_header X-Content-Type-Options nosniff;
        add_header Referrer-Policy strict-origin-when-cross-origin;

        # SPA fallback
        location / {
            try_files $uri $uri/ /index.html;
        }

        # Fingerprinted assets: cache forever
        location ~* \\.(?:js|css|woff2?|png|jpe?g|svg|ico)$ {
            expires 1y;
            add_header Cache-Control "public, max-age=31536000, immutable";
            access_log off;
            try_files $uri =404;
        }

        location = /index.html {
            add_header Cache-Control "no-cache";
        }

        location /img {
            alias /srv/shared/images/;
        }

        location /api/ {
            proxy_pass http://127.0.0.1:3000/;
        }

        location ~ /\\.(?!well-known) {
            deny all;
        }
    }
}
`,
  },
  samples: [
    ['GET', 'http://myapp.io/'],
    ['GET', 'http://www.myapp.io/settings/profile'],
    ['GET', 'http://pr-42.preview.myapp.io/assets/app.3f9a1c.js'],
    ['GET', 'http://myapp.io/img../secret.txt'],
    ['GET', 'http://myapp.io/img/logo.svg'],
    ['POST', 'http://myapp.io/api/login'],
    ['GET', 'http://myapp.io/.git/config'],
  ],
  fs: `/srv/myapp/dist/index.html
/srv/myapp/dist/assets/app.3f9a1c.js
/srv/myapp/dist/assets/
/srv/shared/images/logo.svg
/srv/shared/secret.txt`,
},
{
  id: 'load-balancer',
  name: 'Load Balancer (HTTP + TCP/UDP stream)',
  main: 'nginx.conf',
  files: {
'nginx.conf': `worker_processes auto;
worker_rlimit_nofile 65535;

events {
    worker_connections 16384;
}

http {
    server_tokens off;
    limit_req_zone $binary_remote_addr zone=lb:20m rate=50r/s;

    upstream web_pool {
        least_conn;
        server 192.168.10.21:80 weight=5 max_fails=2 fail_timeout=10s;
        server 192.168.10.22:80 weight=5 max_fails=2 fail_timeout=10s;
        server 192.168.10.23:80 weight=2;
        server 192.168.10.99:80 down;
        server 192.168.10.30:80 backup;
        keepalive 64;
    }

    upstream sticky_pool {
        hash $cookie_sessionid consistent;
        server 192.168.20.11:8080;
        server 192.168.20.12:8080;
        server 192.168.20.13:8080;
    }

    server {
        listen 80;
        server_name lb.internal.corp;

        limit_req zone=lb burst=100;

        location / {
            proxy_pass http://web_pool;
            proxy_http_version 1.1;
            proxy_set_header Connection "";
            proxy_set_header Host $host;
            proxy_set_header X-Real-IP $remote_addr;
            proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
            proxy_next_upstream error timeout http_502 http_503;
        }

        location /app/ {
            proxy_pass http://sticky_pool;
            proxy_set_header Host $host;
        }

        location = /lb-status {
            stub_status;
            allow 127.0.0.1;
            deny all;
        }
    }
}

stream {
    upstream mysql_primary {
        server 10.20.0.5:3306 max_fails=3 fail_timeout=10s;
        server 10.20.0.6:3306 backup;
    }

    upstream dns_servers {
        random two least_conn;
        server 10.30.0.53:53;
        server 10.30.0.54:53;
    }

    server {
        listen 3306;
        proxy_connect_timeout 1s;
        proxy_timeout 10m;
        proxy_pass mysql_primary;
    }

    server {
        listen 53 udp reuseport;
        proxy_responses 1;
        proxy_timeout 20s;
        proxy_pass dns_servers;
    }
}
`,
  },
  samples: [
    ['GET', 'http://lb.internal.corp/products?page=2'],
    ['GET', 'http://lb.internal.corp/app/cart'],
    ['GET', 'http://lb.internal.corp/lb-status'],
    ['GET', 'http://unknown-host.corp/'],
  ],
  fs: ``,
},
];

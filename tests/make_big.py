import os, time, sys
base = r'C:\nginx'
os.makedirs(os.path.join(base, 'conf'), exist_ok=True)
os.makedirs(os.path.join(base, 'logs'), exist_ok=True)
conf = """http {
  server {
    listen 8181;
    server_name 203.0.113.24:8181;
    location / {
      proxy_pass http://198.51.100.24:8085;
    }
  }
}
"""
with open(os.path.join(base, 'conf', 'nginx.conf'), 'w', encoding='utf-8') as f:
    f.write(conf)
err = ('2026/12/24 10:00:00 [error] 1#0: *1 access forbidden by rule, client: 192.0.2.2, '
       'server: 203.0.113.24, request: "GET /app/login_submit.php HTTP/1.1", '
       'host: 203.0.113.24:8181, upstream: "http://198.51.100.24:8085/app/login_submit.php", '
       'upstream_status: 502, HTTP/1.1" 502\n')
with open(os.path.join(base, 'logs', 'error.log'), 'w', encoding='utf-8') as f:
    f.write(err)
line = b'192.0.2.2 - - [26/Nov/2026:10:00:00 +0800] "GET /index.html HTTP/1.1" 200 123 "-" "curl"\r\n'
target = 300 * 1024 * 1024
chunk = line * 4000
n = 0
with open(os.path.join(base, 'logs', 'access.log'), 'wb') as f:
    while n < target:
        f.write(chunk)
        n += len(chunk)
t = time.time() - 86400 * 10
os.utime(os.path.join(base, 'logs', 'access.log'), (t, t))
print('make_big OK bytes=%d' % n)

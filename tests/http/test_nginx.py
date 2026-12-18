"""Isolated HTTPS reverse proxy smoke test. Does not contact production."""
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from pathlib import Path
import http.client, json, ssl, subprocess, tempfile, threading, socket, time
class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        data=json.dumps({'xff':self.headers.get('X-Forwarded-For'),'real':self.headers.get('X-Real-IP'),'host':self.headers.get('Host'),'proto':self.headers.get('X-Forwarded-Proto')}).encode()
        self.send_response(401 if self.path.startswith('/api/') else 200); self.send_header('Content-Type','application/json'); self.send_header('Cache-Control','private'); self.end_headers(); self.wfile.write(data)
    do_POST=do_GET
    def log_message(self,*args): pass

def free_port():
    with socket.socket() as s:
        s.bind(('127.0.0.1',0)); return s.getsockname()[1]

def run():
    upstream=ThreadingHTTPServer(('127.0.0.1',0),Handler); threading.Thread(target=upstream.serve_forever,daemon=True).start()
    with tempfile.TemporaryDirectory() as td:
        p=Path(td); tls=free_port(); plain=free_port()
        subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=proxy.example.test','-keyout',str(p/'key'),' -out'.strip(),str(p/'cert')],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        v=(Path(__file__).resolve().parents[2]/'proxy-manager/nginx/proxy-manager.conf.in').read_text().replace('@PROXY_HOSTNAME@', 'proxy.example.test')
        for a,b in [('listen 80;','listen 127.0.0.1:'+str(plain)+';'),('listen 443 ssl;','listen 127.0.0.1:'+str(tls)+' ssl;'),('127.0.0.1:8088','127.0.0.1:'+str(upstream.server_port)),('/etc/nginx/ssl/proxy/proxy.crt',str(p/'cert')),('/etc/nginx/ssl/proxy/proxy.key',str(p/'key')),('/var/log/nginx/proxy-manager-access.log',str(p/'access.log')),('/var/log/nginx/proxy-manager-error.log',str(p/'error.log'))]: v=v.replace(a,b)
        for d in ['client_body','proxy','fastcgi','uwsgi','scgi']: (p/d).mkdir()
        cfg=p/'nginx.conf'; cfg.write_text('pid '+str(p/'nginx.pid')+';\nerror_log '+str(p/'global.log')+';\nworker_processes 1;\nevents { worker_connections 64; }\nhttp {\naccess_log off;\n'+''.join(f'{d}_temp_path {p/d};\n' for d in ['client_body','proxy','fastcgi','uwsgi','scgi'])+v+'\n}')
        cmd=['nginx','-e',str(p/'startup.log'),'-p',td+'/', '-c',str(cfg)]
        subprocess.run(cmd+['-t'],check=True); print('PASS nginx -t')
        proc=subprocess.Popen(cmd+['-g','daemon off;'],stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
        try:
            for _ in range(60):
                try:
                    with socket.create_connection(('127.0.0.1',tls),timeout=.1): pass
                    break
                except OSError: time.sleep(.05)
            def request(method,path,host='proxy.example.test'):
                c=http.client.HTTPSConnection('127.0.0.1',tls,context=ssl._create_unverified_context(),timeout=3)
                c.request(method,path,headers={'Host':host,'X-Forwarded-For':'203.0.113.77, 198.51.100.9','X-Real-IP':'203.0.113.77','X-Forwarded-Proto':'http'})
                r=c.getresponse(); status=r.status; headers=r.getheaders(); body=r.read(); c.close(); return status,dict((k.lower(),v) for k,v in headers),body,headers
            paths=['/login','/api/squid/config/rollback/status','/api/ufdbguard/config/rollback','/api/ufdbguard/blacklists/test/update','/static/js/login.js']
            for path in paths:
                status,h,body,raw=request('GET',path); d=json.loads(body); assert d=={'xff':'127.0.0.1','real':'127.0.0.1','host':'proxy.example.test','proto':'https'},d
                assert h['server']=='nginx' and h['cache-control']=='no-store'; assert sum(k.lower()=='cache-control' for k,v in raw)==1
                assert h['strict-transport-security']=='max-age=86400' and h['x-frame-options']=='DENY' and h['x-content-type-options']=='nosniff' and h['referrer-policy']=='same-origin'; assert "script-src 'self'" in h['content-security-policy']
                assert status==(401 if path.startswith('/api/') else 200)
                print('PASS header/forwarding',path,status)
            assert request('GET','/login',host='other.test')[0]==421; print('PASS foreign host rejected')
            assert all(request('GET','/login')[0]==200 for _ in range(12)); print('PASS GET not limited')
            statuses=[request('POST','/login')[0] for _ in range(8)]; assert statuses[:6]==[200]*6 and statuses[6:]==[429]*2,statuses
            assert request('POST','/api/squid/config/rollback')[0]==401; assert request('GET','/login')[0]==200; print('PASS login POST rate limit',statuses,'other routes unaffected')
            status,h,_,_=request('POST','/login'); assert status==429 and h['strict-transport-security']=='max-age=86400' and 'content-security-policy' in h; print('PASS error headers on 429')
        finally:
            proc.terminate(); proc.communicate(timeout=5); upstream.shutdown()
if __name__=='__main__': run()

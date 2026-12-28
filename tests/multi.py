"""Six real sing-box clients and a single manager, all on loopback."""
import http.server
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse

app = Path(__file__).resolve().parents[1] / 'tunnellite'
core = Path(sys.argv[1]).resolve()
with tempfile.TemporaryDirectory() as tmp:
    d = Path(tmp)
    state, cert, key = d/'state', d/'cert.pem', d/'key.pem'
    subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-keyout',key,
                    '-out',cert,'-days','1','-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost'],
                   stderr=subprocess.DEVNULL,check=True)
    cmd = [app,'-state',state,'-core',core]
    def menu(*args):
        return subprocess.run(cmd,input='\n'.join(map(str,args))+'\n',capture_output=True,
                              text=True,check=True).stdout
    def ports(n):
        while True:
            sockets = []
            try:
                for j in range(n):
                    s = socket.socket()
                    sockets.append(s)
                    s.bind(('127.0.0.1',start+j if j else 0))
                    if not j:
                        start = s.getsockname()[1]
                        if start+n > 65535:
                            raise OSError
                return start
            except OSError:
                pass
            finally:
                for s in sockets:
                    s.close()
    start = ports(12)
    def batch(host):
        return menu(13,'1,2 3,4，5 6','test',host,'m',4,'127.0.0.1',start,'y',3,cert,key,0)
    output = menu(13,4,'','',0)
    assert '域名无效' not in output and 'Cloudflare' in output and not state.exists()
    batch('wrong.example')
    assert not state.exists()
    assert '草稿已保存' in batch('localhost')
    before = state.read_bytes()
    batch('localhost')
    assert before == state.read_bytes()
    entries = json.loads(before)['entries']
    assert len(set(i['password'] for i in entries)) == 6
    preview = menu(6,18,'#1','n',0)
    assert all(i['password'] not in preview for i in entries)
    links = menu(19,'SHOW',0)
    assert 'naive+https://' in links and 'vless://' in links and '/ws' in urllib.parse.unquote(links)
    assert '█' in menu(18,'#6','SHOW',0)
    result = menu(13,4,'more','','', 'y',0)
    assert '复用证书' in result and '草稿已保存' in result
    extra = json.loads(state.read_text())['entries'][-1]
    assert extra['certificate']==str(cert) and extra['protocol']=='hysteria2'
    state.write_bytes(before)
    print('PASS: empty domain wizard and Hysteria2 certificate reuse')
    print('PASS: batch, rollback, links, QR and redaction')
    clients = dict(inbounds=[],outbounds=[],route=dict(rules=[]))
    for j,i in enumerate(entries):
        k = i['protocol']
        tls = dict(enabled=True,server_name='localhost',certificate_path=str(cert))
        out = dict(type=k,tag=k,server='127.0.0.1',server_port=i['port'],tls=tls)
        if k in ('vless-ws','reality'):
            out.update(type='vless',uuid=i['password'])
            if k=='vless-ws':
                out.update(transport=dict(type='ws',path='/ws'))
            else:
                pub = menu(12,'#2','SHOW',0).split('公钥 ')[1].split()[0]
                out.update(flow='xtls-rprx-vision')
                tls.update(utls=dict(enabled=True,fingerprint='chrome'),
                           reality=dict(enabled=True,public_key=pub,short_id=i['reality']['short_id']))
        else:
            out.update(password=i['password'])
        if k=='naive':
            out.update(username=i['id'])
        clients['inbounds'].append(dict(type='socks',tag='in-'+k,listen='127.0.0.1',listen_port=start+6+j))
        clients['outbounds'].append(out)
        clients['route']['rules'].append(dict(inbound=['in-'+k],action='route',outbound=k))
    cfg = d/'client.json'
    cfg.write_text(json.dumps(clients))
    class Echo(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'OK')
        def log_message(self,*args):
            pass
    target = http.server.HTTPServer(('127.0.0.1',0),Echo)
    threading.Thread(target=target.serve_forever,daemon=True).start()
    procs = []
    try:
        for argv in (cmd+['run'],[core,'run','-c',cfg]):
            procs.append(subprocess.Popen(argv))
        for port in (start,start+6):
            for _ in range(60):
                if any(p.poll() is not None for p in procs):
                    raise RuntimeError('startup failed')
                try:
                    socket.create_connection(('127.0.0.1',port),timeout=.1).close()
                    break
                except OSError:
                    time.sleep(.1)
        for j,i in enumerate(entries):
            result = subprocess.run(['curl','--max-time','7','--noproxy','','--proxy',
                       f'socks5h://127.0.0.1:{start+6+j}','-fsS',f'http://127.0.0.1:{target.server_port}/'],
                       capture_output=True)
            assert result.returncode==0 and result.stdout==b'OK',(i['protocol'],result.stderr)
            print('PASS:',i['protocol'])
    finally:
        for p in reversed(procs):
            p.terminate()
            p.wait(6)
        target.server_close()

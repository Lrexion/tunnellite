"""Local-only integration test; requires openssl, curl, verified sing-box 1.14.11."""
import http.server, socket, subprocess, tempfile, pathlib, json, os, time, threading, signal, sys, re
base=pathlib.Path(__file__).resolve().parents[1]
app=base/'tunnellite'
core=pathlib.Path(sys.argv[1]).resolve()
exe=lambda *args,**kw: subprocess.run([str(x) for x in args],**kw)
processes=[]
class Handler(http.server.BaseHTTPRequestHandler):
 def do_GET(self):
  self.server.hits+=1
  self.send_response(200);self.end_headers();self.wfile.write(self.server.payload)
 def log_message(self,*args):pass
class V6(http.server.HTTPServer):address_family=socket.AF_INET6
def make_http(ip,payload):
 s=(V6 if ':' in ip else http.server.HTTPServer)((ip,0),Handler);s.payload=payload;s.hits=0
 threading.Thread(target=s.serve_forever,daemon=True).start();return s
def freeport(ip):
 with socket.socket(socket.AF_INET6 if ':' in ip else socket.AF_INET,socket.SOCK_STREAM) as s:s.bind((ip,0));return s.getsockname()[1]
def ready(ip,port):
 for _ in range(60):
  try:
   with socket.create_connection((ip,port),timeout=.1):return
  except OSError:time.sleep(.1)
 raise RuntimeError(f'listener timeout {ip}:{port}')
def stop(p):
 if p.poll() is None:
  p.terminate()
  try:p.wait(4)
  except subprocess.TimeoutExpired:p.kill();p.wait()
def launch(cmd,name,td):
 f=open(td/f'{name}.log','w');p=subprocess.Popen([str(v) for v in cmd],stdout=f,stderr=subprocess.STDOUT);f.close();processes.append(p);return p
def rss(pid):
 try:
  s=pathlib.Path(f'/proc/{pid}/status').read_text()
  return int(re.search(r'^VmRSS:\s+(\d+)',s,re.M)[1])
 except Exception:return 0
def request(port,url,expected):
 r=exe("curl","-fsS","--max-time","4","--noproxy","","--proxy",f"socks5h://127.0.0.1:{port}",url,capture_output=True)
 if expected is None: assert r.returncode!=0,(url,r.stdout)
 else: assert r.returncode==0 and r.stdout==expected,(url,r.returncode,r.stdout,r.stderr)
with tempfile.TemporaryDirectory(prefix="tunnel-lab-") as tmp:
 td=pathlib.Path(tmp)
 try:
  cert,key=td/'cert.pem',td/'key.pem'
  exe("openssl","req","-x509","-newkey","rsa:2048","-nodes","-keyout",key,"-out",cert,"-days","1","-subj","/CN=localhost","-addext","subjectAltName=DNS:localhost",stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True)
  s4=make_http("127.0.0.1",b"AUTHORIZED_V4")
  s6=make_http("::1",b"AUTHORIZED_V6")
  forbidden=make_http("127.0.0.1",b"MUST_NOT_REACH")
  # A local SOCKS5 test peer, no public network or untrusted upstream.
  up=freeport("::1")
  upcfg={"log":{"level":"warn"},"inbounds":[{"type":"socks","tag":"up","listen":"::1","listen_port":up,"users":[{"username":"lab","password":"local-only-test"}]}],"outbounds":[{"type":"direct","tag":"allowed","inet6_bind_address":"::1"}],"route":{"rules":[{"inbound":["up"],"ip_cidr":["::1/128"],"port":[s6.server_port],"network":["tcp"],"action":"route","outbound":"allowed"},{"action":"reject"}]}}
  upfile=td/'up.json';upfile.write_text(json.dumps(upcfg))
  peer=launch([core,"run","-c",upfile],"up",td);ready("::1",up)
  v4=freeport("127.0.0.1");v6=freeport("::1");v6s=freeport("::1")
  while v6s==v6:v6s=freeport("::1")
  def entry(id,listen,port,exit,target,tport):
   return dict(id=id,listen=listen,port=port,exit=exit,password="lab-test-only-"+id+"-password",certificate=str(cert),key=str(key),target=target,target_port=tport)
  c={"entries":[entry("v4","127.0.0.1",v4,"d4","127.0.0.1",s4.server_port),entry("v6","::1",v6,"d6","::1",s6.server_port),entry("s6","::1",v6s,"s6","::1",s6.server_port)],"exits":[{"id":"d4","kind":"direct","source":"127.0.0.1"},{"id":"d6","kind":"direct","source":"::1"},{"id":"s6","kind":"socks5","source":"::1","server":"::1","port":up,"username":"lab","password":"local-only-test"}]}
  state=td/'state.json';state.write_text(json.dumps(c));state.chmod(0o600)
  exe(app,"-state",state,"-core",core,"-action","check",check=True)
  manager=launch([app,"-state",state,"-core",core,"-action","run"],"manager",td)
  for ip,p in [("127.0.0.1",v4),("::1",v6),("::1",v6s)]:ready(ip,p)
  children=pathlib.Path(f'/proc/{manager.pid}/task/{manager.pid}/children').read_text().split()
  clientins=[];clientouts=[];rules=[];local={}
  for name,entryidx,good in [("client4",0,True),("client6",1,True),("clients6",2,True),("wrong",0,False)]:
   e=c["entries"][entryidx];port=freeport("127.0.0.1")
   while port in local.values():port=freeport("127.0.0.1")
   local[name]=port
   clientins.append(dict(type="socks",tag=name,listen="127.0.0.1",listen_port=port))
   clientouts.append(dict(type="trojan",tag="to-"+name,server=e["listen"],server_port=e["port"],password=e["password"] if good else "invalid-local-test-password",tls=dict(enabled=True,server_name="localhost",certificate_path=str(cert))))
   rules.append(dict(inbound=[name],action="route",outbound="to-"+name))
  rules.append(dict(action="reject"))
  file=td/'client.json';file.write_text(json.dumps(dict(log=dict(level="warn"),inbounds=clientins,outbounds=clientouts,route=dict(rules=rules))))
  exe(core,"check","-c",file,check=True)
  client=launch([core,"run","-c",file],"client",td)
  for l in local.values():ready("127.0.0.1",l)
  url4=f'http://127.0.0.1:{s4.server_port}/';url6=f'http://[::1]:{s6.server_port}/'
  request(local["client4"],url4,b"AUTHORIZED_V4");print("PASS: authenticated IPv4 direct")
  request(local["client6"],url6,b"AUTHORIZED_V6");print("PASS: authenticated IPv6 direct")
  request(local["clients6"],url6,b"AUTHORIZED_V6");print("PASS: IPv6 path via authorized SOCKS5")
  request(local["wrong"],url4,None);print("PASS: wrong credential rejected")
  request(local["client4"],f'http://127.0.0.1:{forbidden.server_port}/',None);assert forbidden.hits==0;print("PASS: unauthorized destination rejected")
  print("RSS_KiB: manager",rss(manager.pid),"core",sum(rss(int(x)) for x in children))
  stop(peer);request(local["clients6"],url6,None);print("PASS: upstream failure rejects; no direct fallback")
  request(local["client4"],url4,b"AUTHORIZED_V4");print("PASS: other route remains functional")
  stop(manager);print("PASS: controlled shutdown")
 except Exception:
  for f in td.glob("*.log"):
   print(f.name,f.read_text()[-3000:],file=sys.stderr)
  raise
 finally:
  for p in reversed(processes):stop(p)

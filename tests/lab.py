"""Local-only integration test; requires openssl, curl, verified sing-box 1.14.11."""
import http.server, socket, socketserver, struct, subprocess, tempfile, pathlib, json, os, time, threading, signal, sys, re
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
class EchoUDP(socketserver.BaseRequestHandler):
 def handle(self):
  data,sock=self.request;self.server.hits+=1;sock.sendto(self.server.payload+b":"+data,self.client_address)
class V6UDP(socketserver.UDPServer):address_family=socket.AF_INET6
def make_udp(ip,port,payload):
 s=(V6UDP if ":" in ip else socketserver.UDPServer)((ip,port),EchoUDP);s.payload=payload;s.hits=0
 threading.Thread(target=s.serve_forever,daemon=True).start();return s
def read_exact(sock,n):
 b=b""
 while len(b)<n:
  v=sock.recv(n-len(b))
  if not v:raise RuntimeError("SOCKS control socket closed")
  b+=v
 return b
def read_socks_addr(sock,atyp):
 if atyp==1:ip=socket.inet_ntop(socket.AF_INET,read_exact(sock,4))
 elif atyp==4:ip=socket.inet_ntop(socket.AF_INET6,read_exact(sock,16))
 else:raise RuntimeError("Unexpected SOCKS reply address type")
 return ip,struct.unpack("!H",read_exact(sock,2))[0]
def udp_request(port,target,tport,expected):
 # Connect to the local test client's SOCKS5 control socket, never a public server.
 with socket.create_connection(("127.0.0.1",port),timeout=3) as ctl, socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as udp:
  ctl.settimeout(3);udp.bind(("127.0.0.1",0));udp.settimeout(3)
  ctl.sendall(b"\x05\x01\x00");assert read_exact(ctl,2)==b"\x05\x00"
  ctl.sendall(b"\x05\x03\x00\x01"+socket.inet_aton("127.0.0.1")+struct.pack("!H",udp.getsockname()[1]))
  ver,rep,rsv,typ=read_exact(ctl,4)
  assert ver==5 and rep==0 and rsv==0
  ip,relay=read_socks_addr(ctl,typ)
  if ip=="0.0.0.0":ip="127.0.0.1"
  assert ip=="127.0.0.1","not local relay"
  family=socket.AF_INET6 if ":" in target else socket.AF_INET
  packet=b"\x00\x00\x00"+(b"\x04" if family==socket.AF_INET6 else b"\x01")+socket.inet_pton(family,target)+struct.pack("!H",tport)+b"local-udp-probe"
  udp.sendto(packet,(ip,relay))
  try: response,_=udp.recvfrom(65535)
  except socket.timeout:
   if expected is None:return
   raise
  if expected is None:raise AssertionError("unexpected UDP reply")
  assert response[:3]==b"\x00\x00\x00"
  offset=10 if response[3]==1 else 22 if response[3]==4 else 7+response[4]
  assert response[offset:]==expected+b":local-udp-probe",response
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
  second=make_http("127.0.0.1",b"SECOND_HTTP")
  udp4=make_udp("127.0.0.1",s4.server_port,b"AUTHORIZED_UDP_V4")
  udp6=make_udp("::1",s6.server_port,b"AUTHORIZED_UDP_V6")
  second_udp=make_udp("127.0.0.1",second.server_port,b"SECOND_UDP")
  # A local SOCKS5 test peer, no public network or untrusted upstream.
  up=freeport("::1")
  upcfg={"log":{"level":"warn"},"inbounds":[{"type":"socks","tag":"up","listen":"::1","listen_port":up,"users":[{"username":"lab","password":"local-only-test"}]}],"outbounds":[{"type":"direct","tag":"allowed","inet6_bind_address":"::1"}],"route":{"rules":[{"inbound":["up"],"ip_cidr":["::1/128"],"port":[s6.server_port],"network":["tcp","udp"],"action":"route","outbound":"allowed"},{"action":"reject"}]}}
  # Route documentation addresses to a controlled local service in the test peer.
  upcfg["route"]["rules"].insert(0,dict(inbound=["up"],ip_cidr=["192.0.2.1/32","198.51.100.2/32"],
    action="route",outbound="allowed",override_address="::1",override_port=s6.server_port))
  upfile=td/'up.json';upfile.write_text(json.dumps(upcfg))
  peer=launch([core,"run","-c",upfile],"up",td);ready("::1",up)
  v4=freeport("127.0.0.1");v6=freeport("::1");v6s=freeport("::1")
  while v6s==v6:v6s=freeport("::1")
  def entry(id,listen,port,exit):
   return dict(id=id,listen=listen,port=port,exit=exit,network="both",password="lab-test-only-"+id+"-password",certificate=str(cert),key=str(key))
  c={"entries":[entry("v4","127.0.0.1",v4,"d4"),entry("v6","::1",v6,"d6"),entry("s6","::1",v6s,"s6")],"exits":[{"id":"d4","kind":"direct","source":"127.0.0.1","network":"both"},{"id":"d6","kind":"direct","source":"::1","network":"both"},{"id":"s6","kind":"socks5","source":"::1","network":"both","server":"::1","port":up,"username":"lab","password":"local-only-test"}]}
  state=td/'state.json';state.write_text(json.dumps(c));state.chmod(0o600)
  site=freeport("127.0.0.1")
  while site==v4:site=freeport("127.0.0.1")
  def menu(*values):
   return exe(app,"-state",state,"-core",core,input="\n".join(map(str,values))+"\n",text=True,capture_output=True,check=True).stdout
  def wizard(host,confirm):
   return menu(11,"self",2,host,"m",4,"127.0.0.1",site,"tcp","",cert,key,confirm,0)
  before=state.read_bytes()
  assert "证书错误" in wizard("mismatch.test","y") and state.read_bytes()==before
  assert "草稿已保存" not in wizard("localhost","n") and state.read_bytes()==before
  assert "草稿已保存" in wizard("localhost","y")
  saved=json.loads(state.read_text())["entries"][-1]
  preview=menu(6,12,"#4","n",0)
  assert all(v not in preview for v in (saved["password"],saved["reality"]["private_key"],saved["reality"]["short_id"]))
  details=menu(12,"#4","SHOW",0)
  public_key=re.search(r"公钥 ([A-Za-z0-9_-]+)",details)[1]
  assert saved["password"] in details and saved["reality"]["private_key"] not in details
  print("PASS: Reality wizard, certificate mismatch, cancellation and redaction")
  public=freeport("127.0.0.1")
  token=os.urandom(24).hex()
  assert "草稿已保存" in menu(11,"public",1,"m",1,public,"","",token,cert,key,"y",0)
  c["entries"].append(dict(listen="127.0.0.1",port=public,password=token))
  via=freeport("127.0.0.1")
  while via==public:via=freeport("127.0.0.1")
  assert "草稿已保存" in menu(2,"via","m",4,"::",via,"","s6",token,cert,key,0)
  c["entries"].append(dict(listen="127.0.0.1",port=via,password=token))
  c["entries"].append(dict(listen="::1",port=via,password=token))
  hyport=freeport("127.0.0.1")
  assert "草稿已保存" in menu(13,4,"dual","localhost","m",4,"::",hyport,"y",0)
  current=json.loads(state.read_text())
  hy=current["entries"][-1]
  assert hy["listen"]=="::" and hy["protocol"]=="hysteria2"
  hy["exit"]="s6"
  state.write_text(json.dumps(current))
  for addr in ["127.0.0.1","::1"]:
   c["entries"].append(dict(hy,listen=addr))
  exe(app,"-state",state,"-core",core,"-action","check",check=True)
  manager=launch([app,"-state",state,"-core",core,"-action","run"],"manager",td)
  for ip,p in [("127.0.0.1",v4),("::1",v6),("::1",v6s)]:ready(ip,p)
  childfile=pathlib.Path(f'/proc/{manager.pid}/task/{manager.pid}/children')
  children=(childfile.read_text() if childfile.exists() else subprocess.check_output(["pgrep","-P",str(manager.pid)],text=True)).split()
  ready("127.0.0.1",site)
  page=exe("curl","--noproxy","*","--ipv4","-fsS","--max-time","5","--cacert",cert,f"https://localhost:{site}/",capture_output=True,check=True)
  assert page.stdout==(base/"static/index.html").read_bytes()
  print("PASS: own HTTPS site")
  clientins=[];clientouts=[];rules=[];local={}
  for name,entryidx,good in [("client4",0,True),("client6",1,True),("clients6",2,True),("wrong",0,False),("public",3,True),("via",4,True),("via6",5,True),("hy4",6,True),("hy6",7,True)]:
   e=c["entries"][entryidx];port=freeport("127.0.0.1")
   while port in local.values():port=freeport("127.0.0.1")
   local[name]=port
   clientins.append(dict(type="socks",tag=name,listen="127.0.0.1",listen_port=port))
   clientouts.append(dict(type=e.get("protocol","trojan"),tag="to-"+name,server=e["listen"],server_port=e["port"],password=e["password"] if good else "invalid-local-test-password",tls=dict(enabled=True,server_name="localhost",certificate_path=str(cert))))
   rules.append(dict(inbound=[name],action="route",outbound="to-"+name))
  local["self"]=freeport("127.0.0.1")
  clientins.append(dict(type="socks",tag="self",listen="127.0.0.1",listen_port=local["self"]))
  clientouts.append(dict(type="vless",tag="to-self",server="127.0.0.1",server_port=site,
    uuid=saved["password"],flow="xtls-rprx-vision",tls=dict(enabled=True,server_name="localhost",
    utls=dict(enabled=True,fingerprint="chrome"),reality=dict(enabled=True,public_key=public_key,short_id=saved["reality"]["short_id"]))))
  rules.append(dict(inbound=["self"],action="route",outbound="to-self"))
  rules.append(dict(action="reject"))
  file=td/'client.json';file.write_text(json.dumps(dict(log=dict(level="warn"),inbounds=clientins,outbounds=clientouts,route=dict(rules=rules))))
  exe(core,"check","-c",file,check=True)
  client=launch([core,"run","-c",file],"client",td)
  for l in local.values():ready("127.0.0.1",l)
  url4=f'http://127.0.0.1:{s4.server_port}/';url6=f'http://[::1]:{s6.server_port}/'
  request(local["public"],url4,None)
  assert s4.hits==0
  print("PASS: public listener rejects loopback destination")
  request(local["via"],"http://192.0.2.1:8080/",b"AUTHORIZED_V6")
  request(local["via"],"http://198.51.100.2:8888/",b"AUTHORIZED_V6")
  print("PASS: wildcard listener, two simulated Internet destinations via test peer")
  for name in ["via6","hy4","hy6"]:
   request(local[name],"http://192.0.2.1:8080/",b"AUTHORIZED_V6")
  print("PASS: IPv4 and IPv6 clients on shared Trojan TCP and Hysteria2 UDP ports")
  if "--internet" in sys.argv:
   result=exe("curl","-fsS","--max-time","12","--noproxy","","--proxy",f"socks5h://127.0.0.1:{local['public']}","https://example.com/",capture_output=True)
   assert result.returncode==0 and b"Example Domain" in result.stdout,result.stderr
   print("PASS: public node HTTPS and domain resolution")
  request(local["self"],url4,b"AUTHORIZED_V4")
  request(local["self"],f'http://127.0.0.1:{second.server_port}/',b'SECOND_HTTP')
  assert second.hits==1
  print("PASS: Reality with multiple destinations")
  request(local["client4"],url4,b"AUTHORIZED_V4");print("PASS: authenticated IPv4 direct")
  request(local["client6"],url6,b"AUTHORIZED_V6");print("PASS: authenticated IPv6 direct")
  request(local["clients6"],url6,b"AUTHORIZED_V6");print("PASS: IPv6 path via authorized SOCKS5")
  udp_request(local["client4"],"127.0.0.1",s4.server_port,b"AUTHORIZED_UDP_V4");print("PASS: authenticated IPv4 UDP datagram")
  udp_request(local["client6"],"::1",s6.server_port,b"AUTHORIZED_UDP_V6");print("PASS: authenticated IPv6 UDP datagram")
  udp_request(local["clients6"],"::1",s6.server_port,b"AUTHORIZED_UDP_V6");print("PASS: authorized SOCKS5 UDP relay")
  udp_request(local["client4"],"127.0.0.1",second.server_port,b"SECOND_UDP");assert second_udp.hits==1;print("PASS: second UDP destination")
  request(local["wrong"],url4,None);print("PASS: wrong credential rejected")
  request(local["client4"],f'http://127.0.0.1:{second.server_port}/',b'SECOND_HTTP');assert second.hits==2;print("PASS: second HTTP destination")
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

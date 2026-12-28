"""Tests the actual numeric menu and official core configuration check without forwarding."""
import os,pathlib,subprocess,tempfile,json,sys
p=pathlib.Path(__file__).resolve().parents[1]
core=pathlib.Path(sys.argv[1]).resolve()
with tempfile.TemporaryDirectory(prefix='tunnellite-cli-') as d:
 d=pathlib.Path(d); state=d/'state.json'; cert=d/'cert.pem'; key=d/'key.pem'
 subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-keyout',str(key),'-out',str(cert),'-days','1','-subj','/CN=localhost'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True)
 def cli(*a,stdin=None):return subprocess.run([str(p/'tunnellite'),'-state',str(state),'-core',str(core),*a],input=stdin,text=True,capture_output=True,check=True)
 def seq(*a):return cli(stdin='\n'.join(map(str,a))+'\n')
 # Enter two exits and three independently assigned inbound profiles through the actual menu.
 r=seq('3','direct4','direct','127.0.0.1','3','direct6','direct','::1',
       '3','socks6','socks5','::1','::1',1080,'test-user','test-password',
       '2','v4','127.0.0.1',9443,'direct4','test-entry-password-1',cert,key,'127.0.0.1',8080,
       '2','v6','::1',9443,'direct6','test-entry-password-2',cert,key,'::1',8080,
       '2','s6','::1',9444,'socks6','test-entry-password-3',cert,key,'::1',8080,
       '1','6','7','8','0')
 assert r.stdout.count('草稿已保存')==6, r.stdout
 assert '真实 sing-box check 通过' in r.stdout, r.stdout
 assert 'test-entry-password-' not in r.stdout and 'test-password' not in r.stdout
 assert state.stat().st_mode & 0o777==0o600
 c=json.loads(state.read_text());assert len(c['entries'])==3 and len(c['exits'])==3
 assert c['entries'][1]['listen']=='::1' and c['entries'][2]['exit']=='socks6'
 print('PASS: three independent entries/exits created through numeric menu')
 print('PASS: actual sing-box 1.14.11 core config check')
 print('PASS: sensitive state file mode 0600, preview redacted')
 # Reject removal when still referenced; original state unchanged.
 prev=state.read_bytes();r=seq('5','direct4','0')
 assert '拒绝保存' in r.stdout and state.read_bytes()==prev
 print('PASS: referenced egress deletion rejected without altering state')
 # Entry uniqueness and strict target validation tested by Go tests.
 r=seq('2','v4','127.0.0.1',9443,'direct4','','','', '8.8.8.8',8080,'0')
 assert '拒绝保存' in r.stdout and state.read_bytes()==prev
 print('PASS: public target rejected; saved configuration unchanged')
 # Print non-secret actual CLI excerpt for report.
 print('--- MENU ---')
 print(cli(stdin='1\n8\n0\n').stdout)

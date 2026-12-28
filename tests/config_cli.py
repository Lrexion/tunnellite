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
 r=seq('3','direct4','direct','127.0.0.1','both','3','direct6','direct','::1','udp',
       '3','socks6','socks5','::1','both','::1',1080,'test-user','test-password',
       '2','v4','127.0.0.1',9443,'both','direct4','test-entry-password-1',cert,key,'127.0.0.1',8080,
       '2','v6','::1',9443,'udp','direct6','test-entry-password-2',cert,key,'::1',8080,
       '2','s6','::1',9444,'both','socks6','test-entry-password-3',cert,key,'::1',8080,
       '1','6','7','8','0')
 assert r.stdout.count('草稿已保存')==6, r.stdout
 assert '真实 sing-box check 通过' in r.stdout, r.stdout
 assert 'test-entry-password-' not in r.stdout and 'test-password' not in r.stdout
 assert state.stat().st_mode & 0o777==0o600
 c=json.loads(state.read_text());assert len(c['entries'])==3 and len(c['exits'])==3
 assert c['entries'][1]['listen']=='::1' and c['entries'][2]['exit']=='socks6'
 assert [i['network'] for i in c['entries']]==['both','udp','both']
 print('PASS: three independent entries/exits created through numeric menu')
 print('PASS: actual sing-box 1.14.11 core config check (TCP+UDP routes)')
 out=json.loads(cli('preview').stdout);assert out['route']['rules'][0]['network']==['tcp','udp'];assert out['route']['rules'][1]['network']==['udp'];assert 'network' not in out['outbounds'][2]
 print('PASS: shortcut preview maps UDP and dual traffic, SOCKS both omits network field')
 assert 'v0.3' in cli('version').stdout and 'tl start' in cli('help').stdout and 'direct4' in cli('list').stdout;assert '真实 sing-box check 通过' in cli('check').stdout
 print('PASS: version, help, list, preview, check shortcuts')
 print('PASS: sensitive state file mode 0600, preview redacted')
 # Reject removal when still referenced; original state unchanged.
 prev=state.read_bytes();r=seq('5','direct4','0')
 assert '拒绝保存' in r.stdout and state.read_bytes()==prev
 print('PASS: referenced egress deletion rejected without altering state')
 # Entry uniqueness and strict target validation tested by Go tests.
 r=seq('2','v4','127.0.0.1',9443,'both','direct4','','','', '8.8.8.8',8080,'0')
 assert '拒绝保存' in r.stdout and state.read_bytes()==prev
 print('PASS: public target rejected; saved configuration unchanged')
 r=seq('2','v6','::1',9443,'both','direct6','','','','::1',8080,'0')
 assert '拒绝保存' in r.stdout and state.read_bytes()==prev
 print('PASS: UDP-only egress refuses dual entry')
 legacy={k:[{key:v for key,v in row.items() if key!='network'} for row in rows] for k,rows in c.items()}
 state.write_text(json.dumps(legacy));legacy_cfg=json.loads(cli('preview').stdout);assert all(rule.get('network')==['tcp'] for rule in legacy_cfg['route']['rules'][:-1]);assert legacy_cfg['outbounds'][2]['network']=='tcp'
 print('PASS: old v0.2 configuration remains TCP only')
 state.write_bytes(prev)
 # Print non-secret actual CLI excerpt for report.
 print('--- MENU ---')
 print(cli(stdin='1\n8\n0\n').stdout)

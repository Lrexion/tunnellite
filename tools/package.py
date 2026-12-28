"""Build both Linux managers from the current checkout and refresh installer hashes."""
import base64
import gzip
import hashlib
import os
from pathlib import Path
import re
import subprocess
import tempfile

os.chdir(Path(__file__).resolve().parents[1])
installer = Path('install.sh')
manifest = Path('INSTALLER_SHA256SUMS.txt')
script = installer.read_text()
old = manifest.read_text().split()[0]
with tempfile.TemporaryDirectory() as tmp:
    binary = Path(tmp)/'tunnellite'
    for arch in ['amd64','arm64']:
        subprocess.run(['go','build','-trimpath','-buildvcs=false','-ldflags=-s -w','-o',binary,'.'],
                       env=dict(os.environ,GOOS='linux',GOARCH=arch,CGO_ENABLED='0'),check=True)
        data = binary.read_bytes()
        tag = 'PAYLOAD_'+arch
        start = script.index('\n',script.index("<<'"+tag+"'"))+1
        end = script.index('\n'+tag+'\n',start)
        payload = base64.encodebytes(gzip.compress(data,mtime=0)).decode().rstrip()
        script = script[:start]+payload+script[end:]
        pos = script.index('manager_sha=',script.index('|'+arch+')'))+12
        assert re.fullmatch('[a-f0-9]{64}',script[pos:pos+64])
        script = script[:pos]+hashlib.sha256(data).hexdigest()+script[pos+64:]
digest = hashlib.sha256(script.encode()).hexdigest()
installer.write_text(script)
manifest.write_text(digest+'  install.sh\n')
readme = Path('README.md')
readme.write_text(readme.read_text().replace(old,digest))

"""Check real direct DNS resolution using local dual-stack fixtures."""
import http.server
import json
import socket
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path


class Family(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(self.connection.getsockname()[0].encode())


class IPv6(http.server.HTTPServer):
    address_family = socket.AF_INET6


def background(fn):
    threading.Thread(target=fn, daemon=True).start()


v4 = http.server.HTTPServer(("127.0.0.1", 0), Family)
port = v4.server_port
v6 = IPv6(("::1", port), Family)
background(v4.serve_forever)
background(v6.serve_forever)
dns = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
dns.bind(("127.0.0.1", 0))
queries = []


def answer():
    while True:
        data, addr = dns.recvfrom(4096)
        end = data.index(b"\0", 12)
        kind = struct.unpack("!H", data[end+1:end+3])[0]
        queries.append(kind)
        ip = socket.inet_aton("127.0.0.1") if kind == 1 else socket.inet_pton(socket.AF_INET6, "::1")
        header = data[:2] + struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0)
        rr = b"\xc0\x0c" + struct.pack("!HHIH", kind, 1, 30, len(ip)) + ip
        dns.sendto(header + data[12:end+5] + rr, addr)


background(answer)
cfg = json.loads(Path("config.json").read_text())
cfg["dns"]["servers"] = [dict(type="udp", tag="dns-local", server="127.0.0.1",
                              server_port=dns.getsockname()[1])]
Path("dual.json").write_text(json.dumps(cfg))
with subprocess.Popen([sys.argv[1], "run", "-c", "dual.json", "-c", "relay.json"]) as core:
    try:
        time.sleep(0.7)
        assert core.poll() is None
        addr = subprocess.check_output(["curl", "--noproxy", "", "--proxy", "socks5h://127.0.0.1:21233",
                                        "--max-time", "4", "-fsS", f"http://dual.test:{port}/"])
        assert addr == b"127.0.0.1" and set(queries) == {1}, (addr, queries)
        print("PASS: IPv4 only, no AAAA query")
    finally:
        core.terminate()

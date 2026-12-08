"""Offline Xray interop. Run as root inside a fresh Linux unshare --net namespace."""
import argparse
import base64
from contextlib import contextmanager
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import socket
from socketserver import UDPServer, BaseRequestHandler
import struct
import subprocess
import tempfile
from threading import Thread
import time
from urllib.parse import quote, urlencode


PROJECT = Path(__file__).resolve().parent.parent
PIN = "8.8.8.8"
ORIGIN = "1.1.1.1"
HOST = "edge.example.test"
UUID = "22222222-3333-4444-8555-666666666666"
PASSWORD = "local-test+password"
BODY = bytes(range(256)) * 16
UDP_BODY = b"local-udp-interop"
RENDER = """
local json = dofile("route_json.lua")
local core = assert(loadfile("route_core.lua"))(json)
local protocols = dofile("luci/runtime/server_protocols.lua")(json, core)
local out = assert(protocols.outbound(io.read("*l"), function(name)
    assert(name == "edge.example.test")
    return "8.8.8.8"
end))
io.write(json.encode(out))
"""


class HTTPOrigin(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/payload":
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(BODY)))
        self.end_headers()
        self.wfile.write(BODY)

    def log_message(self, *args):
        pass


class UDPEcho(BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        if data == UDP_BODY:
            self.server.packets += 1
            sock.sendto(data, self.client_address)


def free_port(address):
    with socket.socket() as sock:
        sock.bind((address, 0))
        return sock.getsockname()[1]


def exact(sock, size):
    data = bytearray()
    while len(data) != size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise EOFError("SOCKS connection closed")
        data.extend(chunk)
    return bytes(data)


def request_socks(sock, command, port):
    sock.sendall(b"\x05\x01\x00")
    assert exact(sock, 2) == b"\x05\x00"
    target = "0.0.0.0" if command == 3 else ORIGIN
    sock.sendall(b"\x05" + bytes([command]) + b"\x00\x01" + socket.inet_aton(target) + struct.pack("!H", port))
    assert exact(sock, 4) == b"\x05\x00\x00\x01"
    return socket.inet_ntoa(exact(sock, 4)), struct.unpack("!H", exact(sock, 2))[0]


def tcp_proof(proxy, origin):
    with socket.create_connection(("127.0.0.1", proxy), timeout=8) as sock:
        request_socks(sock, 1, origin)
        sock.sendall(b"GET /payload HTTP/1.1\r\nHost: local-origin.test\r\nConnection: close\r\n\r\n")
        response = http.client.HTTPResponse(sock)
        response.begin()
        assert response.status == 200 and response.read() == BODY


def udp_proof(proxy, echo, expected):
    start = echo.packets
    with socket.create_connection(("127.0.0.1", proxy), timeout=4) as control:
        relay, port = request_socks(control, 3, 0)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(3 if expected else 1)
            prefix = b"\0\0\0\x01" + socket.inet_aton(ORIGIN) + struct.pack("!H", echo.server_port)
            sock.sendto(prefix + UDP_BODY, ("127.0.0.1" if relay == "0.0.0.0" else relay, port))
            try:
                data, _ = sock.recvfrom(1024)
            except socket.timeout:
                data = None
            if expected:
                assert data == prefix + UDP_BODY and echo.packets == start + 1, "UDP positive control failed"
            else:
                assert data is None and echo.packets == start, "unexpected UDP to HTTP proxy"


@contextmanager
def running(xray, root, tag, config, address, port, cert):
    conf = root / (tag + ".json")
    conf.write_text(json.dumps(config), encoding="utf-8")
    log = root / (tag + ".log")
    env = dict(os.environ, SSL_CERT_FILE=str(cert), SSL_CERT_DIR=str(root / "empty"))
    with log.open("wb") as output:
        subprocess.run([xray, "run", "-test", "-config", str(conf)], cwd=root, env=env, check=True,
                       stdout=output, stderr=subprocess.STDOUT, timeout=10)
        process = subprocess.Popen([xray, "run", "-config", str(conf)], cwd=root, env=env,
                                   stdout=output, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    raise RuntimeError(tag + " failed to start")
                try:
                    with socket.create_connection((address, port), timeout=0.15):
                        break
                except OSError:
                    time.sleep(0.04)
            else:
                raise TimeoutError(tag + " listener")
            yield
        finally:
            process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


def link_and_server(kind, remote_port, cert, key):
    authority = f"{HOST}:{remote_port}"
    stream = {"network": "raw"}
    if kind.startswith("trojan") or kind == "vmess-qr-ws" or kind == "https":
        stream.update(security="tls", tlsSettings={"certificates": [{"certificateFile": str(cert), "keyFile": str(key)}]})
        if kind == "https":  # The synthetic HTTP inbound implements HTTP/1.1 CONNECT.
            stream["tlsSettings"]["alpn"] = ["http/1.1"]
    if kind.startswith("trojan"):
        protocol = "trojan"
        network = kind.split("-", 1)[1]
        stream["network"] = network
        opts = {"security": "tls", "sni": HOST, "type": network}
        if network in ("ws", "httpupgrade", "xhttp"):
            opts.update(path="/route", host=HOST)
            stream[network + "Settings"] = {"path": "/route", "host": HOST}
        if network == "xhttp":
            opts["mode"] = "stream-up"
            stream["xhttpSettings"]["mode"] = "auto"
        if network == "grpc":
            opts["serviceName"] = "local.Service"
            stream["grpcSettings"] = {"serviceName": "local.Service"}
        link = f"trojan://{quote(PASSWORD, safe='')}@{authority}?" + urlencode(opts)
        settings = {"clients": [{"password": PASSWORD}]}
    elif kind.startswith("vmess"):
        protocol = "vmess"
        settings = {"clients": [{"id": UUID}]}
        if kind == "vmess-qr-ws":
            stream.update(network="ws", wsSettings={"path": "/route", "host": HOST})
            qr = {"v": "2", "ps": "Interop", "add": HOST, "port": str(remote_port), "id": UUID,
                  "aid": "0", "scy": "auto", "net": "ws", "type": "none", "host": HOST,
                  "path": "/route", "tls": "tls", "sni": HOST}
            link = "vmess://" + base64.b64encode(json.dumps(qr).encode()).decode()
        else:
            link = f"vmess://{UUID}@{authority}?encryption=aes-128-gcm"
    elif kind.startswith("ss-"):
        protocol = "shadowsocks"
        method = {"ss-aead": "aes-128-gcm", "ss-2022": "2022-blake3-aes-128-gcm"}[kind]
        password = PASSWORD if kind == "ss-aead" else base64.b64encode(bytes(range(16))).decode()
        user = (base64.urlsafe_b64encode(f"{method}:{password}".encode()).decode().rstrip("=")
                if kind == "ss-aead" else f"{method}:{quote(password, safe='')}")
        link = f"ss://{user}@{authority}"
        settings = {"method": method, "password": password, "network": "tcp,udp"}
    else:
        protocol = "socks" if kind == "socks5" else "http"
        settings = {"accounts": [{"user": "local", "pass": PASSWORD}]}
        if protocol == "socks":
            settings.update(auth="password", udp=True)
        link = f"{kind}://local:{quote(PASSWORD, safe='')}@{authority}"
    return link, {"tag": "peer", "listen": PIN, "port": remote_port, "protocol": protocol,
                  "settings": settings, "streamSettings": stream}


def interop(args, kind, root, echo, origin, cert, key):
    remote = free_port(PIN)
    proxy = free_port("127.0.0.1")
    if proxy == remote:
        proxy = free_port("127.0.0.1")
    link, peer = link_and_server(kind, remote, cert, key)
    def render(uri):
        result = subprocess.run([args.lua, "-e", RENDER], input=uri + "\n", cwd=PROJECT, check=True,
                                text=True, capture_output=True, timeout=5)
        return json.loads(result.stdout)

    outbound = render(link)
    targets = outbound["settings"].get("servers") or outbound["settings"]["vnext"]
    assert outbound["tag"] == "proxy" and len(targets) == 1 and targets[0]["address"] == PIN
    access = root / "peer-access.log"
    server = {"log": {"access": str(access), "loglevel": "error"}, "inbounds": [peer],
              "outbounds": [{"tag": "origin", "protocol": "freedom", "settings": {}}]}
    client = {"log": {"loglevel": "error"},
              "inbounds": [{"tag": "local", "listen": "127.0.0.1", "port": proxy, "protocol": "socks",
                            "settings": {"auth": "noauth", "udp": True, "ip": "127.0.0.1"}}], "outbounds": [outbound]}
    with running(args.xray, root, "peer", server, PIN, remote, cert):
        with running(args.xray, root, "client", client, "127.0.0.1", proxy, cert):
            tcp_proof(proxy, origin.server_port)
            if kind in ("ss-aead", "http", "https"):
                udp_proof(proxy, echo, kind == "ss-aead")
        if kind == "https":
            client["outbounds"] = [render(link + "?sni=mismatch.example.test")]
            client["log"]["loglevel"] = "info"
            with running(args.xray, root, "bad-cert", client, "127.0.0.1", proxy, cert):
                try:
                    tcp_proof(proxy, origin.server_port)
                except (OSError, EOFError, http.client.HTTPException):
                    pass
                else:
                    raise AssertionError("HTTPS proxy accepted mismatched certificate")
            errors = (root / "bad-cert.log").read_text(encoding="utf-8")
            assert "certificate" in errors and "mismatch.example.test" in errors
    lines = access.read_text(encoding="utf-8").splitlines()
    assert any("accepted" in line and f"{ORIGIN}:{origin.server_port}" in line for line in lines), "missing peer access record"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lua", required=True, type=Path)
    parser.add_argument("--xray", required=True, type=Path)
    args = parser.parse_args()
    args.lua, args.xray = args.lua.resolve(strict=True), args.xray.resolve(strict=True)
    if [name for _, name in socket.if_nameindex()] != ["lo"] or os.readlink("/proc/self/ns/net") == os.readlink("/proc/1/ns/net"):
        raise SystemExit("Run this test inside a fresh unshare --net namespace")
    os.umask(0o077)
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    for address in (PIN, ORIGIN):
        subprocess.run(["ip", "address", "add", address + "/32", "dev", "lo"], check=True)
    with tempfile.TemporaryDirectory(prefix="router-share-", dir="/dev/shm") as work:
        scratch = Path(work)
        cert, key = scratch / "test-ca.pem", scratch / "test-key.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-keyout", key, "-out", cert, "-subj", "/CN=" + HOST, "-addext", "subjectAltName=DNS:" + HOST],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20)
        with ThreadingHTTPServer((ORIGIN, 0), HTTPOrigin) as origin, UDPServer((ORIGIN, 0), UDPEcho) as echo:
            echo.packets = 0
            echo.server_port = echo.server_address[1]
            for service in (origin, echo):
                Thread(target=service.serve_forever, daemon=True).start()
            try:
                for kind in ("ss-aead", "ss-2022", "socks5", "http", "https", "vmess-aead", "vmess-qr-ws",
                             "trojan-raw", "trojan-ws", "trojan-grpc", "trojan-httpupgrade", "trojan-xhttp"):
                    root = scratch / kind
                    root.mkdir()
                    (root / "empty").mkdir()
                    try:
                        interop(args, kind, root, echo, origin, cert, key)
                    except Exception as exc:
                        raise RuntimeError(f"{kind} failed: {exc}") from exc
                    print(f"{kind}: peer accepted request, {len(BODY)} payload bytes", flush=True)
            finally:
                origin.shutdown()
                echo.shutdown()
    print("Payload SHA256", hashlib.sha256(BODY).hexdigest())
    print("UDP positive control over Shadowsocks, UDP blocked over HTTP and HTTPS")
    print("HTTPS rejected the peer certificate with a mismatched server name")


if __name__ == "__main__":
    main()

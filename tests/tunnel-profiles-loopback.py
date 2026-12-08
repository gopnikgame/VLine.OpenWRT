"""Offline WireGuard and MASQUE handshake tests for the current checkout.

Run on Linux with permission to create a network namespace:
    sudo python3 tests/tunnel-profiles-loopback.py --lua lua5.1 --xray xray

Requires ip, ss, unshare, openssl and curl. All peer keys and certificates
are generated for the run. The test uses only the new namespace's loopback.
"""

import argparse
import base64
from contextlib import ExitStack, contextmanager
from copy import deepcopy
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import shutil
import ssl
import subprocess
import sys
import tempfile
from threading import Thread
import time


PROJECT = Path(__file__).resolve().parents[1]
HOST = "peer.example.test"
PEER_PORT, SOCKS_PORT, ORIGIN_PORT, WRONG_PORT = 19600, 19601, 19602, 19603
BODY = bytes(range(256)) * 256
RENDER = """
local json = dofile("route_json.lua")
local core = assert(loadfile("route_core.lua"))(json)
local module = dofile("luci/runtime/tunnel_profiles.lua")(json, core)
local fixture = json.decode(io.read("*a"))
local link = assert(module.from_text(fixture.profile))
local meta = assert(module.parse(link))
assert(meta.host == fixture.host)
local outbound = assert(module.outbound(link, function(host)
    assert(host == meta.host)
    return fixture.peer
end))
io.write(json.encode(outbound))
"""


def command(*args, **kwargs):
    return subprocess.run(args, check=True, capture_output=True, timeout=20, **kwargs).stdout


def executable(name):
    path = shutil.which(name)
    if not path:
        raise SystemExit(f"Executable not found: {name}")
    return str(Path(path).resolve())


def check_namespace():
    if os.stat("/proc/self/ns/net").st_ino == os.stat("/proc/1/ns/net").st_ino:
        raise RuntimeError("A separate network namespace is required")
    links = [link["ifname"] for link in json.loads(command("ip", "-j", "link", "show"))]
    if links != ["lo"] or any(command("ip", family, "route", "show", "default").strip()
                              for family in ("-4", "-6")):
        raise RuntimeError("The test requires a loopback-only namespace without a default route")


def wire_keys():
    private = command("openssl", "genpkey", "-algorithm", "X25519", "-outform", "DER")
    public = command("openssl", "pkey", "-inform", "DER", "-pubout", "-outform", "DER", input=private)
    # RFC 8410 PKCS#8 and SubjectPublicKeyInfo envelopes for a 32-byte X25519 key.
    result = []
    for key, prefix in ((private, "302e020100300506032b656e04220420"), (public, "302a300506032b656e032100")):
        if key[:-32] != bytes.fromhex(prefix):
            raise RuntimeError("Unexpected OpenSSL X25519 encoding")
        result.append(base64.b64encode(key[-32:]).decode("ascii"))
    return result


def certificate(root, origin):
    cert, key = root / "peer.pem", root / "peer.key"
    command("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256", "-days", "1",
            "-subj", f"/CN={HOST}", "-addext", f"subjectAltName=DNS:{HOST},IP:{origin}",
            "-keyout", key, "-out", cert)
    der = ssl.PEM_cert_to_DER_cert(cert.read_text(encoding="ascii"))
    return cert, key, hashlib.sha256(der).hexdigest()


class Origin(BaseHTTPRequestHandler):
    received = 0

    def do_GET(self):
        if self.path != "/proof":
            self.send_error(404)
            return
        Origin.received += 1
        self.send_response(200)
        self.send_header("Content-Length", str(len(BODY)))
        self.end_headers()
        self.wfile.write(BODY)

    def log_message(self, *args):
        pass


@contextmanager
def https_origin(origin, cert, key):
    with ThreadingHTTPServer((origin, ORIGIN_PORT), Origin) as server:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        server.socket = context.wrap_socket(server.socket, server_side=True)
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield
        finally:
            server.shutdown()
            thread.join()


def fixtures(mode, peer, cert, key, digest):
    inbound = {"listen": peer, "port": PEER_PORT, "tag": "verified-tunnel"}
    if mode == "wireguard":
        client_key, client_pub = wire_keys()
        server_key, server_pub = wire_keys()
        psk = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
        inbound.update(protocol="wireguard", settings={
            "secretKey": server_key, "address": ["10.69.0.1/32"], "mtu": 1380, "noKernelTun": True,
            "peers": [{"publicKey": client_pub, "preSharedKey": psk, "allowedIPs": ["10.69.0.2/32"]}],
        })
        profile = (f"[Interface]\nPrivateKey={client_key}\nAddress=10.69.0.2/32\nMTU=1380\n"
                   f"[Peer]\nPublicKey={server_pub}\nPresharedKey={psk}\nEndpoint={HOST}:{PEER_PORT}\n"
                   "AllowedIPs=0.0.0.0/0\nPersistentKeepalive=5\n")
        wrong = profile.replace(psk, base64.b64encode(secrets.token_bytes(32)).decode("ascii"))
        return inbound, profile, wrong, "udp"

    password = secrets.token_hex(16)
    inbound.update(protocol="masque", settings={
        "address": ["10.70.0.1/24"], "users": [{"email": "fixture", "pass": password}],
    }, streamSettings={"network": "masque", "security": "tls", "tlsSettings": {
        "alpn": [mode], "certificates": [{"certificateFile": str(cert), "keyFile": str(key)}],
    }})
    profile = {"protocol": "masque", "settings": {"address": HOST, "port": PEER_PORT},
               "streamSettings": {"network": "masque", "security": "tls",
                                  "masqueSettings": {"user": "fixture", "pass": password},
                                  "tlsSettings": {"alpn": [mode], "pinnedPeerCertSha256": digest}}}
    wrong = deepcopy(profile)
    wrong["streamSettings"]["tlsSettings"]["pinnedPeerCertSha256"] = "00" * 32
    return inbound, json.dumps(profile), json.dumps(wrong), "tcp" if mode == "h2" else "udp"


def client_config(lua, profile, peer, port):
    payload = json.dumps({"host": HOST, "peer": peer, "profile": profile}).encode()
    outbound = json.loads(command(lua, "-e", RENDER, cwd=PROJECT, input=payload))
    if outbound["tag"] != "proxy":
        raise RuntimeError("Profile renderer did not return the selected proxy outbound")
    return {"inbounds": [{"listen": "127.0.0.1", "port": port, "protocol": "socks",
                          "settings": {"auth": "noauth"}}], "outbounds": [outbound]}


def listening(transport, port):
    flag = "-lnt" if transport == "tcp" else "-lnu"
    return bool(command("ss", "-H", flag, "sport", "=", f":{port}").strip())


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


@contextmanager
def running(xray, root, role, config, cert, port, transport):
    path = root / f"{role}.json"
    path.write_text(json.dumps(config), encoding="utf-8")
    env = dict(os.environ, SSL_CERT_FILE=str(cert), GOMAXPROCS="2")
    argv = [xray, "run", "-config", path]
    command(*argv, "-test", cwd=root, env=env)
    with (root / f"{role}.log").open("wb") as log:
        process = subprocess.Popen(argv, cwd=root, env=env, stdout=log, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + 5
            while process.poll() is None and time.monotonic() < deadline:
                if listening(transport, port):
                    break
                time.sleep(0.05)
            else:
                raise RuntimeError(f"{role} failed to listen on {transport}")
            yield process
        finally:
            stop(process)


def request(origin, cert, port, seconds):
    return subprocess.run(
        ["curl", "-qfsS", "--connect-timeout", str(min(5, seconds)), "--max-time", str(seconds),
         "--cacert", str(cert), "--noproxy", "", "--proxy", f"socks5h://127.0.0.1:{port}",
         f"https://{origin}:{ORIGIN_PORT}/proof"], capture_output=True, timeout=seconds + 3)


def require_blocked(origin, cert, port, process, count, reason):
    result = request(origin, cert, port, 2)
    if process.poll() is not None or not listening("tcp", port):
        raise RuntimeError(f"Local SOCKS stopped during the check with {reason}")
    if not result.returncode or result.stdout or Origin.received != count:
        raise RuntimeError(f"HTTPS reached the origin with {reason}")


def verify(mode, root, lua, xray, peer, origin, cert, key, digest):
    inbound, profile, wrong, transport = fixtures(mode, peer, cert, key, digest)
    access = root / "peer-access.log"
    server = {"log": {"access": str(access), "loglevel": "warning"},
              "inbounds": [inbound], "outbounds": [{"tag": "origin", "protocol": "freedom"}]}
    client = client_config(lua, profile, peer, SOCKS_PORT)
    bad_client = client_config(lua, wrong, peer, WRONG_PORT)
    with ExitStack() as stack:
        remote = stack.enter_context(running(xray, root, "peer", server, cert, PEER_PORT, transport))
        local = stack.enter_context(running(xray, root, "client", client, cert, SOCKS_PORT, "tcp"))
        if listening("udp" if transport == "tcp" else "tcp", PEER_PORT):
            raise RuntimeError("Peer unexpectedly listens on both TCP and UDP")
        expected = Origin.received + 1
        result = request(origin, cert, SOCKS_PORT, 12)
        if result.returncode or result.stdout != BODY or Origin.received != expected:
            raise RuntimeError(f"64 KiB HTTPS transfer failed (curl {result.returncode})")
        destination = f"{origin}:{ORIGIN_PORT}"
        if not any(destination in line and "verified-tunnel" in line for line in access.read_text().splitlines()):
            raise RuntimeError("Peer access log did not record the target through the tunnel inbound")
        with running(xray, root, "wrong-credential", bad_client, cert, WRONG_PORT, "tcp") as bad:
            require_blocked(origin, cert, WRONG_PORT, bad, expected, "a mismatched PSK or certificate pin")
        stop(remote)
        require_blocked(origin, cert, SOCKS_PORT, local, expected, "the peer stopped")
    print(f"PASS {mode} ({transport}): HTTPS {len(BODY)} bytes, wrong credential and stopped peer blocked",
          flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--lua", default="lua5.1", help="Lua 5.1 executable")
    parser.add_argument("--xray", default="xray", help="Xray executable with WireGuard and MASQUE support")
    parser.add_argument("--inside-netns", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    lua, xray = executable(args.lua), executable(args.xray)
    if not args.inside_netns:
        os.execvp("unshare", ["unshare", "--net", "--", sys.executable, str(Path(__file__).resolve()),
                              "--inside-netns", "--lua", lua, "--xray", xray])
    check_namespace()
    os.umask(0o077)
    command("ip", "link", "set", "lo", "up")
    # Both the production pin validator and Xray WireGuard's destination filter
    # require global unicast here. Assign two fresh numerical identities to lo
    # before starting the peers; the namespace has no route to any external host.
    prefix = ".".join(map(str, (32 + secrets.randbelow(32), *secrets.token_bytes(2))))
    peer, origin = f"{prefix}.1", f"{prefix}.2"
    for address in (peer, origin):
        command("ip", "address", "add", f"{address}/32", "dev", "lo")
    print(command(xray, "version").decode().splitlines()[0], flush=True)
    with tempfile.TemporaryDirectory(prefix="tunnel-profiles-") as tmp:
        root = Path(tmp)
        cert, key, digest = certificate(root, origin)
        with https_origin(origin, cert, key):
            for mode in ("wireguard", "h2", "h3"):
                directory = root / mode
                directory.mkdir()
                try:
                    verify(mode, directory, lua, xray, peer, origin, cert, key, digest)
                except (OSError, RuntimeError, subprocess.SubprocessError) as err:
                    raise SystemExit(f"{mode}: {err}") from None
    check_namespace()


if __name__ == "__main__":
    main()

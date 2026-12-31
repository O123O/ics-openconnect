"""Run after installing the debug and debugAndroidTest APKs on a dedicated emulator."""
import xml.etree.ElementTree as ET
import struct, sys
import base64, http.server, os, ssl, subprocess, tempfile, threading, urllib.parse

serial = os.environ["ANDROID_SERIAL"]
if not serial.startswith("emulator-"):
    raise SystemExit("Select a test emulator with ANDROID_SERIAL")
adb = ["adb", "-s", serial]
events = []
stall = "--stall" in sys.argv
small_mtu = "--small-mtu" in sys.argv
mtu_handoff = "--mtu-handoff" in sys.argv or small_mtu
esp_handoff = "--esp-handoff" in sys.argv or mtu_handoff
reject_rebind = "--reject-rebind" in sys.argv
renumber = "--renumber" in sys.argv or reject_rebind or "--esp-handoff" in sys.argv
handoff = "--handoff" in sys.argv or stall or renumber or mtu_handoff
mdns = "--mdns" in sys.argv or (handoff and not esp_handoff)
split_dns = "--split-dns" in sys.argv or mdns
virtual_dns = "--virtual-dns" in sys.argv
routes = "--routes" in sys.argv or split_dns or virtual_dns or handoff

def mock_ipsec():
    # Only loopback probes are sent. Leave both sets unanswered to force HTTPS.
    keys = "".join(f"<{name}><bits>{size * 8}</bits><val>{os.urandom(size).hex()}</val></{name}>"
                   for name, size in (("ekey-c2s", 16), ("ekey-s2c", 16),
                                      ("akey-c2s", 32), ("akey-s2c", 32)))
    return ("<ipsec><udp-port>18443</udp-port><enc-algo>aes-128-cbc</enc-algo>"
            "<hmac-algo>sha256</hmac-algo><c2s-spi>1020</c2s-spi><s2c-spi>3040</s2c-spi>"
            f"{keys}</ipsec>")

def checksum(data):
    if len(data) % 2:
        data += bytes(1)
    total = sum(struct.unpack(f"!{len(data)//2}H", data))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return struct.pack("!H", 65535-total)

class GatewayServer(http.server.HTTPServer):
    configs = 0
    address = "192.0.2.5"
    address6 = "2001:db8::5"

    def get_request(self):
        sock, addr = super().get_request()
        if stall and self.configs == 3 and "tls-stall" not in events:
            events.append("tls-stall")
            with sock:
                sock.settimeout(26)
                while sock.recv(4096):
                    pass
            raise ConnectionAbortedError()
        return self.context.wrap_socket(sock, server_side=True), addr


class Portal(http.server.BaseHTTPRequestHandler):
    def send_packet(self, hdr, pkt, payload):
        ip = bytearray(pkt[:2] + struct.pack("!H", len(payload)+20) + pkt[4:10] + bytes(2) + pkt[16:20] + pkt[12:16])
        ip[10:12] = checksum(ip)
        self.wfile.write(hdr[:6] + ip[2:4] + hdr[8:] + ip + payload)

    def dns_tcp(self, hdr, pkt):
        # One short DNS message on the local mock gateway, after UDP truncation.
        seq, ack = struct.unpack("!II", pkt[24:32])
        data = pkt[20+(pkt[32] >> 4)*4:]
        flags = pkt[33]
        payload = b""
        if flags & 2:
            self.tcp_query = bytearray()
            seq, ack, reply_flags = seq+1, 500, 0x12
        elif data:
            seq += len(data)
            self.tcp_query.extend(data)
            reply_flags = 0x10
            if len(self.tcp_query) >= 2 and len(self.tcp_query) == 2 + int.from_bytes(self.tcp_query[:2], "big"):
                events.append("tcp-answer")
                q = self.tcp_query[2:]
                assert q[12:31] == b"\x05large\x07example\x03org\0"
                answer = (q[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0) + q[12:35]
                          + struct.pack("!HHHIH4B", 0xc00c, 1, 1, 120, 4, 10, 0, 0, 43))
                payload = struct.pack("!H", len(answer)) + answer
                reply_flags = 0x19
        else:
            return
        tcp = bytearray(pkt[22:24] + pkt[20:22] + struct.pack("!IIHHHH", ack, seq & 0xffffffff,
                        0x5000 | reply_flags, 8192, 0, 0) + payload)
        tcp[16:18] = checksum(pkt[16:20] + pkt[12:16] + struct.pack("!HH", 6, len(tcp)) + tcp)
        self.send_packet(hdr, pkt, tcp)

    def do_GET(self):
        assert self.path.startswith("/ssl-tunnel-connect.sslvpn?")
        if esp_handoff:
            events.append(f"tunnel-{self.server.configs}")
        if stall and self.server.configs == 4:
            events.append("stall")
            self.connection.settimeout(26)
            self.rfile.read(1)
            return
        self.wfile.write(b"START_TUNNEL")
        waiting = None
        if not routes:
            return
        self.connection.settimeout(10)
        while True:
            hdr = self.rfile.read(16)
            if not hdr:
                break
            pkt = self.rfile.read(int.from_bytes(hdr[6:8], "big"))
            if len(pkt) < 28 or pkt[0] != 0x45 or pkt[9] not in (6, 17):
                continue
            if renumber and pkt[12:16] != bytes(map(int, self.server.address.split("."))):
                events.append("old-source-address")
                break
            if pkt[16:20] == bytes([203, 0, 113, 25]) and pkt[28:] == bytes([42]):
                events.append("routed")
                # Let the client disconnect. Closing here triggers another recovery.
                if esp_handoff:
                    continue
                break
            if pkt[22:24] != bytes([0, 53]):
                continue
            if pkt[16:20] != bytes([192, 0, 2, 53]):
                events.append("unexpected-resolver")
                continue
            if pkt[9] == 6:
                self.dns_tcp(hdr, pkt)
                continue
            address = [203, 0, 113, 25]
            racing = pkt[40:62] == b"\x08fallback\x07example\x03org\0"
            if racing:
                events.append("fallback")
                question_end = 66
            elif pkt[40:59] == b"\x05large\x07example\x03org\0":
                events.append("truncated")
                address = None
                question_end = 63
            elif pkt[40:53] == b"\x07example\x03com\0":
                events.append("public-query")
                question_end = 57
            elif pkt[40:57] == b"\x03gpu\x07example\x03org\0":
                events.append("dns")
                question_end = 61
            else:
                continue
            answer = (pkt[28:30] + struct.pack("!5H", 0x8180 if address else 0x8380,
                      1, int(bool(address)), 0, 0) + pkt[40:question_end])
            if address:
                answer += struct.pack("!HHHIH4B", 0xc00c, 1, 1, 120, 4, *address)
            udp = pkt[22:24] + pkt[20:22] + struct.pack("!HH", len(answer)+8, 0) + answer
            if racing and waiting is None:
                waiting = (hdr, pkt, udp)
                continue
            self.send_packet(hdr, pkt, udp)
            if racing:
                self.send_packet(*waiting)
                waiting = None

    def do_POST(self):
        form = urllib.parse.parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode())
        path = self.path.split("?")[0]
        if path == "/unexpected":
            events.append("unsafe-redirect")
            self.send_error(400)
            return
        if path == "/ssl-vpn/prelogin.esp" and events and events[-1] in ("redirect-ticket", "redirect-denied"):
            events.append("redirect-denied")
            self.send_response(302)
            self.send_header("Location", "https://localhost:18443/unexpected")
            self.end_headers()
            return
        if path in ("/global-protect/prelogin.esp", "/ssl-vpn/prelogin.esp"):
            assert form["host-id"] == ["test-profile"]
            assert form["default-browser"] == ["4"]
            post = events.count("prelogin") == 1
            events.append("prelogin" if path.startswith("/global") else "gateway-prelogin")
            method, payload = ("POST", b"<form></form>") if post else ("REDIRECT", b"https://example.invalid/sign-in")
            data = base64.b64encode(payload).decode()
            body = f"<prelogin-response><region>US</region><saml-auth-method>{method}</saml-auth-method><saml-request>{data}</saml-request></prelogin-response>"
        elif path == "/global-protect/getconfig.esp":
            if "outage" in events:
                events.append("redirect-ticket")
            elif events.count("gateway") == 5:
                assert form["portal-userauthcookie"] == ["gateway-ticket"] and "token" not in form
                events.append("cached-discovery")
            else:
                field = ["prelogin-cookie", "portal-userauthcookie", "token", "prelogin-cookie", "token"][events.count("gateway")]
                assert form[field] == ["abc+/="] and form["user"] == ["alice"] and "passwd" not in form
                events.append(field)
            body = ('<policy><portal-name>test</portal-name><portal-userauthcookie>gateway-ticket</portal-userauthcookie>'
                    '<gateways><external><list><entry name="127.0.0.1:18443"><description>Mock</description>'
                    '</entry></list></external></gateways></policy>')
            if "gateway" not in events:
                # The first SAML round must select a non-default gateway in the UI.
                body = body.replace('<list>', '<list><entry name="127.0.0.1:1">'
                                    '<description>Unused</description><priority-rule>'
                                    '<entry name="Any"><priority>1</priority></entry>'
                                    '</priority-rule></entry>')
            if events.count("gateway") == 4:
                body = body.replace("gateway-ticket", "empty")
        elif path == "/ssl-vpn/logout.esp":
            if stall:
                events.append("logout")
                self.connection.settimeout(8)
                self.rfile.read(1)
                return
            body = "<response><status>success</status></response>"
        elif path == "/ssl-vpn/login.esp" and form.get("portal-userauthcookie") == ["challenge"]:
            events.append("challenge")
            body = "<challenge><inputstr>step</inputstr><respmsg>MFA required</respmsg></challenge>"
        elif path == "/ssl-vpn/login.esp":
            assert events[-1] == "gateway-prelogin"
            assert form["host-id"] == ["test-profile"]
            if events.count("gateway") == 3 and "rejected" not in events:
                assert form["portal-userauthcookie"] == ["gateway-ticket"]
                events.append("rejected")
                self.send_error(512)
                return
            if form.get("portal-userauthcookie") == ["outage"]:
                events.append("outage")
                self.send_error(503)
                return
            if form.get("portal-userauthcookie") == ["stale"]:
                events.append("expired")
                self.send_error(512)
                return
            if 3 <= events.count("gateway") < 5:
                assert form["portal-userauthcookie"] == ["fresh-ticket"]
                assert form["user"] == ["gateway-alice"]
            else:
                assert form["portal-userauthcookie"] == ["gateway-ticket"]
            assert ["abc+/="] not in form.values()
            events.append("gateway" if events.count("gateway") < 5 else "resumed")
            args = ["", "fixture", "persistent", "portal", "alice", "auth", "vsys1", "domain",
                    "", "", "", "", "tunnel", "-1", "4100"]
            body = "<jnlp><application-desc>" + "".join(f"<argument>{x}</argument>" for x in args) + "</application-desc></jnlp>"
        elif path == "/ssl-vpn/getconfig.esp":
            self.server.configs += 1
            if stall and self.server.configs in (2, 3):
                self.send_response(200)
                if self.server.configs == 2:
                    events.append("short-length")
                    self.send_header("Content-Length", "64")
                    self.end_headers()
                else:
                    events.append("short-chunk")
                    self.send_header("Transfer-Encoding", "chunked")
                    self.end_headers()
                    self.wfile.write(b"40\r\n")
                self.wfile.write(b"<response>")
                self.close_connection = True
                return
            if renumber and self.server.configs > 1:
                assert form["preferred-ip"] == [self.server.address]
                self.server.address = "192.0.2.6"
                if virtual_dns:
                    self.server.address6 = "2001:db8::6"
            if esp_handoff:
                events.append(f"config-{self.server.configs}")
            body = (f"<response><ip-address>{self.server.address}</ip-address><gw-address>127.0.0.1</gw-address>"
                    f"<ip-address-v6>{self.server.address6}</ip-address-v6>"
                    f"{'<mtu>0</mtu>' if mtu_handoff else ''}"
                    f"{mock_ipsec() if esp_handoff else ''}"
                    "<dns><member>192.0.2.53</member></dns>"
                    "<unknown-field>private-marker</unknown-field>"
                    "<exclude-split-tunneling-domain><member>*.skip.example.org</member>"
                    "<member>port.example.org:443</member></exclude-split-tunneling-domain>"
                    "<ssl-tunnel-url>/ssl-tunnel-connect.sslvpn</ssl-tunnel-url></response>")
        elif path == "/ssl-vpn/hipreportcheck.esp":
            if reject_rebind and self.server.configs > 1:
                events.append("unexpected-hip")
            self.server.checksum = form["md5"][0]
            body = "<response><hip-report-needed>yes</hip-report-needed></response>"
        elif path == "/ssl-vpn/hipreport.esp":
            report = ET.fromstring(form["report"][0])
            assert report.findtext("md5-sum") == self.server.checksum
            assert report.findtext("ip-address") == self.server.address
            assert report.findtext("host-id") == "test-profile"
            assert report.findtext("user-name") == "alice"
            assert report.findtext("domain") == "domain"
            assert report.findtext("categories/entry/os").startswith("Android ")
            assert "fixture" not in form["report"][0]
            body = "<response><status>success</status></response>"
        else:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/xml")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body.encode())

with tempfile.TemporaryDirectory() as tmp, GatewayServer(("127.0.0.1", 0), Portal) as server:
    key, cert = tmp + "/key", tmp + "/cert"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=localhost", "-keyout", key, "-out", cert], check=True, stderr=subprocess.DEVNULL)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    server.context = context
    threading.Thread(target=server.serve_forever, daemon=True).start()
    subprocess.run(adb + ["reverse", "--no-rebind", "tcp:18443", f"tcp:{server.server_port}"], check=True)
    try:
        tunnel_test = "net.openconnect_vpn.android.core.TunnelTest"
        extra = ["-e", "routes", "true", "-e", "class", tunnel_test] if routes else ["-e", "notClass", tunnel_test]
        if virtual_dns:
            extra += ["-e", "virtualDns", "true"]
        if split_dns:
            extra += ["-e", "splitDns", "true"]
        if stall:
            extra += ["-e", "stall", "true"]
        if reject_rebind:
            extra += ["-e", "rejectRebind", "true"]
        if renumber:
            extra += ["-e", "renumber", "true"]
        if handoff:
            extra += ["-e", "handoff", "true"]
        if esp_handoff:
            extra += ["-e", "espHandoff", "true"]
        if small_mtu:
            extra += ["-e", "smallMtu", "true"]
        if mdns:
            extra += ["-e", "mdns", "true"]
        result = subprocess.check_output(adb + ["shell", "am", "instrument", "-w", *extra,
            "net.openconnect_vpn.android.gpsaml.test/androidx.test.runner.AndroidJUnitRunner"],
            text=True, timeout=95 if stall else 70)
        print(result)
        if reject_rebind:
            assert "OK (1 test)" in result and events == ["gateway-prelogin", "gateway"], events
            sys.exit(0)
        if routes:
            outside = [] if split_dns else ["public-query"]
            if virtual_dns:
                outside = ["fallback", "fallback"] + outside
            tcp = ["truncated", "tcp-answer"] if virtual_dns else []
            recovery = ["short-length", "short-chunk", "tls-stall", "stall"] if stall else []
            if esp_handoff:
                recovery = ["config-1", "config-2", "tunnel-2"]
            expected = ["gateway-prelogin", "gateway", *recovery, *tcp, *outside, "dns", *outside, "routed"]
            if stall:
                expected.append("logout")
            assert "OK (1 test)" in result and events == expected, events
            sys.exit(0)
        expected = []
        for i, field in enumerate(["prelogin-cookie", "portal-userauthcookie", "token", "prelogin-cookie", "token"]):
            expected.extend(["prelogin", field, "gateway-prelogin"])
            if i == 3:
                expected.extend(["rejected", "gateway-prelogin"])
            expected.append("gateway")
        assert "OK (" in result and events == expected + [
            "prelogin", "gateway-prelogin", "resumed", "prelogin", "cached-discovery",
            "gateway-prelogin", "resumed", "gateway-prelogin", "expired", "gateway-prelogin", "outage",
            "gateway-prelogin", "challenge", "prelogin", "redirect-ticket", "redirect-denied",
            "redirect-denied"], events
    finally:
        subprocess.run(adb + ["reverse", "--remove", "tcp:18443"], check=True)

# Start a second process to load the synthetic credential saved by GpRestartTest.
subprocess.run(adb + ["shell", "am", "force-stop", "net.openconnect_vpn.android.gpsaml"], check=True)
restart = subprocess.check_output(adb + ["shell", "am", "instrument", "-w", "-e", "phase", "read",
    "-e", "class", "net.openconnect_vpn.android.core.GpRestartTest",
    "net.openconnect_vpn.android.gpsaml.test/androidx.test.runner.AndroidJUnitRunner"], text=True, timeout=30)
print(restart)
assert "OK (1 test)" in restart

"""Run after installing the debug and debugAndroidTest APKs on a dedicated emulator."""
import xml.etree.ElementTree as ET
import struct, sys
import base64, http.server, os, ssl, subprocess, tempfile, threading, urllib.parse

serial = os.environ["ANDROID_SERIAL"]
if not serial.startswith("emulator-"):
    raise SystemExit("Select a test emulator with ANDROID_SERIAL")
adb = ["adb", "-s", serial]
events = []
split_dns = "--split-dns" in sys.argv
routes = "--routes" in sys.argv or split_dns

class Portal(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        assert self.path.startswith("/ssl-tunnel-connect.sslvpn?")
        self.wfile.write(b"START_TUNNEL")
        if not routes:
            return
        self.connection.settimeout(10)
        while True:
            hdr = self.rfile.read(16)
            if not hdr:
                break
            pkt = self.rfile.read(int.from_bytes(hdr[6:8], "big"))
            if len(pkt) < 28 or pkt[0] != 0x45 or pkt[9] != 17:
                continue
            if pkt[16:20] == bytes([203, 0, 113, 25]) and pkt[28:] == bytes([42]):
                events.append("routed")
                break
            if pkt[22:24] != bytes([0, 53]):
                continue
            if pkt[40:53] == b"\x07example\x03com\0":
                events.append("public-query")
                question_end = 57
            elif pkt[40:57] == b"\x03gpu\x07example\x03org\0":
                events.append("dns")
                question_end = 61
            else:
                continue
            answer = (pkt[28:30] + struct.pack("!5H", 0x8180, 1, 1, 0, 0) + pkt[40:question_end]
                      + struct.pack("!HHHIH4B", 0xc00c, 1, 1, 120, 4, 203, 0, 113, 25))
            udp = pkt[22:24] + pkt[20:22] + struct.pack("!HH", len(answer)+8, 0) + answer
            ip = bytearray(pkt[:2] + struct.pack("!H", len(udp)+20) + pkt[4:10] + bytes(2) + pkt[16:20] + pkt[12:16])
            total = sum(struct.unpack("!10H", ip))
            while total >> 16:
                total = (total & 65535) + (total >> 16)
            ip[10:12] = struct.pack("!H", 65535-total)
            self.wfile.write(hdr[:6] + struct.pack("!H", len(udp)+20) + hdr[8:] + ip + udp)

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
            body = f"<prelogin-response><saml-auth-method>{method}</saml-auth-method><saml-request>{data}</saml-request></prelogin-response>"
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
            if events.count("gateway") == 4:
                body = body.replace("gateway-ticket", "empty")
        elif path == "/ssl-vpn/logout.esp":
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
            body = ("<response><ip-address>192.0.2.5</ip-address><gw-address>127.0.0.1</gw-address>"
                    "<unknown-field>private-marker</unknown-field>"
                    "<exclude-split-tunneling-domain><member>*.skip.example.org</member>"
                    "<member>port.example.org:443</member></exclude-split-tunneling-domain>"
                    "<ssl-tunnel-url>/ssl-tunnel-connect.sslvpn</ssl-tunnel-url></response>")
        elif path == "/ssl-vpn/hipreportcheck.esp":
            self.server.checksum = form["md5"][0]
            body = "<response><hip-report-needed>yes</hip-report-needed></response>"
        elif path == "/ssl-vpn/hipreport.esp":
            report = ET.fromstring(form["report"][0])
            assert report.findtext("md5-sum") == self.server.checksum
            assert report.findtext("ip-address") == "192.0.2.5"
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

with tempfile.TemporaryDirectory() as tmp, http.server.HTTPServer(("127.0.0.1", 0), Portal) as server:
    key, cert = tmp + "/key", tmp + "/cert"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=localhost", "-keyout", key, "-out", cert], check=True, stderr=subprocess.DEVNULL)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    subprocess.run(adb + ["reverse", "--no-rebind", "tcp:18443", f"tcp:{server.server_port}"], check=True)
    try:
        tunnel_test = "net.openconnect_vpn.android.core.TunnelTest"
        extra = ["-e", "routes", "true", "-e", "class", tunnel_test] if routes else ["-e", "notClass", tunnel_test]
        if split_dns:
            extra += ["-e", "splitDns", "true"]
        result = subprocess.check_output(adb + ["shell", "am", "instrument", "-w", *extra,
            "net.openconnect_vpn.android.gpsaml.test/androidx.test.runner.AndroidJUnitRunner"],
            text=True, timeout=70)
        print(result)
        if routes:
            outside = [] if split_dns else ["public-query"]
            expected = ["gateway-prelogin", "gateway", *outside, "dns", *outside, "routed"]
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

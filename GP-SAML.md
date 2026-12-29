# OpenConnect SAML for Android 17

Local development fork of ics-openconnect 38925d3 on branch `gp-saml`.
The app uses package `net.openconnect_vpn.android.gpsaml` so it can coexist
with upstream. For installation, use the signed APK from [GitHub Releases](https://github.com/O123O/ics-openconnect/releases).

## Connect

1. Add a profile with the portal hostname, such as `vpn.example.org`.
2. Edit the profile and set **VPN Protocol** to **Palo Alto Networks GlobalProtect**.
3. Open **Per-app VPN** and choose **All apps**, **Only selected apps** or
   **All except selected apps**. Search launcher apps by name or package.
   Save and reconnect. This selection determines which apps receive the
   profile's VPN routes. The gateway and split-tunnel settings determine
   which destinations those routes cover.
4. Connect and approve Android's VPN prompt. Complete sign-in in your browser.
   Choose **OpenConnect SAML** when Android asks which app should open the
   callback. Verify both the server and account before confirming. Select a
   gateway if prompted.

The picker retains selections when switching modes. If a filtered profile
has no selected packages installed and enabled, connection stops before
sign-in. Missing packages stay in the list for review. The picker only
enumerates launcher apps visible to this Android user. Android VPN lockdown
can prevent excluded apps from reaching the network.

## Destination rules

On Android 13 or newer, enable **Route selected destinations** in the
profile. Set **VPN domains** to `example.org, *.example.org` to include the
root domain and all subdomains. A wildcard alone excludes the root.
Use **Additional VPN IPs and subnets** for individual IPs or network prefixes,
for example `192.0.2.25, 198.51.100.0/24`. Reconnect to apply the settings.
The default is off. No company domains are preconfigured.

This mode overrides the profile's split tunnel mode. It applies within
the per-app selection. The VPN carries the following destinations.

- VPN DNS servers and all DNS queries the system sends to them
- `10.0.0.0/8` and gateway-advertised private prefixes inside
  `172.16.0.0/12`, `192.168.0.0/16` and `fc00::/7`
- Additional IPs, networks and addresses learned from matching DNS replies

Other IPv4 traffic uses the underlying network, subject to Android lockdown.
IPv6 requires IPv6 on the VPN. This mode requires a VPN IPv4 address and DNS.
Only use this mode when the VPN administrator permits split tunneling.

The client matches outgoing UDP DNS queries to replies from the configured
VPN resolvers, follows CNAMEs and adds A or AAAA routes before delivering
the answer. It replaces the Android TUN interface when routes change while
keeping the authenticated GlobalProtect connection. Applications can see
network changes. Learned addresses expire according to TTL (1 second to
24 hours), checked about every 15 seconds while the tunnel runs. At 512
active learned addresses the app drops replies that would exceed the limit
and displays a warning. Learned routes are never written to disk.

This is best-effort IP routing. All sites sharing a learned IP use its route.
Cached answers, direct IP connections, encrypted DNS, TCP DNS, fragmented
packets and other resolvers can bypass matching. Use explicit prefixes for
destinations that must always use the VPN.

## Authentication boundaries

The native patch applies to the build copies of the pinned OpenConnect
submodule. It calls the Android login callback on the VPN thread for
GlobalProtect SSO forms. HTTPS redirects open directly. POST forms use an
unguessable, one-use loopback URL. The pending request expires after ten minutes.
The callback accepts a successful base64 SAML response or a CAS result.
A manual fallback accepts a username and a one-time prelogin cookie,
portal user cookie or CAS token. Never enter a password into that dialog.

A custom URI scheme cannot authenticate its sender. Other apps can register
the same scheme, and Android or browser diagnostics may contain callback URLs.
Treat diagnostic logs as sensitive. Do not approve an unexpected callback.
The app cannot read private response headers from an external browser.
A portal that only returns headers, requires a managed client or enforces
device posture may require additional support. Live enterprise sign-in, MFA,
gateway policy, and traffic through a real VPN require separate validation.

## Build

Use JDK 17, Apache Ant, GNU patch, the upstream Linux build prerequisites,
Android platform 37.0, build tools 37.0.0 and NDK r27c. Set ANDROID_HOME and
JAVA_HOME before running the following commands.

```sh
git submodule update --init --recursive
make -C external -j8 ARCH_LIST="arm64 x86_64" NDK="$ANDROID_HOME/ndk/27.2.12479018"
./gradlew assembleDebug assembleDebugAndroidTest assembleRelease
```

The native build applies `external/gp-saml.patch` automatically. Gradle
alone does not build the shared libraries. Debug output is in
`app/build/outputs/apk/debug/`. Without a local signing configuration,
`app/build/outputs/apk/release/app-release-unsigned.apk` must be signed
with your own key. Keep private keys and credentials outside the repository.

## Test on a dedicated Android 17 emulator

Use an English AOSP image with Calendar, Settings and a browser. Replace
the serial below with the dedicated emulator's serial. The fixture requires
Python 3, OpenSSL and adb. It binds only to loopback and removes its adb
reverse mapping when it finishes.

```sh
export ANDROID_SERIAL=emulator-5582
adb install -r app/build/outputs/apk/debug/app-debug.apk
adb install -r app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk
python3 misc/test-saml.py
```

The suite checks profile editing, Android VPN builder lists, missing packages,
callback parsing, POST delivery, confirmation UI and mock TLS portal/gateway
requests. Run the additional local tunnel test on a dedicated emulator with
no active VPN and the default VPN permission. This temporarily authorizes the
test app to establish a VPN for its own UID. It sends a DNS query through a
mock GP gateway, receives an answer through a replacement TUN and sends
a packet to the newly routed address.

```sh
(
    set -e
    export ANDROID_SERIAL=emulator-5582
    trap 'adb shell appops set net.openconnect_vpn.android.gpsaml ACTIVATE_VPN default' EXIT
    adb shell appops set net.openconnect_vpn.android.gpsaml ACTIVATE_VPN allow
    python3 misc/test-saml.py --routes
)
```

By default the UI test
intercepts the outbound browser intent and supplies a synthetic callback.
To exercise the external browser separately, run the following command.

```sh
adb shell am instrument -w -e realBrowser true \
  -e class net.openconnect_vpn.android.core.SamlTest#browserRoundTrip \
  net.openconnect_vpn.android.gpsaml.test/androidx.test.runner.AndroidJUnitRunner
```

On local API 37.0 and 37.2 images the browser displayed the fixture and
confirmation completed, then Android's system_server crashed in
TaskSnapshotPersister with a hasReadColorBufferDma assertion. The external
browser run is therefore inconclusive as a stability test.

## Gateway handoff and Android host information

After portal SSO the client contacts the selected external gateway's prelogin
endpoint before presenting a portal ticket. This follows the sequence in
[gpclient's gateway login](https://github.com/yuezk/GlobalProtect-openconnect/blob/2db31ede491b1866b51fb01e57b4f4930d1b9941/apps/gpclient/src/connect/gateway.rs#L242-L300).
If the portal provides no ticket or the gateway rejects it with HTTP 512, the
client requests separate gateway authentication. The log identifies those
two cases without printing the credential. Rejected SAML results end the
attempt to avoid reusing a one-time URL.

The default Android HIP report is generated in-process when requested. It
uses the profile UUID as a profile-specific host identifier and includes
Android release, hostname, VPN username, domain, assigned tunnel addresses,
time and the protocol checksum. It makes no claims about managed-device
status, antivirus or other compliance checks. A custom CSD wrapper overrides
this default. The mock gateway tests require the report and verify tunnel
startup with synthetic data.

## Remember sign-in

In a GlobalProtect profile, **Remember sign-in** defaults to 12 hours.
Choose 1, 4, 8, 12 or 24 hours. The limit starts with the initial successful
connection and never slides on reconnect. The server can reject a ticket
earlier. If the portal does not supply a reusable ticket, normal sign-in
is still required. Signing in on an earlier build does not populate this cache.

**Reuse last gateway** uses the saved gateway on reconnect. Turn it off to
request the gateway list from the portal using the saved ticket. If the ticket
is rejected the app starts a new sign-in. **Automatic reconnect** enables the
five-minute retry window for transient errors, including time offline.
Turning it off still permits scheduled rekey and intentional screen resume. Manual disconnect never initiates a new login.
**Clear saved sign-in** removes the local ticket and key without revoking
server sessions or signing you out of your web browser.

The encrypted record contains the portal credentials, username, expiry and
optional gateway. The file is in the app's no-backup directory. AES-GCM uses
a per-profile Android Keystore key and authenticates the profile, portal,
reported OS and cache generation. Passwords, MFA codes, SAML assertions
and live tunnel cookies are excluded. The development build is debuggable.
Use a separately signed non-debuggable build for production deployment.

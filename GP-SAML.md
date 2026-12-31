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

- VPN DNS servers, subject to the **Split DNS** setting below
- `10.0.0.0/8` and gateway-advertised private prefixes inside
  `172.16.0.0/12`, `192.168.0.0/16` and `fc00::/7`
- Additional IPs, networks and addresses learned from matching DNS replies

Other IPv4 traffic uses the underlying network, subject to Android lockdown.
IPv6 requires IPv6 on the VPN. This mode requires a VPN IPv4 address and DNS.
Only use this mode when the VPN administrator permits split tunneling.

The client matches outgoing UDP DNS queries to replies from the configured
VPN resolvers, follows CNAMEs and adds A or AAAA routes before delivering
the answer. If a VPN alias expires while its address lookup is in flight,
the app drops the late answer. With Split DNS enabled, the app also suppresses
phone DNS retries for an expired alias until 30 seconds after the last VPN
query for that alias. A fresh CNAME can renew the alias sooner. This privacy
window does not extend IP route lifetimes.

The app replaces the Android TUN interface when routes change while
keeping the authenticated GlobalProtect connection. Applications can see
network changes. Learned addresses expire according to TTL (1 second to
24 hours). The client groups removals into 15-second intervals and schedules
the next check only while learned routes exist. At 512
active learned addresses the app drops replies that would exceed the limit
and displays a warning. Learned routes are never written to disk.

This is best-effort IP routing. All sites sharing a learned IP use its route.
Cached answers, direct IP connections, encrypted DNS, TCP DNS, fragmented
packets and other resolvers can bypass matching. Use explicit prefixes for
destinations that must always use the VPN.

### Gateway domain exclusions

Enable **Respect gateway domain exclusions** under **Destination rules** and
reconnect to let the gateway exclude names from dynamic VPN routing. It is
off by default. The app reads up to 512 members of the GlobalProtect
`exclude-split-tunneling-domain` list. Exact names and leading wildcards
such as `*.example.org` can optionally end in `:*`. Android routes by IP,
so entries for specific ports such as `:443` are skipped. The connection
log reports a count for unsupported entries.

An excluded name or CNAME target does not add a VPN route. The DNS choice
still follows **Split DNS** below. Fixed routes, VPN DNS addresses and
IPs already routed for another matching name stay on the VPN. When exclusions
change on reconnect, existing dynamic IP routes remain until their DNS
TTL expires to protect cached addresses. New answers follow the new policy.

### Split DNS

Enable **Destination rules → Route selected destinations → Split DNS** and
reconnect. This switch is per profile and defaults to off, preserving VPN DNS
for all system lookups from apps using the VPN.

With the switch on, matching domains and aliases learned from their DNS
answers use the VPN resolver. The app installs a gateway search suffix
only if a wildcard covers all names beneath that suffix. For example, add
`*.example.org` to allow automatic expansion of short names under
`example.org`. Other standard UDP DNS questions addressed to
the configured VPN resolvers use Android’s resolver on the current non-VPN
network. Failures on that path are not retried through the VPN. The app does
not save query names to disk. The phone network's DNS provider can see
unmatched names. Include all internal names in **VPN domains**, including the
root domain if needed. With an empty domain list every eligible query goes to
phone DNS. IP rules alone cannot match a name before its address is known.

This setting affects ordinary unfragmented UDP DNS on port 53. It cannot
split TCP DNS, encrypted DNS, custom resolvers or cached answers. A DNS
response too large for the tunnel, or a truncated response from the phone
resolver, returns a lookup error. Existing IP routes and app selection still
apply regardless of which resolver answered.

### Wi-Fi mDNS for .local

Use this option on trusted Wi-Fi to find LAN devices such as `printer.local`.
Enable **Split DNS**, then **Wi-Fi mDNS for .local** in the profile. Grant
local network access when Android 17 prompts you and reconnect. The option
defaults to off. Leave LAN names out of **VPN domains**. Explicit VPN names,
wildcards and aliases learned from VPN DNS still take priority.

For other `.local` names, the app asks the current Wi-Fi network for IPv4
and IPv6 addresses. Nearby devices can see these multicast questions and
can supply answers. The app accepts only addresses on the Wi-Fi link and
omits IPv6 link-local addresses, which require an interface scope. It sends
up to three attempts per lookup, with no idle polling or multicast lock.
Without Wi-Fi or permission the lookup fails locally. The app does not
retry that question through regular DNS. Existing IP routes still apply.

If Wi-Fi drops multicast traffic, enter a **Fixed .local addresses** entry
such as `printer.local=192.168.1.50` and reconnect. Use one exact name and
one private IPv4 address per line, up to 64 entries. Reserve the address
on the router to keep it stable. An entry skips multicast, returns only
IPv4 and works only when the address is on the current Wi-Fi subnet. Other
Wi-Fi networks can use the same subnet, so keep device authentication enabled.

### Virtual DNS

Enable **Virtual DNS** under **Destination rules → Route selected destinations**
and reconnect. It defaults to off per profile. Android sees one local address
per VPN resolver so it can still retry another server. The app translates
these addresses inside the tunnel. It adds no polling, background probes
or DNS answer cache.

Some phones race a public DNS request to 8.8.8.8 against a slow VPN lookup.
Virtual DNS routes that IP through the VPN and intercepts ordinary DNS
requests to it. If the gateway already supplies 8.8.8.8, the app treats it
as a regular VPN resolver. Traffic to other public IPs still follows your
destination rules.

- Leave **Block fallback DNS to 8.8.8.8** off to redirect fallback requests.
  With **Split DNS** on, matching UDP questions use VPN DNS and other UDP
  questions use phone DNS. With it off, all these questions use VPN DNS.
- Fallback requests that need a VPN resolver use the first IPv4 resolver.
  If none is available, the app drops requests to 8.8.8.8.
- TCP on port 53 goes to VPN DNS, including retries after truncated VPN
  responses. TCP answers cannot add dynamic IP routes. Use explicit subnets
  for destinations that must always use the VPN.

This feature handles unfragmented DNS on port 53 with standard IP headers.
It does not intercept encrypted DNS or other fallback addresses. **DNS
activity** shows counts of redirected or blocked fallback packets.

### Block fallback DNS to 8.8.8.8

Some phones query 8.8.8.8 when the configured resolvers take too long.
A public answer can arrive first and leave an internal name cached with no
address. Enable **Block fallback DNS to 8.8.8.8** under **Destination rules**
and reconnect if this happens. The switch is off by default.

For apps using the VPN, this routes all traffic to 8.8.8.8 through the tunnel
and silently drops ordinary unfragmented UDP DNS packets to that address.
The original VPN lookup can still complete. **DNS activity** shows how many
packets were dropped. If the VPN supplies 8.8.8.8 as a DNS server, it remains
usable. With **Virtual DNS** enabled, blocking takes priority over redirecting
and also covers TCP port 53. This option does not block other public resolvers
or encrypted DNS. It adds no probes or timers.

## Investigate a DNS failure

With destination rules enabled, open **Log → ⋮ → DNS activity** immediately
after the failure, before disconnecting. Reopen the view to refresh it.
The latest 128 observations are kept in memory for the current connection.
**Clear log** also clears this history. Changing the tunnel DNS list or its
order resets the numbering and history.

**VPN 1** is the first configured tunnel resolver. **Phone** indicates
split DNS on the underlying network. The view covers observed UDP A and AAAA
requests to VPN DNS, other standard UDP query types when Virtual DNS is
enabled, and questions sent to phone DNS. It omits queried names, learned addresses
and app identities. No additional requests or timers are used.

**NXDOMAIN** means the resolver reported a missing name. **NOERROR (0 answers)**
means the answer section was empty. **LOCAL SERVFAIL** indicates a locally
generated error on the phone DNS path. **NO REPLY OBSERVED** includes pending
requests. An observed VPN reply alone cannot confirm delivery to an app.
Cache hits and encrypted DNS can leave no entry.

## Battery and idle connections

Enable **GlobalProtect session → Battery-saving heartbeat** and reconnect
to change the idle probe interval from 10 to 30 seconds for ESP and HTTPS.
A valid positive **Override DPD timeout** takes priority. Blank or invalid
values leave the selected heartbeat in effect. With the 30-second setting,
detecting an idle dead peer can take about 75 seconds. Recovery then probes
ESP and can refresh the gateway configuration as described below. If idle connections drop or
ESP frequently falls back to HTTPS, turn the switch off and reconnect.

The Status and Log screens request traffic statistics only while visible
and connected. The separate DNS keepalive uses a resolver installed in the
VPN tunnel. The app skips this alarm when the client is outside the per-app
VPN, when DNS uses the uplink, or when Split DNS would send the probe to
phone DNS. Network loss cancels the alarm. The app updates the resolver
and interval after reconnect. Gateways can still disconnect idle sessions.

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

The native build applies `external/gp-saml.patch` automatically. Rebuild the
native libraries whenever the patch changes, including the gateway handoff update. Gradle
alone does not build the shared libraries. Debug output is in
`app/build/outputs/apk/debug/`. Without a local signing configuration,
`app/build/outputs/apk/release/app-release-unsigned.apk` must be signed
with your own key. Keep private keys and credentials outside the repository.

With the OpenConnect submodule checked out, run the native recovery tests
on Linux with Python 3, GNU patch and a C compiler. These use simulated
clocks and sockets to check ESP recovery, configuration refresh after a
handoff or dead peer, interrupted HIP checks, IPv4/IPv6
gateway changes, port preservation and deadlines under continuous DNS traffic.

```sh
python3 misc/test-esp-recovery.py
python3 misc/test-gp-handoff.py
```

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
requests. The first mock login selects a non-default location in the Android
gateway picker and checks that the client connects to that gateway.
Run the additional local tunnel test on a dedicated emulator with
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
    python3 misc/test-saml.py --virtual-dns
    # Requires working network DNS for example.com on the emulator.
    python3 misc/test-saml.py --split-dns
    python3 misc/test-saml.py --virtual-dns --split-dns
)
```

On a dedicated Android 17 emulator with default Wi-Fi addressing, a fresh
debug install and no active VPN, exercise the local network permission
prompt, fixed addresses, multicast retries and unicast answers with both
resolver modes. The permission test first denies and then grants access.
The handoff tests simulate a stale IPv6 gateway, fill the outgoing VPN
queue with 80 packets, check a local hostname during retries and restore
the session over IPv4. They also require working network DNS for example.com.
The longer `--stall` test adds truncated HTTP bodies and a silent server at
the TLS handshake, tunnel startup and logout.
The `--renumber` tests change the assigned tunnel address on reconnect and
check that no traffic from the old address reaches the gateway. With Virtual
DNS enabled, the fixture changes both IPv4 and IPv6. The `--reject-rebind`
test checks that a failed tunnel replacement stops recovery before HIP.
The `--esp-handoff` test keeps the same gateway address and leaves ESP
probes unanswered. The gateway accepts HTTPS even with stale settings.
The test requires one fresh configuration, a new client address, a smaller
Android tunnel MTU, one restoration notification after both probe windows,
and working DNS and routed traffic over HTTPS. The `--mtu-handoff` test raises
the MTU without changing the client address. The `--small-mtu` test checks
HTTPS fallback when ESP cannot carry the minimum IPv6 packet size.

```sh
(
    set -e
    export ANDROID_SERIAL=emulator-5582
    pkg=net.openconnect_vpn.android.gpsaml
    trap 'adb shell appops set "$pkg" ACTIVATE_VPN default
          adb shell pm revoke "$pkg" android.permission.ACCESS_LOCAL_NETWORK' EXIT
    adb shell am instrument -w -e mdnsPrompt true \
        -e class net.openconnect_vpn.android.core.AppRoutingTest#editProfile \
        "$pkg.test/androidx.test.runner.AndroidJUnitRunner"
    adb shell appops set "$pkg" ACTIVATE_VPN allow
    python3 misc/test-saml.py --mdns
    python3 misc/test-saml.py --virtual-dns --mdns
    python3 misc/test-saml.py --handoff
    python3 misc/test-saml.py --virtual-dns --handoff
    python3 misc/test-saml.py --esp-handoff
    python3 misc/test-saml.py --virtual-dns --esp-handoff
    python3 misc/test-saml.py --mtu-handoff
    python3 misc/test-saml.py --small-mtu
    python3 misc/test-saml.py --virtual-dns --stall
    python3 misc/test-saml.py --renumber
    python3 misc/test-saml.py --virtual-dns --renumber
    python3 misc/test-saml.py --reject-rebind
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

When the portal presents a list of locations, select a gateway and press
**OK** to connect. Changing the selection leaves the dialog open. Cancel
and Back discard the choice. Credential batch mode does not submit this
picker. A saved sign-in that goes straight to the last gateway skips it.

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
five-minute retry window for transient errors. It includes awake time offline
and the first fallback from ESP to HTTPS. Deep sleep pauses the retry timer
without extending the saved ticket or the gateway session. On an unexpected
disconnect during automatic recovery, the profile screen shows a message
above Reconnect until the next connection attempt. Turning it off still permits scheduled
rekey and intentional screen resume. Manual disconnect never initiates a new login.
**Clear saved sign-in** removes the local ticket and key without revoking
server sessions or signing you out of your web browser.

On Android 12 and later, automatic reconnect listens for changes to the
underlying network. During recovery the app shows **Reconnecting**. When
switching networks, the app looks up the gateway on the new network and
follows Android's preferred address family, just as a fresh connection would.
It prefers the previous gateway address only within that family. If the
initial lookup returns no usable address, the app retries once after 350 ms
before falling back to the previous address. The gateway hostname, ports and
authenticated session are preserved. If the first address fails, the app tries alternate answers and
refreshes DNS at increasing intervals during recovery. There are no periodic
gateway lookups on a healthy tunnel.

When automatic reconnect resumes ESP after a pause or a dead peer, it
first tries the existing session for up to five seconds. If the gateway
doesn't answer, OpenConnect requests fresh configuration using the current
login. This prevents an HTTPS fallback from reusing an obsolete tunnel
address. If the gateway supplies new ESP keys, the app tries them for up
to five more seconds before falling back to HTTPS. This adds no periodic
probes during normal use.

With automatic reconnect enabled, the app recalculates the tunnel packet
size (MTU) when the gateway leaves it unspecified or sends zero. If ESP
resumes without a new configuration, the app checks the new UDP socket's
path MTU once. It rebuilds the Android VPN interface if the size changes,
even when the client address stays the same. If ESP cannot carry the
minimum packet size for the tunnel, OpenConnect uses HTTPS.

The gateway can also assign a new client IP during reconnect. The app
discards packets queued for the old address, reapplies the profile's app
selection, routes and DNS settings, and replaces the Android VPN interface
before traffic resumes. Existing TCP connections may need to reconnect
after the address changes. If Android refuses the replacement, the VPN stops.

During recovery, TCP connection attempts have an eight-second limit within
a 20-second deadline for the entire attempt, including TLS and tunnel setup.
Local DNS continues during these waits and retry delays. When the outgoing
queue fills, the app drops excess VPN traffic to keep reading DNS requests.
Wi-Fi mDNS requires an active Wi-Fi connection to the same LAN. The Quick
Settings tile can cancel recovery. On disconnect, the app allows up to four
seconds for the gateway logout request.

The encrypted record contains the portal credentials, username, expiry and
optional gateway. The file is in the app's no-backup directory. AES-GCM uses
a per-profile Android Keystore key and authenticates the profile, portal,
reported OS and cache generation. Passwords, MFA codes, SAML assertions
and live tunnel cookies are excluded. The development build is debuggable.
Use a separately signed non-debuggable build for production deployment.

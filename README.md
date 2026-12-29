# OpenConnect SAML for Android

A community fork of [OpenConnect for Android](https://gitlab.com/openconnect/ics-openconnect)
with browser-based GlobalProtect SAML sign-in. It targets Android 17 and ships
one signed APK for arm64-v8a and x86_64.

**[Download the signed APK](https://github.com/O123O/ics-openconnect/releases/latest)**
· [Configuration, build and test guide](GP-SAML.md)

## Getting started

1. Install the APK and add a profile with your portal hostname.
2. Choose **Palo Alto Networks GlobalProtect** as the VPN protocol.
3. Connect, complete browser sign-in and verify the server and account before approving the callback.

The package is `net.openconnect_vpn.android.gpsaml`. It can coexist with the
upstream app. A locally signed debug build of this fork uses a different key.
Record your settings before uninstalling it to switch to a release build.
Uninstalling removes local profiles and saved sessions.

## Routing and reconnect

- Select apps to include or exclude from the VPN.
- On Android 13 or newer, optionally route exact domains, wildcards, IPs and
  subnets alongside VPN DNS, `10.0.0.0/8` and advertised private networks.
  Enable **Split DNS** to use phone DNS for unmatched UDP queries.
  **Respect gateway domain exclusions** optionally skips dynamic routes
  for names excluded on all ports without changing DNS or fixed routes.
  Domain matching depends on visible VPN DNS replies. Encrypted DNS may
  bypass matching, and sites sharing an IP share a route.
- Remember a server-issued portal ticket for a fixed period, initially 12 hours.
  Clear it in the profile or disable the feature. Server policy may require
  earlier sign-in. Automatic reconnect retries for up to five minutes.
- **Battery-saving heartbeat** optionally checks idle GlobalProtect connections
  every 30 seconds. The default is 10 seconds for faster failure detection.

Use split tunneling only where permitted. Read the [authentication boundaries](GP-SAML.md#authentication-boundaries)
before use. Keep diagnostic logs, configuration files and login URLs private.

## Upstream and license

This is a VPN client for Android, based on the Linux build of
[OpenConnect](http://www.infradead.org/openconnect/).

Much of the Java code was derived from [OpenVPN for Android](https://play.google.com/store/apps/details?id=de.blinkt.openvpn&hl=en) by Arne Schwabe.

OpenConnect for Android is released under the GPLv2 license.  For more
information see the [COPYING](COPYING) and [doc/LICENSE.txt](misc/doc/LICENSE.txt)
files.

See the [upstream changelog](misc/doc/CHANGES.txt) for earlier versions.

package net.openconnect_vpn.android.core;

import android.net.Uri;
import android.util.Base64;

import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Short-lived GlobalProtect credentials. Never put these in preferences or logs. */
final class SamlResult {
    final String user, field, secret;

    SamlResult(String user, String field, String secret) {
        if (!valid(user, 320) || !valid(secret, 65536) ||
                !("prelogin-cookie".equals(field) || "portal-userauthcookie".equals(field)
                        || "token".equals(field))) throw new IllegalArgumentException();
        this.user = user;
        this.field = field;
        this.secret = secret;
    }

    private static boolean valid(String value, int max) {
        return value != null && !value.isEmpty() && value.length() <= max
                && !value.equals("empty") && !value.matches("(?s).*[\\p{Cntrl}\\p{Cf}\\s].*");
    }

    private static String tag(String html, String name) {
        Matcher m = Pattern.compile("<" + name + ">([^<]*)</" + name + ">").matcher(html);
        if (!m.find()) return null;
        String value = m.group(1).trim();
        if (m.find()) throw new IllegalArgumentException();
        return value.replace("&amp;", "&");
    }

    static SamlResult parse(Uri uri) {
        if (uri == null || !"globalprotectcallback".equals(uri.getScheme())
                || uri.toString().length() > 131072) throw new IllegalArgumentException();
        String raw = uri.getEncodedSchemeSpecificPart().replaceFirst("^/+", "");
        if (raw.startsWith("cas-as")) {
            if (!raw.startsWith("cas-as=")) raw = Uri.decode(raw);
            Map<String, String> fields = new HashMap<>();
            for (String pair : raw.split("&")) {
                int pos = pair.indexOf('=');
                if (pos <= 0 || fields.put(pair.substring(0, pos),
                        Uri.decode(pair.substring(pos + 1))) != null) throw new IllegalArgumentException();
            }
            if (!"1".equals(fields.get("cas-as"))) throw new IllegalArgumentException();
            return new SamlResult(fields.get("un"), "token", fields.get("token"));
        }
        String data = Uri.decode(raw).replace('-', '+').replace('_', '/');
        if (!data.matches("[a-zA-Z0-9+/]+=*")) throw new IllegalArgumentException();
        String html = new String(Base64.decode(data, Base64.DEFAULT), StandardCharsets.UTF_8);
        if (!"1".equals(tag(html, "saml-auth-status"))) throw new IllegalArgumentException();
        String user = tag(html, "saml-username");
        String cookie = tag(html, "prelogin-cookie");
        if (valid(cookie, 65536)) return new SamlResult(user, "prelogin-cookie", cookie);
        return new SamlResult(user, "portal-userauthcookie", tag(html, "portal-userauthcookie"));
    }
}

package net.openconnect_vpn.android.core;

import android.content.Context;
import android.content.SharedPreferences;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.AtomicFile;
import android.util.Log;

import org.infradead.libopenconnect.LibOpenConnect;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.util.Arrays;
import java.util.concurrent.TimeUnit;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/** One encrypted, non-sliding portal ticket per GP profile. */
public final class GpSession {
    public static final String ENABLED = "gp_remember_auth", HOURS = "gp_cache_hours",
            LAST = "gp_last_gateway", AUTO = "gp_auto_reconnect";
    private static final String STORE = "AndroidKeyStore", CIPHER = "AES/GCM/NoPadding";
    private static final String GENERATION = "gp_cache_generation";
    private final SharedPreferences prefs;
    private final String alias;
    private final AtomicFile file;
    private final byte[] scope;
    private final long generation;

    static native void watchRetries(LibOpenConnect client);
    static native int updatePeer(LibOpenConnect client, byte[] address);

    static boolean rejected(int result) {
        return result == -android.system.OsConstants.EACCES || result == -android.system.OsConstants.EPERM;
    }

    static native int authenticate(LibOpenConnect client, String[] cached, boolean direct, String[] issued);

    public GpSession(Context context, SharedPreferences prefs) {
        this.prefs = prefs;
        String profile = java.util.UUID.fromString(prefs.getString("profile_uuid", "")).toString();
        alias = "gp-ticket-v1-" + profile;
        file = new AtomicFile(new File(context.getNoBackupFilesDir(), alias));
        generation = prefs.getLong(GENERATION, 0);
        scope = (alias + "\n" + prefs.getString("server_address", "") + "\n"
                + prefs.getString("reported_os", "android") + "\n" + generation)
                .getBytes(StandardCharsets.UTF_8);
    }

    static final class Ticket {
        final long issued, expires;
        final String gateway;
        final String[] fields;
        Ticket(long issued, long expires, String gateway, String[] fields) {
            this.issued = issued;
            this.expires = expires;
            this.gateway = gateway;
            this.fields = fields;
        }
    }

    private long lifetime() {
        switch (prefs.getString(HOURS, "12")) {
            case "1": return TimeUnit.HOURS.toMillis(1);
            case "4": return TimeUnit.HOURS.toMillis(4);
            case "8": return TimeUnit.HOURS.toMillis(8);
            case "24": return TimeUnit.HOURS.toMillis(24);
            default: return TimeUnit.HOURS.toMillis(12);
        }
    }

    private boolean enabled() {
        return prefs.getBoolean(ENABLED, true) && generation == prefs.getLong(GENERATION, 0);
    }

    private static KeyStore store() throws Exception {
        KeyStore ks = KeyStore.getInstance(STORE);
        ks.load(null);
        return ks;
    }

    private SecretKey key(boolean create) throws Exception {
        SecretKey existing = (SecretKey)store().getKey(alias, null);
        if (existing != null || !create) return existing;
        KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, STORE);
        generator.init(new KeyGenParameterSpec.Builder(alias,
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256).build());
        return generator.generateKey();
    }

    public void clear() {
        synchronized (GpSession.class) {
            prefs.edit().putLong(GENERATION, prefs.getLong(GENERATION, 0) + 1).apply();
            file.delete();
            try {
                store().deleteEntry(alias);
            } catch (Exception ignored) {
                Log.w("OpenConnect", "Could not remove the old session key");
            }
        }
    }

    static String gateway(String host, int port) {
        if (host == null || port < 1 || port > 65535) return "";
        try {
            URI uri = new URI("https", null, host, port, null, null, null);
            if (uri.getHost() != null && uri.getRawUserInfo() == null) return uri.toASCIIString();
        } catch (java.net.URISyntaxException ignored) {}
        return "";
    }

    Ticket read(long now) {
        synchronized (GpSession.class) {
            if (!enabled() || !file.getBaseFile().exists()) return null;
            byte[] plain = null;
            try {
                byte[] sealed = file.readFully();
                Cipher cipher = Cipher.getInstance(CIPHER);
                cipher.init(Cipher.DECRYPT_MODE, key(false), new GCMParameterSpec(128, sealed, 0, 12));
                cipher.updateAAD(scope);
                plain = cipher.doFinal(sealed, 12, sealed.length - 12);
                DataInputStream in = new DataInputStream(new ByteArrayInputStream(plain));
                long issued = in.readLong(), expires = in.readLong();
                if (now < issued || now >= expires || now - issued >= lifetime()) {
                    file.delete();
                    return null;
                }
                String gateway = in.readUTF();
                String[] fields = new String[3];
                for (int i = 0; i < fields.length; i++) if (in.readBoolean()) fields[i] = in.readUTF();
                return new Ticket(issued, expires, prefs.getBoolean(LAST, true) ? gateway : "", fields);
            } catch (Exception ignored) {
                file.delete();
                Log.w("OpenConnect", "Saved VPN sign-in unavailable. Sign in again.");
                return null;
            } finally {
                if (plain != null) Arrays.fill(plain, (byte)0);
            }
        }
    }

    boolean save(String gateway, String[] fields, long now, Ticket previous) {
        synchronized (GpSession.class) {
            if (!enabled() || fields[0] == null || (fields[1] == null && fields[2] == null)) return false;
            long issued = previous == null ? now : previous.issued;
            long expires = issued + lifetime();
            if (previous != null) expires = Math.min(expires, previous.expires);
            if (now < issued || now >= expires) return false;
            FileOutputStream out = null;
            byte[] plain = null;
            try {
                ByteArrayOutputStream bytes = new ByteArrayOutputStream();
                DataOutputStream data = new DataOutputStream(bytes);
                data.writeLong(issued);
                data.writeLong(expires);
                data.writeUTF(prefs.getBoolean(LAST, true) ? gateway : "");
                for (String value : fields) {
                    data.writeBoolean(value != null);
                    if (value != null) data.writeUTF(value);
                }
                plain = bytes.toByteArray();
                Cipher cipher = Cipher.getInstance(CIPHER);
                cipher.init(Cipher.ENCRYPT_MODE, key(true));
                cipher.updateAAD(scope);
                byte[] iv = cipher.getIV();
                if (iv.length != 12) return false;
                byte[] sealed = cipher.doFinal(plain);
                out = file.startWrite();
                out.write(iv);
                out.write(sealed);
                file.finishWrite(out);
                return true;
            } catch (Exception ignored) {
                if (out != null) file.failWrite(out);
                Log.w("OpenConnect", "Could not save VPN sign-in");
                return false;
            } finally {
                if (plain != null) Arrays.fill(plain, (byte)0);
            }
        }
    }
}

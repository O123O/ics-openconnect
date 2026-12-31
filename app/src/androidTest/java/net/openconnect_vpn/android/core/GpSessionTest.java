package net.openconnect_vpn.android.core;

import android.content.Context;
import android.content.SharedPreferences;
import androidx.test.platform.app.InstrumentationRegistry;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import static org.junit.Assert.*;

public class GpSessionTest {
    private final Context ctx = InstrumentationRegistry.getInstrumentation().getTargetContext();
    private final SharedPreferences prefs = ctx.getSharedPreferences("gp-cache-test", Context.MODE_PRIVATE);
    private final String[] fields = {"alice", "ticket", "prelogon"};
    private final String gateway = "https://gateway.example.org:443";
    private final long start = System.currentTimeMillis();
    private final long hour = TimeUnit.HOURS.toMillis(1);
    private GpSession cache;

    @Before public void setup() {
        prefs.edit().clear().putString("profile_uuid", UUID.randomUUID().toString())
                .putString("server_address", "vpn.example.org").commit();
        cache = new GpSession(ctx, prefs);
        assertTrue(cache.save(gateway, fields, start, null));
    }

    @After public void cleanup() {
        cache.clear();
        prefs.edit().clear().commit();
    }

    @Test public void nonSlidingExpiry() {
        GpSession reopened = new GpSession(ctx, prefs);
        GpSession.Ticket loaded = reopened.read(start + 11 * hour);
        assertEquals(gateway, loaded.gateway);
        assertArrayEquals(fields, loaded.fields);
        assertTrue(reopened.save(gateway, fields, start + 11 * hour, loaded));
        assertNull(reopened.read(start + 12 * hour));
        assertNull(reopened.read(start));
    }

    @Test public void settingsAndClear() {
        prefs.edit().putBoolean(GpSession.LAST, false).apply();
        assertEquals("", cache.read(start).gateway);
        prefs.edit().putBoolean(GpSession.ENABLED, false).apply();
        assertNull(cache.read(start));
        prefs.edit().putBoolean(GpSession.ENABLED, true).apply();
        cache.clear();
        assertNull(new GpSession(ctx, prefs).read(start));
        assertFalse(cache.save(gateway, fields, start, null));
    }

    @Test public void portalScope() {
        prefs.edit().putString("server_address", "other.example.org").apply();
        assertNull(new GpSession(ctx, prefs).read(start));
    }

    @Test public void shorterLimit() {
        prefs.edit().putString(GpSession.HOURS, "1").apply();
        assertNull(cache.read(start + hour));
    }

    @Test public void gatewayUrl() {
        assertEquals(gateway, GpSession.gateway("gateway.example.org", 443));
        assertEquals("", GpSession.gateway("fake.example@wrong.example", 443));
    }

    @Test public void retryDeadlineIncludesOfflineTimeButExcludesSuspend() {
        class PhoneClock implements GpRetryWindow.Clock {
            long elapsed = 100, suspended;
            public long uptimeMillis() { return elapsed - suspended; }
        }
        PhoneClock clock = new PhoneClock();
        GpRetryWindow window = new GpRetryWindow(clock);
        assertFalse(window.expired());
        assertEquals(300000L, window.remaining());
        clock.elapsed += 436000;
        clock.suspended += 400000;
        assertFalse(window.expired());
        assertEquals(264000L, window.remaining());
        clock.elapsed += 263999;
        assertEquals(1L, window.remaining());
        clock.elapsed++;
        assertTrue(window.expired());
        assertEquals(0L, window.remaining());
        window.reset();
        assertEquals(300000L, window.remaining());
    }

    @Test public void importRemovalAndProfileDeletion() throws Exception {
        net.openconnect_vpn.android.VpnProfile profile = ProfileManager.create("gp-delete-test.invalid");
        String uuid = profile.getUUIDString();
        java.io.File input = java.io.File.createTempFile("test-cert", ".pem", ctx.getCacheDir());
        try {
            try (java.io.FileOutputStream out = new java.io.FileOutputStream(input)) { out.write(42); }
            for (String key : new String[]{"ca_certificate", "user_certificate", "private_key"}) {
                GpSession session = new GpSession(ctx, profile.mPrefs);
                assertTrue(session.save(gateway, fields, start, null));
                String path = ProfileManager.storeFilePref(profile, key, android.net.Uri.fromFile(input));
                assertNotNull(path);
                profile.mPrefs.edit().putString(key, path).apply();
                session = new GpSession(ctx, profile.mPrefs);
                assertNull(session.read(start));
                assertTrue(session.save(gateway, fields, start, null));
                ProfileManager.deleteFilePref(profile, key);
                profile.mPrefs.edit().remove(key).apply();
                assertNull(new GpSession(ctx, profile.mPrefs).read(start));
            }
            GpSession stale = new GpSession(ctx, profile.mPrefs);
            profile.mPrefs.edit().putString("profile_name", "pending").apply();
            assertTrue(ProfileManager.delete(uuid));
            assertFalse(stale.save(gateway, fields, start, null));
            ProfileManager.getProfiles();
            assertNull(ProfileManager.get(uuid));
            assertTrue(ctx.getSharedPreferences(ProfileManager.getPrefsName(uuid), 0).getAll().isEmpty());
        } finally {
            input.delete();
            if (ProfileManager.get(uuid) != null) ProfileManager.delete(uuid);
        }
    }
}

package net.openconnect_vpn.android.core;

import android.net.Uri;
import android.app.Activity;
import android.app.Instrumentation;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.Context;
import androidx.test.platform.app.InstrumentationRegistry;
import androidx.test.uiautomator.By;
import androidx.test.uiautomator.UiDevice;
import androidx.test.uiautomator.UiObject2;
import androidx.test.uiautomator.Until;
import net.openconnect_vpn.android.MainActivity;
import net.openconnect_vpn.android.AuthFormHandler;
import android.util.Base64;
import org.infradead.libopenconnect.LibOpenConnect;
import org.junit.Test;
import static org.junit.Assert.*;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Scanner;

public class SamlTest {
    private static String callback(String status, String field) {
        String data = "<saml-auth-status>" + status + "</saml-auth-status>"
                + "<saml-username>alice</saml-username><" + field + ">abc+/=</" + field + ">";
        return "globalprotectcallback://" + Base64.encodeToString(
                data.getBytes(StandardCharsets.UTF_8), Base64.NO_WRAP);
    }

    @Test public void callbackFormats() {
        for (String type : new String[]{"portal-userauthcookie","prelogin-cookie"}) {
            SamlResult r = SamlResult.parse(Uri.parse(callback("1", type)));
            assertEquals("alice", r.user);
            assertEquals(type, r.field);
            assertEquals("abc+/=", r.secret);
        }
        for (String cas : new String[]{"cas-as=1&un=alice&token=a%2Bb", "cas-as%3D1%26un%3Dalice%26token%3Da%2Bb"})
            assertEquals("a+b", SamlResult.parse(Uri.parse("globalprotectcallback:" + cas)).secret);
        for (String bad : new String[]{callback("0", "prelogin-cookie"), callback("1", "passwd"),
                "globalprotectcallback:cas-as=1&un=alice&un=eve&token=test", "https://example.com",
                "globalprotectcallback:cas-as=1&un=alice&token=%0A", "globalprotectcallback:%%%"}) {
            try { SamlResult.parse(Uri.parse(bad)); fail(); } catch (IllegalArgumentException expected) {}
        }
    }

    @Test public void postPage() throws Exception {
        try (SamlPost post = new SamlPost("form".getBytes(StandardCharsets.UTF_8))) {
            Uri url = Uri.parse(post.url());
            for (String path : new String[]{"/bad", url.getPath()}) {
                try (Socket s = new Socket(url.getHost(), url.getPort())) {
                    s.setSoTimeout(3000);
                    s.getOutputStream().write(("GET " + path + " HTTP/1.1\r\nHost: localhost\r\n\r\n")
                            .getBytes(StandardCharsets.US_ASCII));
                    Scanner scanner = new Scanner(s.getInputStream()).useDelimiter("\\A");
                    if (path.equals("/bad")) assertFalse(scanner.hasNext());
                    else assertTrue(scanner.next().endsWith("\r\n\r\nform"));
                }
            }
        }
    }

    @Test public void browserRoundTrip() throws Exception {
        Instrumentation inst = InstrumentationRegistry.getInstrumentation();
        Context ctx = inst.getTargetContext();
        UiDevice device = UiDevice.getInstance(inst);
        Activity main = inst.startActivitySync(new Intent(ctx, MainActivity.class)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        String page = "<html><body><h1>Fixture sign-in</h1></body></html>";
        SamlDialog dialog = new SamlDialog(null, "data:text/html;base64," +
                Base64.encodeToString(page.getBytes(StandardCharsets.UTF_8), Base64.NO_WRAP), "example.invalid");
        // Intercept the browser launch by default. Some API 37 emulator images
        // crash in system_server when snapshotting an external browser task.
        IntentFilter filter = new IntentFilter(Intent.ACTION_VIEW);
        filter.addCategory(Intent.CATEGORY_BROWSABLE);
        filter.addDataScheme("http");
        boolean realBrowser = InstrumentationRegistry.getArguments().getBoolean("realBrowser")
                || "true".equals(InstrumentationRegistry.getArguments().getString("realBrowser"));
        Instrumentation.ActivityMonitor monitor = realBrowser ? null : inst.addMonitor(filter, null, true);
        try {
            inst.runOnMainSync(() -> {
                main.setRecentsScreenshotEnabled(false);
                dialog.onStart(main);
            });
            assertSame(dialog, SamlDialog.pending.get());
            if (realBrowser) {
                assertTrue(device.wait(Until.hasObject(By.textContains("Fixture sign-in")), 10000));
            } else {
                assertEquals(1, monitor.getHits());
            }
            inst.runOnMainSync(() -> dialog.onStop(main));
            Intent callbackIntent = new Intent(Intent.ACTION_VIEW, Uri.parse(callback("1", "prelogin-cookie")))
                    .setPackage(ctx.getPackageName()).addCategory(Intent.CATEGORY_BROWSABLE);
            if (realBrowser) {
                device.executeShellCommand("am start -a android.intent.action.VIEW -c android.intent.category.BROWSABLE"
                        + " -d " + callbackIntent.getData() + " -p " + ctx.getPackageName());
            } else {
                inst.runOnMainSync(() -> main.startActivity(callbackIntent));
            }
            UiObject2 connect = device.wait(Until.findObject(By.res("android", "button1")), 5000);
            assertNotNull(connect);
            assertTrue(device.hasObject(By.textContains("as alice")));
            connect.click();
            assertTrue(device.wait(Until.hasObject(By.pkg(ctx.getPackageName())), 3000));
            for (int i = 0; i < 50 && SamlDialog.pending.get() != null; i++) Thread.sleep(100);
            assertNull(SamlDialog.pending.get());
            assertArrayEquals(new String[]{"alice", "prelogin-cookie", "abc+/="},
                    (String[])dialog.waitForResponse());
        } finally {
            if (monitor != null) inst.removeMonitor(monitor);
            dialog.complete(null);
            dialog.waitForResponse();
            inst.runOnMainSync(main::finish);
        }
    }

    private static void chooseLocation(UiDevice device) {
        UiObject2 spinner = device.wait(Until.findObject(By.clazz("android.widget.Spinner")), 3000);
        assertNotNull(spinner);
        spinner.click();
        UiObject2 location = device.wait(Until.findObject(By.text("Mock")), 3000);
        assertNotNull(location);
        location.click();
        device.waitForIdle();
        assertTrue(device.hasObject(By.res("android", "button1")));
    }

    // Exercise the real gateway picker and native redirect. A delayed dismiss
    // callback must never replace a confirmed selection with cancellation.
    private static int pickGateway(LibOpenConnect.AuthForm form) {
        Instrumentation inst = InstrumentationRegistry.getInstrumentation();
        Context ctx = inst.getTargetContext();
        Activity main = inst.startActivitySync(new Intent(ctx, MainActivity.class)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        UiDevice device = UiDevice.getInstance(inst);
        AuthFormHandler picker = new AuthFormHandler(
                ctx.getSharedPreferences("test-gateway", Context.MODE_PRIVATE), form, false, null);
        try {
            assertEquals("Unused", form.authgroupOpt.choices.get(form.authgroupSelection).label);
            assertNull(picker.earlyReturn());
            inst.runOnMainSync(() -> {
                // Avoid the API 37 emulator's task snapshot renderer when
                // closing the fixture activity with the gateway list visible.
                if (android.os.Build.VERSION.SDK_INT >= 33) main.setRecentsScreenshotEnabled(false);
                picker.onStart(main);
            });
            chooseLocation(device);
            inst.runOnMainSync(() -> {
                picker.onStop(main);
                picker.onStart(main);
            });
            assertNotNull(device.wait(Until.findObject(By.text("Mock")), 3000));
            device.findObject(By.res("android", "button1")).click();
            assertTrue(device.wait(Until.gone(By.res("android", "button1")), 3000));
            inst.waitForIdleSync();
            return (Integer)picker.waitForResponse();
        } finally {
            inst.runOnMainSync(() -> {
                picker.onStop(main);
                main.finishAndRemoveTask();
            });
        }
    }

    @Test public void gatewayRequiresConfirmation() {
        Instrumentation inst = InstrumentationRegistry.getInstrumentation();
        Context ctx = inst.getTargetContext();
        UiDevice device = UiDevice.getInstance(inst);
        Activity main = inst.startActivitySync(new Intent(ctx, MainActivity.class)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        try {
            for (String action : new String[]{"cancel", "back", "default"}) {
                LibOpenConnect.AuthForm form = new LibOpenConnect.AuthForm();
                form.authID = "_portal";
                LibOpenConnect.FormOpt opt = new LibOpenConnect.FormOpt();
                form.authgroupOpt = opt;
                form.opts.add(opt);
                opt.name = "gateway";
                opt.type = LibOpenConnect.OC_FORM_OPT_SELECT;
                for (String label : new String[]{"Default", "Mock"}) {
                    LibOpenConnect.FormChoice choice = new LibOpenConnect.FormChoice();
                    choice.name = choice.label = label;
                    opt.choices.add(choice);
                }
                android.content.SharedPreferences prefs = ctx.getSharedPreferences(
                        "test-gateway-batch", Context.MODE_PRIVATE);
                prefs.edit().putString("batch_mode", "empty_only").putString("authgroup", "Mock").apply();
                AuthFormHandler picker = new AuthFormHandler(prefs, form, false, null);
                assertNull(picker.earlyReturn());
                inst.runOnMainSync(() -> {
                    if (android.os.Build.VERSION.SDK_INT >= 33) main.setRecentsScreenshotEnabled(false);
                    picker.onStart(main);
                });
                assertNotNull(device.wait(Until.findObject(By.res("android", "button1")), 3000));
                boolean confirm = "default".equals(action);
                if (!confirm) chooseLocation(device);
                if ("back".equals(action)) device.pressBack();
                else device.findObject(By.res("android", confirm ? "button1" : "button2")).click();
                assertTrue(device.wait(Until.gone(By.res("android", "button1")), 3000));
                inst.waitForIdleSync();
                assertTrue(picker.hasResult());
                assertEquals(confirm ? LibOpenConnect.OC_FORM_RESULT_OK
                        : LibOpenConnect.OC_FORM_RESULT_CANCELLED, picker.waitForResponse());
                assertEquals(confirm ? "Default" : null, opt.value);
            }
        } finally {
            ctx.getSharedPreferences("test-gateway-batch", Context.MODE_PRIVATE).edit().clear().apply();
            UserDialog.clearDeferredPrefs();
            inst.runOnMainSync(main::finishAndRemoveTask);
        }
    }

    static final class Client extends LibOpenConnect {
        final String field;
        String request;
        int logins, retries;
        public boolean onRebindTunnel() { throw new AssertionError("No active TUN"); }
        public boolean onRefreshPeer() { return false; }
        public boolean onRetryAllowed() { retries++; return false; }
        StringBuilder messages = new StringBuilder();
        Client(String field) { this.field = field; }
        public void onProgress(int level, String msg) { messages.append(msg); }
        public int onProcessAuthForm(AuthForm form) {
            if (form.authgroupOpt == null) return 1;
            if (form.authgroupOpt.choices.size() == 2) return pickGateway(form);
            form.authgroupOpt.value = form.authgroupOpt.choices.get(0).name;
            return 0;
        }
        public String[] onGlobalProtectLogin(String url, String host) {
            request = url;
            if (field == null || !"127.0.0.1".equals(host)) return null;
            if (++logins > 1) return new String[]{"gateway-alice", "portal-userauthcookie", "fresh-ticket"};
            return new String[]{"alice", field, "abc+/="};
        }
    }

    // The test fixture is available only via adb reverse. No external portal is contacted.
    @Test public void portalAndGateway() throws Exception {
        int round = 0;
        for (String field : new String[]{"prelogin-cookie", "portal-userauthcookie", "token", "prelogin-cookie", "token", null}) {
            round++;
            Client c = new Client(field);
            try {
                assertEquals(0, c.setProtocol("gp"));
                c.setCSDWrapper("builtin:android", null, null);
                c.setMobileInfo(android.os.Build.VERSION.RELEASE, "android", "test-profile");
                assertEquals(0, c.parseURL("https://127.0.0.1:18443/portal"));
                String[] issued = new String[3];
                int result = GpSession.authenticate(c, null, false, issued);
                assertNotNull(c.messages.toString(), c.request);
                if (field == null) assertNotEquals(0, result);
                else {
                    assertEquals(c.messages.toString(), 0, result);
                    assertEquals(round <= 3 ? 1 : 2, c.logins);
                    if (round <= 3) assertArrayEquals(new String[]{"alice", "gateway-ticket", null}, issued);
                    else assertNull(issued[0]);
                    assertTrue(c.getCookie().contains("authcookie=fixture"));
                    int tunnel = c.makeCSTPConnection();
                    assertEquals(c.messages.toString(), 0, tunnel);
                    assertFalse(c.messages.toString().contains("private-marker"));
                    assertEquals("*.skip.example.org\nport.example.org:443\n",
                            c.getIPInfo().CSTPOptions.get(DestinationRules.POLICY));
                    assertTrue(c.messages.toString().contains("Android HIP report submitted"));
                    // Mock closes the HTTPS tunnel immediately, with the network still up.
                    if (round <= 2) {
                        android.os.ParcelFileDescriptor[] pair = android.os.ParcelFileDescriptor.createSocketPair();
                        try {
                            assertEquals(0, c.setupTunFD(pair[0].getFd()));
                            if (round == 2) GpSession.watchRetries(c);
                            int exit = c.mainloop(round == 1 ? -1 : 300, 10);
                            assertEquals(round == 1 ? -android.system.OsConstants.ENETDOWN :
                                    -android.system.OsConstants.ETIMEDOUT, exit);
                            assertEquals(round - 1, c.retries);
                        } finally { pair[0].close(); pair[1].close(); }
                    }
                }
                assertFalse(c.messages.toString().contains("abc+/="));
                assertFalse(c.messages.toString().contains(c.request));
            } finally { c.destroy(); }
        }
        // New native clients simulate separate connects, without any SAML response available.
        for (int attempt = 0; attempt < 5; attempt++) {
            Client c = new Client(null);
            try {
                assertEquals(0, c.setProtocol("gp"));
                c.setMobileInfo(android.os.Build.VERSION.RELEASE, "android", "test-profile");
                assertEquals(0, c.parseURL("https://127.0.0.1:18443"));
                String[] saved = {"alice", attempt == 4 ? "challenge" : attempt == 3 ? "outage" : attempt == 2 ? "stale" : "gateway-ticket", null};
                String[] issued = new String[3];
                int ret = GpSession.authenticate(c, saved, attempt != 1, issued);
                assertNull(c.request);
                if (attempt == 3) {
                    assertTrue(ret < 0);
                    assertFalse(GpSession.rejected(ret));
                    assertNull(issued[0]);
                } else if (attempt == 2 || attempt == 4) {
                    assertTrue(GpSession.rejected(ret));
                    assertEquals(-android.system.OsConstants.EACCES, ret);
                    assertNull(issued[0]);
                } else {
                    assertEquals(c.messages.toString(), 0, ret);
                    assertArrayEquals(saved, issued);
                    assertTrue(c.getCookie().contains("authcookie=fixture"));
                }
            } finally { c.destroy(); }
        }

        Client fresh = new Client("token");
        try {
            assertEquals(0, fresh.setProtocol("gp"));
            fresh.setMobileInfo(android.os.Build.VERSION.RELEASE, "android", "test-profile");
            assertEquals(0, fresh.parseURL("https://127.0.0.1:18443/portal"));
            String[] issued = new String[3];
            assertEquals(-android.system.OsConstants.ELOOP, GpSession.authenticate(fresh, null, false, issued));
            assertEquals("127.0.0.1", fresh.getHostname());
            assertNull(issued[0]);
        } finally { fresh.destroy(); }
        Client cached = new Client(null);
        try {
            assertEquals(0, cached.setProtocol("gp"));
            cached.setMobileInfo(android.os.Build.VERSION.RELEASE, "android", "test-profile");
            assertEquals(0, cached.parseURL("https://127.0.0.1:18443"));
            assertEquals(-android.system.OsConstants.ELOOP, GpSession.authenticate(cached,
                    new String[]{"alice", "gateway-ticket", null}, true, new String[3]));
            assertEquals("127.0.0.1", cached.getHostname());
        } finally { cached.destroy(); }
    }
}

package net.openconnect_vpn.android.core;

import android.app.Activity;
import android.app.Instrumentation;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.ServiceConnection;
import android.content.SharedPreferences;
import android.net.VpnService;
import android.os.IBinder;
import androidx.test.platform.app.InstrumentationRegistry;
import androidx.test.uiautomator.By;
import androidx.test.uiautomator.UiDevice;
import androidx.test.uiautomator.UiObject2;
import androidx.test.uiautomator.Until;
import java.util.Collections;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.TimeUnit;
import net.openconnect_vpn.android.ConnectionEditorActivity;
import net.openconnect_vpn.android.VpnProfile;
import org.junit.Test;
import static org.junit.Assert.*;

public class AppRoutingTest {
    private final Instrumentation inst = InstrumentationRegistry.getInstrumentation();
    private final Context ctx = inst.getTargetContext();
    private final UiDevice device = UiDevice.getInstance(inst);

    @Test public void androidBuilder() throws Exception {
        SharedPreferences prefs = ctx.getSharedPreferences("test-routing", Context.MODE_PRIVATE);
        ArrayBlockingQueue<OpenVpnService> services = new ArrayBlockingQueue<>(1);
        ServiceConnection binding = new ServiceConnection() {
            public void onServiceConnected(ComponentName name, IBinder service) {
                services.add(((OpenVpnService.LocalBinder)service).getService());
            }
            public void onServiceDisconnected(ComponentName name) {}
        };
        assertTrue(ctx.bindService(new Intent(ctx, OpenVpnService.class).setAction(OpenVpnService.START_SERVICE),
                binding, Context.BIND_AUTO_CREATE));
        try {
            OpenVpnService service = services.poll(5, TimeUnit.SECONDS);
            assertNotNull(service);
            prefs.edit().clear().apply();
            assertTrue(AppRouting.apply(prefs, ctx.getPackageManager(), service.new Builder()));
            VpnProfile testProfile = new VpnProfile(prefs, "00000000-0000-0000-0000-000000000002", "test");
            OpenConnectManagementThread vpn = new OpenConnectManagementThread(ctx, testProfile, service);
            org.infradead.libopenconnect.LibOpenConnect.IPInfo ip =
                    new org.infradead.libopenconnect.LibOpenConnect.IPInfo();
            ip.addr = DestinationRulesTest.CLIENT;
            ip.MTU = 1400;
            ip.DNS.add(DestinationRulesTest.DNS);
            prefs.edit().putString("split_tunnel_mode", "on_uplink_dns")
                    .putString("split_tunnel_networks", "10.0.0.0/8").apply();
            assertNull(vpn.configureTunnel(service.new Builder(), ip));
            prefs.edit().putString("split_tunnel_mode", "on_vpn_dns").apply();
            assertEquals(DestinationRulesTest.DNS, vpn.configureTunnel(service.new Builder(), ip));
            ip.DNS.clear();
            assertNull(vpn.configureTunnel(service.new Builder(), ip));
            for (String mode : new String[]{AppRouting.ONLY, AppRouting.EXCEPT}) {
                prefs.edit().clear().putString(AppRouting.MODE, mode).apply();
                assertFalse(AppRouting.apply(prefs, ctx.getPackageManager(), service.new Builder()));
                prefs.edit().putStringSet(AppRouting.APPS, Collections.singleton("invalid.absent.app")).apply();
                assertFalse(AppRouting.apply(prefs, ctx.getPackageManager(), service.new Builder()));
                prefs.edit().putStringSet(AppRouting.APPS, Collections.singleton(ctx.getPackageName())).apply();
                VpnService.Builder builder = service.new Builder();
                assertTrue(AppRouting.apply(prefs, ctx.getPackageManager(), builder));
                // Android forbids mixing the two types on a single builder.
                try {
                    if (AppRouting.ONLY.equals(mode)) builder.addDisallowedApplication(ctx.getPackageName());
                    else builder.addAllowedApplication(ctx.getPackageName());
                    fail("Expected the opposite list type to be rejected");
                } catch (UnsupportedOperationException expected) {}
            }
        } finally {
            prefs.edit().clear().apply();
            ctx.unbindService(binding);
        }
    }

    private UiObject2 item(String text) {
        UiObject2 view = device.wait(Until.findObject(By.textContains(text)), 4000);
        assertNotNull(text, view);
        return view;
    }

    @Test public void editProfile() {
        VpnProfile profile = ProfileManager.create("routing.example.invalid");
        profile.mPrefs.edit().putString("vpn_protocol", "gp").apply();
        Activity editor = inst.startActivitySync(new Intent(ctx, ConnectionEditorActivity.class)
                .putExtra(ctx.getPackageName() + ".profileUUID", profile.getUUIDString())
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        try {
            inst.runOnMainSync(() -> editor.setRecentsScreenshotEnabled(false));
            assertTrue(profile.mPrefs.getBoolean(GpSession.ENABLED, false));
            assertEquals("12", profile.mPrefs.getString(GpSession.HOURS, ""));
            assertTrue(profile.mPrefs.getBoolean(GpSession.LAST, false));
            assertTrue(profile.mPrefs.getBoolean(GpSession.AUTO, false));
            item("Per-app VPN").click();
            item("Only selected apps").click();
            UiObject2 save = device.wait(Until.findObject(By.res("android", "button1")), 3000);
            assertFalse(save.isEnabled());
            UiObject2 search = device.findObject(By.res(ctx.getPackageName(), "route_search"));
            search.setText("com.android.calendar");
            device.wait(Until.findObject(By.clazz("android.widget.CheckedTextView").textContains("com.android.calendar")), 4000).click();
            search.setText("com.android.settings");
            device.wait(Until.findObject(By.clazz("android.widget.CheckedTextView").textContains("com.android.settings")), 4000).click();
            item("2 selected");
            assertTrue(save.isEnabled());
            save.click();
            item("2 selected");
            assertEquals(AppRouting.ONLY, profile.mPrefs.getString(AppRouting.MODE, ""));
            assertEquals(2, AppRouting.packages(profile.mPrefs).size());
            item("Per-app VPN").click();
            item("All except selected apps").click();
            device.findObject(By.res("android", "button1")).click();
            item("All except selected apps (2 selected)");
            assertEquals(AppRouting.EXCEPT, profile.mPrefs.getString(AppRouting.MODE, ""));
            assertFalse(profile.mPrefs.getBoolean(DestinationRules.ACTIVE, true));
            item("Route selected destinations").click();
            assertFalse(profile.mPrefs.getBoolean(DestinationRules.SPLIT_DNS, true));
            item("Split DNS").click();
            UiObject2 list = device.findObject(By.res("android", "list"));
            list.scroll(androidx.test.uiautomator.Direction.DOWN, 0.35f);
            assertFalse(profile.mPrefs.getBoolean(DestinationRules.VIRTUAL_DNS, true));
            device.wait(Until.findObject(By.text("Virtual DNS")), 4000).click();
            list.scroll(androidx.test.uiautomator.Direction.DOWN, 0.35f);
            assertFalse(profile.mPrefs.getBoolean(DestinationRules.WIFI_MDNS, true));
            item("Wi-Fi mDNS for .local");
            if ("true".equals(InstrumentationRegistry.getArguments().getString("mdnsPrompt"))) {
                item("Wi-Fi mDNS for .local").click();
                device.wait(Until.findObject(By.res("com.android.permissioncontroller",
                        "permission_deny_button")), 4000).click();
                device.waitForIdle();
                assertFalse(profile.mPrefs.getBoolean(DestinationRules.WIFI_MDNS, true));
                item("Wi-Fi mDNS for .local").click();
                device.wait(Until.findObject(By.res("com.android.permissioncontroller",
                        "permission_allow_button")), 4000).click();
                device.waitForIdle();
                assertTrue(profile.mPrefs.getBoolean(DestinationRules.WIFI_MDNS, false));
                item("Fixed .local addresses").click();
                String entry = "printer.local=192.168.1.50";
                device.wait(Until.findObject(By.clazz("android.widget.EditText")), 3000).setText(entry);
                device.findObject(By.res("android", "button1")).click();
                assertTrue(device.wait(Until.gone(By.clazz("android.widget.EditText")), 4000));
                assertEquals(entry, profile.mPrefs.getString(DestinationRules.LOCAL_HOSTS, ""));
            }
            assertFalse(profile.mPrefs.getBoolean(DestinationRules.EXCLUSIONS, true));
            item("Respect gateway domain exclusions").click();
            item("VPN domains").click();
            assertTrue(profile.mPrefs.getBoolean(DestinationRules.EXCLUSIONS, false));
            assertTrue(profile.mPrefs.getBoolean(DestinationRules.SPLIT_DNS, false));
            assertTrue(profile.mPrefs.getBoolean(DestinationRules.VIRTUAL_DNS, false));
            assertFalse(profile.mPrefs.getBoolean(DestinationRules.BLOCK_FALLBACK, true));
            UiObject2 domain = device.wait(Until.findObject(By.clazz("android.widget.EditText")), 3000);
            domain.setText("*.example.org, example.org");
            device.findObject(By.res("android", "button1")).click();
            // The editor itself contains the text until the dialog closes.
            assertTrue(device.wait(Until.gone(By.clazz("android.widget.EditText")), 4000));
            inst.waitForIdleSync();
            item("*.example.org, example.org");
            assertEquals("*.example.org, example.org", profile.mPrefs.getString(DestinationRules.DOMAINS, ""));
            list.scroll(androidx.test.uiautomator.Direction.DOWN, 0.65f);
            device.waitForIdle();
            assertFalse(profile.mPrefs.getBoolean("gp_battery", true));
            item("Battery-saving heartbeat").click();
            device.waitForIdle();
            assertEquals(30, OpenConnectManagementThread.heartbeatSeconds(profile.mPrefs));
        } finally {
            inst.runOnMainSync(editor::finish);
            inst.waitForIdleSync();
            ProfileManager.delete(profile.getUUIDString());
        }
    }
}

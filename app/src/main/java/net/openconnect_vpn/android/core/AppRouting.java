package net.openconnect_vpn.android.core;

import android.content.Context;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.net.VpnService;
import java.util.Collections;
import java.util.Set;
import net.openconnect_vpn.android.R;

public final class AppRouting {
    public static final String MODE = "routing_mode", APPS = "routing_packages";
    public static final String ALL = "all", ONLY = "only", EXCEPT = "except";

    public static Set<String> packages(SharedPreferences prefs) {
        return prefs.getStringSet(APPS, Collections.emptySet());
    }

    public static String summary(Context context, SharedPreferences prefs) {
        String mode = prefs.getString(MODE, ALL);
        if (ALL.equals(mode)) return context.getString(R.string.route_all);
        int title = ONLY.equals(mode) ? R.string.route_only : R.string.route_except;
        return context.getString(R.string.route_summary, context.getString(title), packages(prefs).size());
    }

    // A builder with zero allowlist entries would silently route every app.
    static boolean apply(SharedPreferences prefs, PackageManager pm, VpnService.Builder builder) {
        return new AppRouting(prefs).apply(pm, builder);
    }

    private final String mode;
    private final Set<String> selected;

    AppRouting(SharedPreferences prefs) {
        mode = prefs.getString(MODE, ALL);
        selected = new java.util.HashSet<>(packages(prefs));
    }

    boolean includes(String pkg) {
        return ALL.equals(mode) || (ONLY.equals(mode) && selected.contains(pkg))
                || (EXCEPT.equals(mode) && !selected.contains(pkg));
    }

    boolean apply(PackageManager pm, VpnService.Builder builder) {
        if (ALL.equals(mode)) return true;
        if (!ONLY.equals(mode) && !EXCEPT.equals(mode)) return false;
        int applied = 0;
        for (String pkg : selected) {
            try {
                // Some Android versions defer package validation until establishment.
                if (!pm.getApplicationInfo(pkg, 0).enabled) continue;
                if (ONLY.equals(mode)) builder.addAllowedApplication(pkg);
                else builder.addDisallowedApplication(pkg);
                applied++;
            } catch (PackageManager.NameNotFoundException ignored) {
                // Keep uninstalled apps in the profile so the user can review them.
            }
        }
        return applied > 0;
    }
}
